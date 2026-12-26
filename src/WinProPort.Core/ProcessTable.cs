using System.Runtime.InteropServices;

namespace WinProPort.Core;

/// <summary>
/// 一次系统调用拿到所有进程的 PID、启动时间、父进程和映像名，不需要管理员权限，也不必逐个打开进程。
/// 每次 Refresh 复用同一块缓冲区；非线程安全。
/// </summary>
public sealed unsafe class ProcessTable : IDisposable
{
    private readonly record struct Entry(long StartTime, uint ParentPid, int Offset);

    private const int SystemProcessInformation = 5, SystemProcessIdInformationClass = 88;
    private const int InfoLengthMismatch = unchecked((int)0xC0000004);
    private readonly Dictionary<uint, Entry> _entries = new(600);
    private byte* _buffer;
    private uint _capacity = 1 << 20;

    public void Refresh()
    {
        if (_buffer == null) _buffer = (byte*)NativeMemory.Alloc(_capacity);
        int status;
        while ((status = Native.NtQuerySystemInformation(SystemProcessInformation, _buffer, _capacity, out uint need)) == InfoLengthMismatch)
        {
            _capacity = Math.Max(need, _capacity) + (256 << 10);
            _buffer = (byte*)NativeMemory.Realloc(_buffer, _capacity);
        }
        if (status < 0) throw new InvalidOperationException($"读取进程列表失败 (0x{status:X8})");

        _entries.Clear();
        int offset = 0;
        while (true)
        {
            byte* p = _buffer + offset;
            // x64 SYSTEM_PROCESS_INFORMATION：CreateTime@32 ImageName@56 PID@80 ParentPID@88
            _entries[(uint)*(nint*)(p + 80)] = new(*(long*)(p + 32), (uint)*(nint*)(p + 88), offset);
            uint next = *(uint*)p;
            if (next == 0) break;
            offset += (int)next;
        }
    }

    public bool TryGetStart(uint pid, out long start)
    {
        bool ok = _entries.TryGetValue(pid, out var e);
        start = e.StartTime;
        return ok;
    }

    public string NameOf(uint pid)
    {
        if (pid == 0) return "系统空闲进程";
        if (pid == 4) return "System";
        if (!_entries.TryGetValue(pid, out var e)) return "";
        var u = (Native.UnicodeString*)(_buffer + e.Offset + 56);
        return u->Buffer == null ? "" : new string(u->Buffer, 0, u->Length / 2);
    }

    /// <summary>父进程描述。父 PID 若已被后来的进程占用，则不能当作父进程，如实写“已退出”。</summary>
    public string ParentText(uint pid)
    {
        if (!_entries.TryGetValue(pid, out var e)) return "未知（进程已退出）";
        if (e.ParentPid == 0) return "无（由系统启动）";
        if (!_entries.TryGetValue(e.ParentPid, out var parent) || !IsPlausibleParent(parent.StartTime, e.StartTime))
            return $"已退出（原 PID {e.ParentPid}）";
        return $"{NameOf(e.ParentPid)}（PID {e.ParentPid}）";
    }

    public static bool IsPlausibleParent(long parentStart, long childStart) => parentStart <= childStart;

    /// <summary>
    /// 读取进程映像完整路径。SystemProcessIdInformation 对其他用户/系统进程同样有效且不需要提权；
    /// 失败再退回 QueryFullProcessImageName。返回 null 表示读不到。
    /// </summary>
    public static string? PathOf(uint pid)
    {
        if (pid is 0 or 4) return null;
        const int chars = 4096;
        char* buf = (char*)NativeMemory.Alloc(chars * 2);
        try
        {
            var info = new Native.SystemProcessIdInformation { ProcessId = (nint)pid, ImageName = new() { MaximumLength = chars * 2, Buffer = buf } };
            if (Native.NtQuerySystemInformation(SystemProcessIdInformationClass, &info, (uint)sizeof(Native.SystemProcessIdInformation), out _) >= 0
                && info.ImageName.Length > 0)
            {
                var dos = DevicePaths.ToDosPath(new string(buf, 0, info.ImageName.Length / 2));
                if (dos != null) return dos;
            }
            using var h = Native.OpenProcess(Native.ProcessQueryLimited, false, pid);
            uint size = chars;
            return !h.IsInvalid && Native.QueryFullProcessImageName(h, 0, buf, ref size) ? new string(buf, 0, (int)size) : null;
        }
        finally { NativeMemory.Free(buf); }
    }

    public void Dispose()
    {
        NativeMemory.Free(_buffer);
        _buffer = null;
        _entries.Clear();
    }
}

/// <summary>把 \Device\HarddiskVolumeN\... 转成 C:\...</summary>
public static unsafe class DevicePaths
{
    private static volatile KeyValuePair<string, string>[] _map = [];

    public static string? ToDosPath(string nt)
    {
        if (nt.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase)) return @"\\" + nt[12..];
        return Lookup(nt) ?? (Reload() ? Lookup(nt) : null); // 可能是新插入的磁盘，重建一次映射
    }

    private static string? Lookup(string nt)
    {
        foreach (var (device, drive) in _map)
            if (nt.StartsWith(device, StringComparison.OrdinalIgnoreCase)) return drive + nt[(device.Length - 1)..];
        return null;
    }

    private static bool Reload()
    {
        var list = new List<KeyValuePair<string, string>>();
        char* buf = stackalloc char[1024];
        for (char c = 'A'; c <= 'Z'; c++)
            if (Native.QueryDosDevice(c + ":", buf, 1024) != 0)
                list.Add(new(new string(buf) + "\\", c + ":"));
        _map = [.. list];
        return list.Count > 0;
    }
}

/// <summary>PID → 该进程承载的 Windows 服务。</summary>
public static unsafe class ServiceTable
{
    public static Dictionary<uint, List<ServiceRef>> Read()
    {
        var map = new Dictionary<uint, List<ServiceRef>>();
        nint scm = Native.OpenSCManager(null, null, 0x0004); // SC_MANAGER_ENUMERATE_SERVICE
        if (scm == 0) return map;
        byte* buf = null;
        try
        {
            uint size = 0, resume = 0;
            for (int i = 0; i < 6; i++)
            {
                resume = 0;
                if (Native.EnumServicesStatusEx(scm, 0, 0x30, 1, buf, size, out uint needed, out uint count, ref resume, null))
                {
                    var e = (Native.EnumServiceStatusProcess*)buf;
                    for (uint n = 0; n < count; n++)
                    {
                        if (e[n].ProcessId == 0) continue;
                        if (!map.TryGetValue(e[n].ProcessId, out var list)) map[e[n].ProcessId] = list = [];
                        list.Add(new(new string(e[n].ServiceName), new string(e[n].DisplayName)));
                    }
                    return map;
                }
                if (Marshal.GetLastPInvokeError() != 234) return map; // ERROR_MORE_DATA
                size += needed + 4096;
                buf = (byte*)NativeMemory.Realloc(buf, size);
            }
            return map;
        }
        finally
        {
            NativeMemory.Free(buf);
            Native.CloseServiceHandle(scm);
        }
    }
}
