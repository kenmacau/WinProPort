using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace WinProPort.Core;

public enum KillResult { Success = 0, NotFound = 10, IdentityMismatch = 11, Protected = 12, AccessDenied = 13, Failed = 14, Cancelled = 15 }

public static class ProcessKiller
{
    private static readonly HashSet<string> CriticalNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "Memory Compression", "Secure System", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
        "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe",
    };
    private static readonly HashSet<string> SecurityNames = new(StringComparer.OrdinalIgnoreCase)
        { "MsMpEng.exe", "NisSrv.exe", "MpDefenderCoreService.exe", "SecurityHealthService.exe" };

    /// <summary>
    /// 禁止结束的原因；null 表示允许。冒充系统进程名但不在系统目录的程序不受保护，可以结束；
    /// 路径读不到时按受保护处理（宁可不杀）。
    /// </summary>
    public static string? ProtectedReason(uint pid, string name, string? path)
    {
        if (pid is 0 or 4) return "这是 Windows 内核，不能结束。";
        if (pid == Environment.ProcessId) return "这是 WinProPort 自己，请用托盘菜单退出。";
        if (SecurityNames.Contains(name)) return "这是 Windows 安全组件，结束它会降低系统防护，已禁止。";
        if (!CriticalNames.Contains(name)) return null;
        if (path is not null && !RiskEngine.IsInSystemLocation(name, path)) return null;
        return name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)
            ? "这是 Windows 服务宿主，直接结束可能导致系统异常。请在“服务”管理里停止对应服务。"
            : "这是 Windows 关键系统进程，结束它会导致蓝屏或注销，已禁止。";
    }

    /// <summary>
    /// 在同一个进程句柄上核对启动时间、路径再结束。句柄打开期间 PID 不会被复用，
    /// 因此核对和结束之间没有误杀窗口。
    /// </summary>
    public static KillResult Kill(ProcessIdentity expected, int waitMs = 3000)
    {
        if (expected.Pid is 0 or 4 || expected.Pid == Environment.ProcessId) return KillResult.Protected;
        if (expected.StartTime == 0) return KillResult.NotFound;
        using var h = Native.OpenProcess(Native.ProcessTerminate | Native.ProcessQueryLimited | Native.Synchronize, false, expected.Pid);
        if (h.IsInvalid) return Marshal.GetLastPInvokeError() == 87 ? KillResult.NotFound : KillResult.AccessDenied;
        if (!Native.GetProcessTimes(h, out long start, out _, out _, out _)) return KillResult.AccessDenied;
        if (start != expected.StartTime) return KillResult.IdentityMismatch;
        if (Native.WaitForSingleObject(h, 0) == 0) return KillResult.NotFound;
        string? path = PathOf(h);
        if (ProtectedReason(expected.Pid, Path.GetFileName(path) ?? "", path) is not null) return KillResult.Protected;
        if (!Native.IsProcessCritical(h, out bool critical) || critical) return KillResult.Protected;
        if (!Native.TerminateProcess(h, 1)) return Marshal.GetLastPInvokeError() == 5 ? KillResult.AccessDenied : KillResult.Failed;
        return Native.WaitForSingleObject(h, (uint)waitMs) == 0 ? KillResult.Success : KillResult.Failed;
    }

    private static unsafe string? PathOf(Microsoft.Win32.SafeHandles.SafeProcessHandle h)
    {
        char* buf = stackalloc char[2048];
        uint size = 2048;
        return Native.QueryFullProcessImageName(h, 0, buf, ref size) ? new string(buf, 0, (int)size) : null;
    }

    public static string Describe(KillResult r) => r switch
    {
        KillResult.Success => "进程已结束。",
        KillResult.NotFound => "进程已经不在了，无需处理。",
        KillResult.IdentityMismatch => "这个 PID 已经换成了另一个程序，为避免误杀没有执行。",
        KillResult.Protected => "这是系统关键进程，已拒绝结束。",
        KillResult.AccessDenied => "权限不足，需要管理员权限。",
        KillResult.Cancelled => "已取消，没有做任何更改。",
        _ => "结束失败，进程可能仍在运行。",
    };

    public static string[] ElevatedArgs(ProcessIdentity id) => ["--elevated-kill", id.Pid.ToString(), id.StartTime.ToString()];
}

public sealed record FirewallRule(string Name, Proto Proto, ushort Port);

/// <summary>
/// 只生成/识别带 WinProPort_ 前缀的规则。增删走系统自带 netsh（单独弹 UAC），
/// 查询直接读注册表里的防火墙规则，不需要权限。
/// </summary>
public static partial class Firewall
{
    public const string Prefix = "WinProPort_Block_";
    private const string RulesKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    public static string NetshPath => Path.Combine(Environment.SystemDirectory, "netsh.exe");

    [GeneratedRegex(@"^WinProPort_Block_(TCP|UDP)_([1-9]\d{0,4})$")]
    private static partial Regex OwnName();

    public static string RuleName(Proto proto, ushort port) => $"{Prefix}{Text(proto)}_{port}";
    private static string Text(Proto p) => p == Proto.Tcp ? "TCP" : "UDP";

    public static string[] BlockArgs(Proto proto, ushort port)
    {
        ArgumentOutOfRangeException.ThrowIfZero(port);
        return ["advfirewall", "firewall", "add", "rule", $"name={RuleName(proto, port)}", "dir=in", "action=block",
            $"protocol={Text(proto)}", $"localport={port}", "profile=any", "enable=yes"];
    }

    /// <summary>删除参数同时带上名称、方向、协议、端口，缩小匹配面；名称不是本程序格式则直接拒绝。</summary>
    public static string[] UnblockArgs(string ruleName)
    {
        var r = ParseName(ruleName) ?? throw new ArgumentException("只允许删除 WinProPort 自己创建的规则", nameof(ruleName));
        return ["advfirewall", "firewall", "delete", "rule", $"name={r.Name}", "dir=in", $"protocol={Text(r.Proto)}", $"localport={r.Port}"];
    }

    public static FirewallRule? ParseName(string? name)
    {
        var m = OwnName().Match(name ?? "");
        return m.Success && name![^1] != '\n' && ushort.TryParse(m.Groups[2].Value, out var port)
            ? new(name, m.Groups[1].Value == "TCP" ? Proto.Tcp : Proto.Udp, port) : null;
    }

    /// <summary>解析注册表规则串，如 v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=8080|Name=...|</summary>
    public static FirewallRule? ParseRegistryRule(string value)
    {
        if (!value.Contains(Prefix, StringComparison.Ordinal)) return null;
        var parts = value.Split('|');
        string? Get(string k) => parts.FirstOrDefault(p => p.StartsWith(k + "=", StringComparison.OrdinalIgnoreCase))?[(k.Length + 1)..];
        if (ParseName(Get("Name")) is not { } rule) return null;
        bool ok = Get("Action") == "Block" && Get("Active") == "TRUE" && Get("Dir") == "In"
            && Get("Protocol") == (rule.Proto == Proto.Tcp ? "6" : "17") && Get("LPort") == rule.Port.ToString();
        return ok ? rule : null;
    }

    /// <summary>从全部防火墙规则里挑出本程序的，去重并按端口排序。和端口当前有没有程序在用无关。</summary>
    public static List<FirewallRule> OwnRules(IEnumerable<string> registryValues) =>
        [.. registryValues.Select(ParseRegistryRule).OfType<FirewallRule>().Distinct().OrderBy(r => r.Port).ThenBy(r => r.Proto)];

    /// <summary>读取本程序的封锁规则；读取失败返回 null，不能当成“没有规则”。</summary>
    public static List<FirewallRule>? ReadOwnRules()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(RulesKey);
            return key is null ? null : OwnRules(key.GetValueNames().Select(n => key.GetValue(n)).OfType<string>());
        }
        catch (Exception e) when (e is UnauthorizedAccessException or System.Security.SecurityException or IOException) { return null; }
    }
}

public static class AutoStart
{
    public const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run", ValueName = "WinProPort";
    public static string Command(string exe) => $"\"{exe}\" --tray";

    /// <param name="root">默认 HKCU；测试时传入临时子键，不碰真实自启项。</param>
    public static bool IsEnabled(string exe, RegistryKey? root = null, string keyPath = KeyPath)
    {
        using var k = (root ?? Registry.CurrentUser).OpenSubKey(keyPath);
        return string.Equals(k?.GetValue(ValueName) as string, Command(exe), StringComparison.OrdinalIgnoreCase);
    }

    public static void Set(bool on, string exe, RegistryKey? root = null, string keyPath = KeyPath)
    {
        using var k = (root ?? Registry.CurrentUser).CreateSubKey(keyPath);
        if (on) k.SetValue(ValueName, Command(exe));
        else k.DeleteValue(ValueName, false);
    }
}

public static class Elevation
{
    /// <summary>弹 UAC 以管理员身份运行并等待退出码；用户取消返回 null。</summary>
    public static async Task<int?> RunAsync(string exe, string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden };
        foreach (var a in args) psi.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(psi);
            if (p is null) return -1;
            await p.WaitForExitAsync().ConfigureAwait(false);
            return p.ExitCode;
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return null; }
        catch (Win32Exception e) { DiagLog.Write("提权启动失败：" + e.Message); return -1; }
    }
}
