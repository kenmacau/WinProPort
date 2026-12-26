using System.Runtime.InteropServices;

namespace WinProPort;

internal static unsafe partial class Win32
{
    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool AllowSetForegroundWindow(int pid);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetForegroundWindow(nint h);

    [LibraryImport("user32.dll", EntryPoint = "RegisterWindowMessageW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint RegisterWindowMessage(string s);

    [LibraryImport("user32.dll")]
    internal static partial nint MonitorFromWindow(nint h, uint flags);

    [LibraryImport("user32.dll", EntryPoint = "GetMonitorInfoW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetMonitorInfo(nint m, ref MonitorInfo mi);

    [LibraryImport("user32.dll")]
    internal static partial uint GetDpiForWindow(nint h);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EnumDisplayMonitors(nint dc, nint clip, delegate* unmanaged<nint, nint, Rect*, nint, int> callback, nint data);

    [LibraryImport("shcore.dll")]
    private static partial int GetDpiForMonitor(nint m, int type, out uint x, out uint y);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetWindowPos(nint h, nint after, int x, int y, int w, int ht, uint flags);

    [UnmanagedCallersOnly]
    private static int AddMonitor(nint monitor, nint dc, Rect* rect, nint list)
    {
        ((List<nint>)GCHandle.FromIntPtr(list).Target!).Add(monitor);
        return 1;
    }

    /// <summary>所有显示器，主屏排第一。锁屏或远程断开时可能一个都没有。</summary>
    internal static List<ScreenArea> Screens()
    {
        var handles = new List<nint>();
        var pin = GCHandle.Alloc(handles);
        try { EnumDisplayMonitors(0, 0, &AddMonitor, GCHandle.ToIntPtr(pin)); }
        finally { pin.Free(); }
        var list = new List<ScreenArea>();
        foreach (var m in handles)
        {
            var mi = new MonitorInfo { Size = sizeof(MonitorInfo) };
            if (!GetMonitorInfo(m, ref mi)) continue;
            double scale = GetDpiForMonitor(m, 0, out uint dpi, out _) == 0 ? dpi / 96.0 : 1;
            var area = new ScreenArea(Px(mi.Monitor), Px(mi.Work), scale);
            if ((mi.Flags & 1) != 0) list.Insert(0, area);
            else list.Add(area);
        }
        return list;
    }

    internal static PxRect Px(Rect r) => new(r.Left, r.Top, r.Right, r.Bottom);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetWindowRect(nint h, out Rect r);

    [LibraryImport("shell32.dll")]
    internal static partial nint SHAppBarMessage(uint msg, ref AppBarData data);

    [LibraryImport("dwmapi.dll")]
    internal static partial int DwmSetWindowAttribute(nint h, uint attr, in int value, uint size);

    [LibraryImport("shell32.dll", EntryPoint = "Shell_NotifyIconW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ShellNotifyIcon(uint msg, NotifyIconData* data);

    [LibraryImport("shell32.dll", EntryPoint = "ExtractIconExW", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint ExtractIconEx(string file, int index, nint* large, nint* small, uint count);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DestroyIcon(nint h);

    [LibraryImport("user32.dll")]
    internal static partial nint CreateIconFromResourceEx(byte* bits, uint size, [MarshalAs(UnmanagedType.Bool)] bool icon, uint ver, int cx, int cy, uint flags);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetProcessWorkingSetSize(nint process, nint min, nint max);

    [LibraryImport("user32.dll")]
    internal static partial int GetSystemMetrics(int i);

    [StructLayout(LayoutKind.Sequential)]
    internal struct Rect { public int Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MonitorInfo { public int Size; public Rect Monitor, Work; public uint Flags; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MinMaxInfo { public int ReservedX, ReservedY, MaxW, MaxH, MaxX, MaxY, MinTrackW, MinTrackH, MaxTrackW, MaxTrackH; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AppBarData { public int Size; public nint Hwnd; public uint Callback, Edge; public Rect Rc; public nint LParam; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct NotifyIconData
    {
        public int Size;
        public nint Hwnd;
        public uint Id, Flags, CallbackMessage;
        public nint Icon;
        public fixed char Tip[128];
        public uint State, StateMask;
        public fixed char Info[256];
        public uint Version;
        public fixed char InfoTitle[64];
        public uint InfoFlags;
        public Guid Guid;
        public nint BalloonIcon;
    }
}
