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
