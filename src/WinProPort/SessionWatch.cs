using System.Runtime.InteropServices;
using System.Windows.Interop;

namespace WinProPort;

/// <summary>接收系统的会话通知（锁屏、解锁、切换用户、远程桌面断开和重连）。借用托盘的隐藏窗口，不轮询。</summary>
internal sealed class SessionWatch : IDisposable
{
    private readonly nint _hwnd;
    private readonly HwndSource _window;
    private readonly SessionState _state;
    private readonly bool _registered;

    public bool Gone => _state.Gone;
    public event Action? Changed;
    /// <summary>每条会话通知都触发，不管锁屏状态有没有变。</summary>
    public event Action? Notified;

    public SessionWatch(nint hwnd)
    {
        _hwnd = hwnd;
        _window = HwndSource.FromHwnd(hwnd)!;
        _state = new(Query() ?? false, false);
        _registered = Win32.WTSRegisterSessionNotification(hwnd, 0);
        if (!_registered) DiagLog.Write($"收不到锁屏通知，错误 {Marshal.GetLastPInvokeError()}；离开时长只按窗口有没有显示计算");
        _window.AddHook(Hook);
    }

    private nint Hook(nint h, int msg, nint w, nint l, ref bool handled)
    {
        if (msg != 0x2B1) return 0; // WM_WTSSESSION_CHANGE
        if (_state.Apply((int)w, Query)) Changed?.Invoke();
        Notified?.Invoke();
        return 0;
    }

    /// <summary>当前会话是否锁着；问不到时为 null。</summary>
    private static bool? Query()
    {
        if (!Win32.WTSQuerySessionInformation(0, -1, 25, out nint p, out int size)) return null; // WTSSessionInfoEx
        try { return size < 20 ? null : Marshal.ReadInt32(p, 16) switch { 0 => true, 1 => false, _ => null }; }
        finally { Win32.WTSFreeMemory(p); }
    }

    public void Dispose()
    {
        _window.RemoveHook(Hook);
        if (_registered) Win32.WTSUnRegisterSessionNotification(_hwnd);
    }
}
