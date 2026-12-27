using System.Buffers.Binary;
using System.Windows.Interop;

namespace WinProPort;

/// <summary>
/// 系统托盘图标与 Windows 通知（Win11 会把气泡显示为系统通知）。必须在界面线程使用。
/// 窗口和它的消息（点击、资源管理器重启）留在界面线程；Shell_NotifyIcon 要等资源管理器响应，全部交给 TrayQueue 的线程。
/// 图标归属看窗口句柄，不看是哪个线程调用的，所以换线程不影响消息。
/// </summary>
internal sealed unsafe class TrayIcon : ITrayShell, IDisposable
{
    private const uint CallbackMsg = 0x8001, NimAdd = 0, NimModify = 1, NimDelete = 2, NimSetVersion = 4;
    private readonly HwndSource _window;
    private readonly uint _taskbarCreated = Win32.RegisterWindowMessage("TaskbarCreated");
    /// <summary>按 TrayLevel 的顺序：蓝、黄、红。</summary>
    private readonly nint[] _icons = [LoadIcon("app.ico"), LoadIcon("notice.ico"), LoadIcon("alert.ico")];
    private readonly nint _hwnd;
    private readonly TrayQueue _queue;
    private bool _disposed;

    public event Action? Open, Menu, BalloonClicked, BalloonShown;

    public TrayIcon()
    {
        // 需要顶层隐藏窗口：仅消息窗口收不到 TaskbarCreated 广播
        _window = new(new HwndSourceParameters("WinProPortTray") { Width = 0, Height = 0, WindowStyle = unchecked((int)0x80000000), ExtendedWindowStyle = 0x80 });
        _window.AddHook(Hook);
        _hwnd = _window.Handle;
        _queue = new(this, DiagLog.Write);
        _queue.Start();
    }

    public nint Handle => _hwnd;

    public void Update(string tip, TrayLevel level, bool now = false) => _queue.Update(tip, level, now);

    /// <returns>是否已排队，不代表已经显示。</returns>
    public bool Notify(string title, string text, bool warning) => _queue.Notify(title, text, warning);

    // ---------- 以下五个只在托盘线程上执行 ----------

    bool ITrayShell.Add(string tip, TrayLevel level)
    {
        bool ok = Send(NimAdd, 0x1 | 0x2 | 0x4 | 0x80, tip, level);
        Send(NimSetVersion, 0);
        return ok;
    }

    bool ITrayShell.Update(string tip, TrayLevel level) => Send(NimModify, 0x2 | 0x4 | 0x80, tip, level);

    bool ITrayShell.Notify(string title, string text, bool warning) => Send(NimModify, 0x10, title: title, text: text, infoFlags: warning ? 2u : 1u);

    void ITrayShell.Remove() => Send(NimDelete, 0);

    void ITrayShell.Release()
    {
        foreach (var i in _icons) Win32.DestroyIcon(i);
    }

    private bool Send(uint msg, uint flags, string tip = "", TrayLevel level = TrayLevel.Normal, string title = "", string text = "", uint infoFlags = 0)
    {
        var d = new Win32.NotifyIconData
        {
            Size = sizeof(Win32.NotifyIconData), Hwnd = _hwnd, Id = 1, Flags = flags, CallbackMessage = CallbackMsg,
            Icon = _icons[(int)level], Version = 4, InfoFlags = infoFlags,
        };
        Copy(tip, d.Tip, 128);
        Copy(title, d.InfoTitle, 64);
        Copy(text, d.Info, 256);
        return Win32.ShellNotifyIcon(msg, &d);
    }

    private static void Copy(string s, char* dst, int cap)
    {
        s = Toast.Cut(s, cap - 1); // 正常情况下调用方已经安排好长度，这里只是兜底
        int n = s.Length;
        s.AsSpan().CopyTo(new Span<char>(dst, cap));
        dst[n] = '\0';
    }

    private nint Hook(nint hwnd, int msg, nint w, nint l, ref bool handled)
    {
        if (_disposed) return 0; // 退出时等托盘线程的那一小段时间里，不再响应点击
        if (msg == _taskbarCreated) _queue.AddAgain(); // 资源管理器重启后重新加图标
        else if (msg == CallbackMsg)
        {
            handled = true;
            switch ((int)(l & 0xFFFF))
            {
                case 0x400 or 0x401: Open?.Invoke(); break;   // 单击 / 键盘选择
                case 0x7B: Menu?.Invoke(); break;             // 右键
                case 0x402: BalloonShown?.Invoke(); break;
                case 0x405: BalloonClicked?.Invoke(); break;
            }
        }
        return 0;
    }

    /// <summary>在鼠标处弹出只有一项的系统菜单。不靠 WPF 绘图。</summary>
    /// <returns>用户是否选了这一项。</returns>
    public bool PopupMenu(string item)
    {
        nint menu = Win32.CreatePopupMenu();
        try
        {
            Win32.AppendMenu(menu, 0, 1, item);
            Win32.GetCursorPos(out var p);
            return Win32.TrackPopupMenuEx(menu, 0x100 | 0x2, p.X, p.Y, _hwnd, 0) == 1; // TPM_RETURNCMD | TPM_RIGHTBUTTON
        }
        finally { Win32.DestroyMenu(menu); }
    }

    private static nint LoadIcon(string name)
    {
        using var s = typeof(TrayIcon).Assembly.GetManifestResourceStream(name)!;
        var data = new byte[s.Length];
        s.ReadExactly(data);
        int want = Win32.GetSystemMetrics(49); // SM_CXSMICON
        int best = IconSize.Cover(IconSize.Read(data), want);
        var e = data.AsSpan(6 + best * 16);
        uint len = BinaryPrimitives.ReadUInt32LittleEndian(e[8..]), off = BinaryPrimitives.ReadUInt32LittleEndian(e[12..]);
        fixed (byte* p = data) return Win32.CreateIconFromResourceEx(p + off, len, true, 0x30000, want, want, 0);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        // 先停线程，再由它删图标、释放句柄，最后才能销毁窗口。资源管理器没响应时最多等 2 秒，不拦住退出
        if (_queue.Stop(TimeSpan.FromSeconds(2))) _window.Dispose();
        else DiagLog.Write("资源管理器没有响应，退出时没能删除托盘图标；鼠标经过时系统会清掉它");
    }
}
