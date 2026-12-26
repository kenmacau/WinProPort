using System.Buffers.Binary;
using System.Windows.Interop;

namespace WinProPort;

/// <summary>系统托盘图标与 Windows 通知（Win11 会把气泡显示为系统通知）。必须在界面线程使用。</summary>
internal sealed unsafe class TrayIcon : IDisposable
{
    private const uint CallbackMsg = 0x8001, NimAdd = 0, NimModify = 1, NimDelete = 2, NimSetVersion = 4;
    private readonly HwndSource _window;
    private readonly uint _taskbarCreated = Win32.RegisterWindowMessage("TaskbarCreated");
    private readonly nint _normal = LoadIcon("app.ico"), _alert = LoadIcon("alert.ico");
    private string _tip = "WinProPort";
    private bool _alerting, _disposed;

    public event Action? Open, Menu, BalloonClicked, BalloonShown;

    public TrayIcon()
    {
        // 需要顶层隐藏窗口：仅消息窗口收不到 TaskbarCreated 广播
        _window = new(new HwndSourceParameters("WinProPortTray") { Width = 0, Height = 0, WindowStyle = unchecked((int)0x80000000), ExtendedWindowStyle = 0x80 });
        _window.AddHook(Hook);
        Add();
    }

    public nint Handle => _window.Handle;

    private void Add()
    {
        Send(NimAdd, 0x1 | 0x2 | 0x4 | 0x80);
        Send(NimSetVersion, 0);
    }

    public void Update(string tip, bool alerting)
    {
        if (tip == _tip && alerting == _alerting) return;
        (_tip, _alerting) = (tip, alerting);
        Send(NimModify, 0x2 | 0x4 | 0x80);
    }

    public bool Notify(string title, string text, bool warning) => Send(NimModify, 0x10, title, text, warning ? 2u : 1u);

    private bool Send(uint msg, uint flags, string title = "", string text = "", uint infoFlags = 0)
    {
        var d = new Win32.NotifyIconData
        {
            Size = sizeof(Win32.NotifyIconData), Hwnd = _window.Handle, Id = 1, Flags = flags, CallbackMessage = CallbackMsg,
            Icon = _alerting ? _alert : _normal, Version = 4, InfoFlags = infoFlags,
        };
        Copy(_tip, d.Tip, 128);
        Copy(title, d.InfoTitle, 64);
        Copy(text, d.Info, 256);
        return Win32.ShellNotifyIcon(msg, &d);
    }

    private static void Copy(string s, char* dst, int cap)
    {
        int n = Math.Min(s.Length, cap - 1);
        s.AsSpan(0, n).CopyTo(new Span<char>(dst, cap));
        dst[n] = '\0';
    }

    private nint Hook(nint hwnd, int msg, nint w, nint l, ref bool handled)
    {
        if (msg == _taskbarCreated) Add(); // 资源管理器重启后重新加图标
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

    private static nint LoadIcon(string name)
    {
        using var s = typeof(TrayIcon).Assembly.GetManifestResourceStream(name)!;
        var data = new byte[s.Length];
        s.ReadExactly(data);
        int want = Win32.GetSystemMetrics(49); // SM_CXSMICON
        int count = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(4)), best = 0;
        for (int i = 0; i < count; i++)
        {
            int size = data[6 + i * 16] == 0 ? 256 : data[6 + i * 16];
            best = i;
            if (size >= want) break;
        }
        var e = data.AsSpan(6 + best * 16);
        uint len = BinaryPrimitives.ReadUInt32LittleEndian(e[8..]), off = BinaryPrimitives.ReadUInt32LittleEndian(e[12..]);
        fixed (byte* p = data) return Win32.CreateIconFromResourceEx(p + off, len, true, 0x30000, want, want, 0);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Send(NimDelete, 0);
        _window.Dispose();
        Win32.DestroyIcon(_normal);
        Win32.DestroyIcon(_alert);
    }
}
