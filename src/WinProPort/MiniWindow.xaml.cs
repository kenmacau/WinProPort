using System.Windows.Interop;
using System.Windows.Threading;

namespace WinProPort;

public partial class MiniWindow : Window
{
    private readonly AppSettings _settings;
    private readonly Action _save, _open;
    private readonly nint _handle;
    private readonly DispatcherTimer _settle;
    private bool _dragging;

    public MiniWindow(AppSettings settings, Action save, Action open)
    {
        InitializeComponent();
        (_settings, _save, _open) = (settings, save, open);
        ApplyPin();
        Shell.MouseLeftButtonDown += Shell_Down;
        // 显示器变化时会连续来好几条消息，等稳定后再处理一次
        _settle = new(TimeSpan.FromSeconds(0.4), DispatcherPriority.Normal, (_, _) => { _settle!.Stop(); Restore(); }, Dispatcher) { IsEnabled = false };
        _handle = new WindowInteropHelper(this).EnsureHandle(); // 先建好窗口再定位，显示出来时已在正确位置
        HwndSource.FromHwnd(_handle)!.AddHook(Hook);
        Restore();
        IsVisibleChanged += (_, _) => { if (IsVisible) Restore(); };
    }

    private nint Hook(nint hwnd, int msg, nint w, nint l, ref bool handled)
    {
        // 分辨率或显示器变化、工作区变化（任务栏移动等）、缩放变化
        if (msg is 0x7E or 0x2E0 || (msg == 0x1A && w == 0x2F))
        {
            _settle.Stop();
            _settle.Start();
        }
        return 0;
    }

    /// <summary>
    /// 放回用户最后一次拖到的位置，看不见时拉回最近的显示器。
    /// 每次都从保存的位置算起，且不改动它，所以显示器临时断开又接回后会回到原处。
    /// </summary>
    private void Restore()
    {
        if (_dragging || Win32.Screens() is not { Count: > 0 } screens) return;
        MoveTo(MiniPlacement.Restore(_settings.MiniLeft, _settings.MiniTop, _settings.MiniScale, Width, Height, screens));
    }

    /// <summary>松手后：拉回可见范围，靠近边缘就贴边，然后记住这个位置。</summary>
    private void Settle()
    {
        if (Win32.Screens() is { Count: > 0 } screens && Win32.GetWindowRect(_handle, out var r))
            MoveTo(MiniPlacement.Fit(Win32.Px(r), Width, Height, screens, true));
        if (!Win32.GetWindowRect(_handle, out r)) return;
        double scale = Win32.GetDpiForWindow(_handle) / 96.0;
        (_settings.MiniLeft, _settings.MiniTop, _settings.MiniScale) = (r.Left / scale, r.Top / scale, scale);
    }

    /// <summary>跨到缩放不同的显示器时，系统会顺带调整窗口大小和位置，所以最多补一次。</summary>
    private void MoveTo((int X, int Y) p)
    {
        for (int i = 0; i < 2; i++)
        {
            if (Win32.GetWindowRect(_handle, out var r) && (r.Left, r.Top) == p) return;
            Win32.SetWindowPos(_handle, 0, p.X, p.Y, 0, 0, 0x1 | 0x4 | 0x10); // 不改大小、不改层级、不激活
        }
    }

    /// <summary>上次的位置可能在已拔掉的显示器上。</summary>
    public static bool OnScreen(double l, double t, double w, double h) =>
        double.IsFinite(l) && double.IsFinite(t)
        && l + w * 0.5 > SystemParameters.VirtualScreenLeft && l + w * 0.5 < SystemParameters.VirtualScreenLeft + SystemParameters.VirtualScreenWidth
        && t >= SystemParameters.VirtualScreenTop - 1 && t + Math.Min(h, 60) <= SystemParameters.VirtualScreenTop + SystemParameters.VirtualScreenHeight;

    private void Shell_Down(object sender, MouseButtonEventArgs e)
    {
        var (l, t) = (Left, Top);
        _dragging = true;
        try { DragMove(); } // 松开鼠标后才返回：没有移动就当作点击
        finally { _dragging = false; }
        if (Math.Abs(Left - l) < 2 && Math.Abs(Top - t) < 2) _open();
        else
        {
            Settle();
            _save();
        }
    }

    private void Pin_Click(object sender, RoutedEventArgs e)
    {
        _settings.MiniTopmost = !_settings.MiniTopmost;
        ApplyPin();
        _save();
    }

    private void ApplyPin()
    {
        Topmost = _settings.MiniTopmost;
        Pin.Content = Topmost ? "\uE77A" : "\uE718";
        Pin.ToolTip = Topmost ? "已置顶，点击取消" : "点击置顶";
        Pin.Foreground = (Brush)FindResource(Topmost ? "Accent" : "Muted");
    }

    private void Close_Click(object sender, RoutedEventArgs e)
    {
        _settings.MiniVisible = false;
        _save();
        Hide();
    }

    public void Show(Stats s, AlertInfo? last, AlertState state, bool error)
    {
        string key = error || s.High > 0 ? "Bad" : s.New > 0 ? "Warn" : "Good";
        Dot.Fill = (Brush)FindResource(key);
        Shell.BorderBrush = key == "Good" ? new SolidColorBrush(Color.FromRgb(0x2C, 0x3D, 0x5C)) : (Brush)FindResource(key);
        Status.Text = error ? "扫描出错" : $"监听 {s.Listen} · 新增 {s.New} · 可疑 {s.High}";
        if (last is null)
        {
            Line1.Text = "本次运行还没有新端口";
            Line2.Text = $"活动连接 {s.Connections} 个";
            return;
        }
        var r = last.Main;
        Line1.Text = $"{(r.Proto == Proto.Tcp ? "TCP" : "UDP")} {r.Port} · {r.Process.Name} · {state switch { AlertState.Trusted => "已信任", AlertState.Known => "已知", AlertState.Closed => r.Risk.Label + "（已关闭）", _ => r.Risk.Label }}";
        Line2.Text = $"{last.DetectedUtc.ToLocalTime():HH:mm:ss} 打开 · {AddressText.ScopeLabel(r.Scope)} · {r.Process.PathOrNote}";
    }
}
