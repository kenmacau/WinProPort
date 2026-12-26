namespace WinProPort;

public partial class MiniWindow : Window
{
    private readonly AppSettings _settings;
    private readonly Action _save, _open;

    public MiniWindow(AppSettings settings, Action save, Action open)
    {
        InitializeComponent();
        (_settings, _save, _open) = (settings, save, open);
        var area = SystemParameters.WorkArea;
        double l = settings.MiniLeft ?? area.Right - Width - 16, t = settings.MiniTop ?? area.Bottom - Height - 16;
        (Left, Top) = OnScreen(l, t, Width, Height) ? (l, t) : (area.Right - Width - 16, area.Bottom - Height - 16);
        ApplyPin();
        Shell.MouseLeftButtonDown += Shell_Down;
    }

    /// <summary>上次的位置可能在已拔掉的显示器上。</summary>
    public static bool OnScreen(double l, double t, double w, double h) =>
        double.IsFinite(l) && double.IsFinite(t)
        && l + w * 0.5 > SystemParameters.VirtualScreenLeft && l + w * 0.5 < SystemParameters.VirtualScreenLeft + SystemParameters.VirtualScreenWidth
        && t >= SystemParameters.VirtualScreenTop - 1 && t + Math.Min(h, 60) <= SystemParameters.VirtualScreenTop + SystemParameters.VirtualScreenHeight;

    private void Shell_Down(object sender, MouseButtonEventArgs e)
    {
        var (l, t) = (Left, Top);
        DragMove(); // 松开鼠标后才返回：没有移动就当作点击
        if (Math.Abs(Left - l) < 2 && Math.Abs(Top - t) < 2) _open();
        else
        {
            (_settings.MiniLeft, _settings.MiniTop) = (Left, Top);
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
