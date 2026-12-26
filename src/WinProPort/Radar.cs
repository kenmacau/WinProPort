using System.Globalization;
using System.Windows.Threading;

namespace WinProPort;

/// <summary>
/// 端口雷达：内圈是“仅本机”，外圈是“对局域网开放”。颜色和形状表示风险，新端口有扩散波纹。
/// 只有存在新端口且可见时才跑动画，平时零开销。
/// </summary>
public sealed class Radar : FrameworkElement
{
    private sealed record Dot(RowVm Vm, Point P, double R, bool Fresh, bool New, RiskLevel Level, bool Trusted);

    private static readonly double[] Inner = [0.27, 0.42], Outer = [0.67, 0.80, 0.93];
    private static readonly Typeface Font = new("Microsoft YaHei UI");
    private static Brush B(byte r, byte g, byte b, byte a = 255) { var x = new SolidColorBrush(Color.FromArgb(a, r, g, b)); x.Freeze(); return x; }
    private static Pen P(Brush b, double w, bool dash = false) { var p = new Pen(b, w); if (dash) p.DashStyle = new DashStyle([4, 4], 0); p.Freeze(); return p; }
    private static readonly Brush InnerFill = B(53, 194, 255, 16), OuterFill = B(255, 181, 71, 10), Text = B(230, 237, 247), Muted = B(138, 154, 179), Bg = B(11, 16, 24, 215);
    private static readonly Pen Orbit = P(B(42, 57, 82), 1), Border = P(B(53, 194, 255, 150), 1.4, true), Hover = P(B(255, 255, 255), 1.6);
    private static readonly Dictionary<string, Brush> Colors = new()
    {
        ["High"] = B(255, 92, 108), ["Medium"] = B(255, 181, 71), ["Low"] = B(110, 168, 254), ["Normal"] = B(61, 220, 151), ["Trusted"] = B(120, 136, 160),
        ["Checking"] = B(200, 210, 225),
    };

    private readonly DispatcherTimer _timer;
    private readonly DateTime _t0 = DateTime.UtcNow;
    private List<Dot> _dots = [];
    private List<RowVm> _rows = [];
    private RowVm? _hover;
    private readonly ToolTip _tip = new() { Placement = System.Windows.Controls.Primitives.PlacementMode.Mouse };

    public event Action<RowVm>? Picked;

    public Radar()
    {
        _timer = new(TimeSpan.FromMilliseconds(66), DispatcherPriority.Background, (_, _) => InvalidateVisual(), Dispatcher) { IsEnabled = false };
        IsVisibleChanged += (_, _) => UpdateTimer();
        SizeChanged += (_, _) => Arrange2();
        Unloaded += (_, _) => _timer.Stop();
        ToolTip = _tip;
        ToolTipService.SetInitialShowDelay(this, 0);
    }

    public void SetRows(IEnumerable<RowVm> rows)
    {
        // 同一进程同一端口的 IPv4/IPv6 合并成一个点
        _rows = [.. rows.Where(r => r.IsListener).GroupBy(r => (r.Proto, r.Port, r.Row.Scope == BindScope.Loopback, r.Pid)).Select(g => g.OrderByDescending(r => r.Fresh).First()).OrderBy(r => r.Port)];
        Arrange2();
    }

    private double Radius => Math.Max(10, Math.Min(ActualWidth, ActualHeight) / 2 - 4);
    private Point Center => new(ActualWidth / 2, ActualHeight / 2);

    private void Arrange2()
    {
        var dots = new List<Dot>();
        Place(_rows.Where(r => r.Row.Scope == BindScope.Loopback).ToList(), Inner, dots);
        Place(_rows.Where(r => r.Row.Scope != BindScope.Loopback).ToList(), Outer, dots);
        _dots = dots;
        UpdateTimer();
        InvalidateVisual();
    }

    private void Place(List<RowVm> rows, double[] orbits, List<Dot> into)
    {
        for (int i = 0; i < rows.Count; i++)
        {
            double a = 2 * Math.PI * i / rows.Count - Math.PI / 2, r = Radius * orbits[i % orbits.Length];
            var v = rows[i];
            into.Add(new(v, new(Center.X + r * Math.Cos(a), Center.Y + r * Math.Sin(a)), v.RiskKey is "High" ? 6 : v.RiskKey is "Medium" ? 5 : 3.8,
                v.Fresh, v.IsNew, v.Level, v.Trusted));
        }
    }

    private void UpdateTimer() => _timer.IsEnabled = IsVisible && _dots.Exists(d => d.Fresh);

    protected override void OnRender(DrawingContext dc)
    {
        double r = Radius, scale = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var c = Center;
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(RenderSize));
        dc.DrawEllipse(OuterFill, Orbit, c, r, r);
        foreach (var o in Outer) dc.DrawEllipse(null, Orbit, c, r * o, r * o);
        dc.DrawEllipse(InnerFill, Border, c, r * 0.54, r * 0.54);
        foreach (var o in Inner) dc.DrawEllipse(null, Orbit, c, r * o, r * o);
        Label(dc, "本机", c, 12, Text, scale, false);

        double t = (DateTime.UtcNow - _t0).TotalSeconds;
        foreach (var d in _dots)
        {
            var brush = Colors[d.Vm.RiskKey];
            if (d.Fresh)
                for (int k = 0; k < 2; k++)
                {
                    double f = (t * 0.8 + k * 0.5) % 1;
                    dc.PushOpacity(1 - f);
                    dc.DrawEllipse(null, new Pen(brush, 2), d.P, d.R + f * 22, d.R + f * 22);
                    dc.Pop();
                }
            else if (d.New) dc.DrawEllipse(null, new Pen(brush, 1.2), d.P, d.R + 3.5, d.R + 3.5);
            if (d.Vm.RiskKey == "High")
            {
                dc.PushTransform(new RotateTransform(45, d.P.X, d.P.Y));
                dc.DrawRectangle(brush, null, new Rect(d.P.X - 5, d.P.Y - 5, 10, 10));
                dc.Pop();
            }
            else dc.DrawEllipse(brush, null, d.P, d.R, d.R);
            if (ReferenceEquals(d.Vm, _hover)) dc.DrawEllipse(null, Hover, d.P, d.R + 4, d.R + 4);
        }
        // 标签最后画，盖在点上面；优先新端口和高风险，最多 7 个以免糊成一团
        foreach (var d in _dots.Where(d => d.Fresh || d.Vm.RiskKey is "High").OrderByDescending(d => d.Fresh).Take(7))
            Label(dc, d.Vm.Port.ToString(), new(d.P.X, d.P.Y - d.R - 10), 11, Colors[d.Vm.RiskKey], scale, true);
    }

    private void Label(DrawingContext dc, string s, Point at, double size, Brush b, double dpi, bool back)
    {
        var ft = new FormattedText(s, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, Font, size, b, dpi);
        double x = Math.Clamp(at.X - ft.Width / 2, 2, Math.Max(2, ActualWidth - ft.Width - 2)), y = Math.Max(0, at.Y - ft.Height / 2);
        if (back) dc.DrawRoundedRectangle(Bg, null, new Rect(x - 3, y - 1, ft.Width + 6, ft.Height + 2), 3, 3);
        dc.DrawText(ft, new(x, y));
    }

    private RowVm? Hit(Point p) => _dots.Select(d => (d, L: (d.P - p).Length)).Where(x => x.L < 13).OrderBy(x => x.L).Select(x => x.d.Vm).FirstOrDefault();

    protected override void OnMouseMove(MouseEventArgs e)
    {
        var h = Hit(e.GetPosition(this));
        if (ReferenceEquals(h, _hover)) return;
        _hover = h;
        Cursor = h is null ? Cursors.Arrow : Cursors.Hand;
        _tip.IsOpen = false;
        if (h != null)
        {
            _tip.Content = $"{h.Proto} {h.Port} · {h.Name}\n{h.ScopeText} · {h.RiskText}\n点击定位到表格";
            _tip.IsOpen = true;
        }
        InvalidateVisual();
    }

    protected override void OnToolTipOpening(ToolTipEventArgs e) { if (_hover is null) e.Handled = true; }

    protected override void OnMouseLeave(MouseEventArgs e)
    {
        _hover = null;
        _tip.IsOpen = false;
        InvalidateVisual();
    }

    protected override void OnMouseLeftButtonUp(MouseButtonEventArgs e) { if (Hit(e.GetPosition(this)) is { } v) Picked?.Invoke(v); }
}
