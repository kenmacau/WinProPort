namespace WinProPort;

/// <summary>时间线上的每小时柱状图：上方是打开次数，下方是关闭次数，点一下只看这个小时。</summary>
public sealed class HourBars : FrameworkElement
{
    private static Brush B(byte r, byte g, byte b, byte a = 255) { var x = new SolidColorBrush(Color.FromArgb(a, r, g, b)); x.Freeze(); return x; }
    private static readonly Brush Open = B(53, 194, 255), Close = B(84, 102, 133), Risk = B(255, 92, 108), Muted = B(138, 154, 179), Text = B(230, 237, 247),
        Sel = B(53, 194, 255, 40), Hov = B(255, 255, 255, 14);
    private static readonly Pen Axis = new(B(42, 57, 82), 1);
    private DateTime _start;
    private int[] _open = [], _close = [], _risk = [];
    private int _hover = -1;
    public int Selected { get; private set; } = -1;
    public event Action? SelectionChanged;

    public void SetData(DateTime startLocal, int hours, IEnumerable<HistoryEvent> events)
    {
        (_start, _open, _close, _risk) = (startLocal, new int[hours], new int[hours], new int[hours]);
        if (Selected >= hours) Selected = -1;
        foreach (var e in events)
        {
            int i = (int)Math.Floor((e.TimeUtc.ToLocalTime() - startLocal).TotalHours);
            if (i < 0 || i >= hours) continue;
            if (e.Kind == EventKind.Opened) { _open[i]++; if (e.Risk == RiskLevel.High) _risk[i]++; }
            else if (e.Kind == EventKind.Closed) _close[i]++;
        }
        InvalidateVisual();
    }

    public void ClearSelection() { Selected = -1; InvalidateVisual(); }

    protected override void OnRender(DrawingContext dc)
    {
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(RenderSize));
        int n = _open.Length;
        if (n == 0) return;
        double w = ActualWidth / n, labelH = 20, topPad = 18, mid = topPad + (ActualHeight - labelH - topPad) * 0.68, up = mid - topPad, down = ActualHeight - labelH - mid;
        double max = Math.Max(4, Math.Max(_open.Max(), _close.Max())), dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        int every = n <= 24 ? 1 : new[] { 1, 2, 3, 4, 6, 12, 24 }.FirstOrDefault(s => s * w >= 36, 24); // 看好几天时柱子很窄，隔几小时写一次，零点写日期
        for (int i = 0; i < n; i++)
        {
            double x = i * w, bw = Math.Min(w * 0.56, 34), bx = x + (w - bw) / 2;
            if (i == Selected || i == _hover) dc.DrawRoundedRectangle(i == Selected ? Sel : Hov, null, new Rect(x + 1, 0, w - 2, ActualHeight), 5, 5);
            double ho = _open[i] == 0 ? 0 : Math.Max(3, up * _open[i] / max), hc = _close[i] == 0 ? 0 : Math.Max(3, down * _close[i] / max);
            if (ho > 0) dc.DrawRoundedRectangle(Open, null, new Rect(bx, mid - ho, bw, ho), 2, 2);
            if (hc > 0) dc.DrawRoundedRectangle(Close, null, new Rect(bx, mid + 1, bw, hc), 2, 2);
            if (_risk[i] > 0) dc.DrawEllipse(Risk, null, new(bx + bw, mid - ho), 4, 4);
            if (_open[i] > 0 && (n <= 24 || w >= 16)) Draw(dc, _open[i].ToString(), x + w / 2, mid - ho - 16, 11, Text, dpi);
            var t = _start.AddHours(i);
            if (t.Hour % every == 0) Draw(dc, n > 24 && t.Hour == 0 ? t.ToString("MM-dd", L.Culture) : L.T("HourTick", t.Hour), x + w / 2, ActualHeight - 16, 11, Muted, dpi);
        }
        dc.DrawLine(Axis, new(0, mid + 0.5), new(ActualWidth, mid + 0.5));
    }

    private static void Draw(DrawingContext dc, string s, double cx, double y, double size, Brush b, double dpi)
    {
        var ft = new FormattedText(s, L.Culture, FlowDirection.LeftToRight, Live.Face, size, b, dpi);
        dc.DrawText(ft, new(cx - ft.Width / 2, y));
    }

    private int At(MouseEventArgs e) => _open.Length == 0 ? -1 : Math.Clamp((int)(e.GetPosition(this).X / ActualWidth * _open.Length), 0, _open.Length - 1);
    protected override void OnMouseMove(MouseEventArgs e)
    {
        int h = At(e);
        if (h == _hover) return;
        _hover = h;
        Cursor = Cursors.Hand;
        ToolTip = h < 0 ? null : L.T("BarTip", _start.AddHours(h).ToString(L.T("HourFormat"), L.Culture), _open[h], _risk[h], _close[h]);
        InvalidateVisual();
    }
    protected override void OnMouseLeave(MouseEventArgs e) { _hover = -1; InvalidateVisual(); }
    protected override void OnMouseLeftButtonUp(MouseButtonEventArgs e)
    {
        int h = At(e);
        Selected = h == Selected ? -1 : h;
        InvalidateVisual();
        SelectionChanged?.Invoke();
    }
}
