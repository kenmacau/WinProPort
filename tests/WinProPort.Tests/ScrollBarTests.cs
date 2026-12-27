using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;

namespace WinProPort.Tests;

/// <summary>滚动条能不能用鼠标抓住。用成品的 Theme.xaml 排版，不打开窗口。</summary>
public static class ScrollBarTests
{
    private const double Shortest = 40, Widest = 24;

    /// <summary>WPF 控件要在 STA 线程上建。</summary>
    private static void Ui(Action act)
    {
        Exception? error = null;
        var t = new Thread(() => { try { act(); } catch (Exception e) { error = e; } });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        if (error != null) throw new AssertException(error is AssertException ? error.Message : error.ToString());
    }

    /// <summary>一根独立的滚动条：轨道 length 长，一屏 view 行，共 rows 行。</summary>
    private static ScrollBar Bar(Orientation o, double length, double view, double rows)
    {
        var bar = new ScrollBar { Orientation = o, ViewportSize = view, Maximum = rows - view };
        var host = new Grid { Resources = Theme() };
        host.Children.Add(bar);
        if (o == Orientation.Vertical) { bar.Height = length; bar.HorizontalAlignment = HorizontalAlignment.Left; }
        else { bar.Width = length; bar.VerticalAlignment = VerticalAlignment.Top; }
        Lay(host);
        return bar;
    }

    private static ResourceDictionary Theme() => (ResourceDictionary)Application.LoadComponent(new Uri("/WinProPort;component/Theme.xaml", UriKind.Relative));

    private static void Lay(FrameworkElement e, double w = 900, double h = 900)
    {
        e.Measure(new Size(w, h));
        e.Arrange(new Rect(0, 0, w, h));
        e.UpdateLayout();
    }

    private static IEnumerable<DependencyObject> Tree(DependencyObject o)
    {
        yield return o;
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(o); i++)
            foreach (var c in Tree(VisualTreeHelper.GetChild(o, i))) yield return c;
    }

    private static bool Vertical(ScrollBar b) => b.Orientation == Orientation.Vertical;
    private static double Long(ScrollBar b) => Vertical(b) ? b.ActualHeight : b.ActualWidth;
    private static double Across(ScrollBar b) => Vertical(b) ? b.ActualWidth : b.ActualHeight;

    /// <summary>点在这里是不是抓住滑块。</summary>
    private static bool OnThumb(ScrollBar b, double along, double across)
    {
        var d = VisualTreeHelper.HitTest(b, Vertical(b) ? new Point(across, along) : new Point(along, across))?.VisualHit;
        for (; d is Visual; d = VisualTreeHelper.GetParent(d)) if (d is Thumb) return true;
        return false;
    }

    /// <summary>沿着滚动条中线，能抓住滑块的那一段。</summary>
    private static (double From, double To) Grab(ScrollBar b)
    {
        double from = -1, to = -1;
        for (double p = 0.25; p < Long(b); p += 0.5)
            if (OnThumb(b, p, Across(b) / 2)) { if (from < 0) from = p - 0.25; to = p + 0.25; }
        return (from, to);
    }

    private static void EachWay(Action<Orientation> act) => Ui(() =>
    {
        var bad = new List<string>();
        foreach (var o in new[] { Orientation.Vertical, Orientation.Horizontal })
            try { act(o); } catch (AssertException e) { bad.Add($"{(o == Orientation.Vertical ? "竖向" : "横向")}：{e.Message}"); }
        Assert.True(bad.Count == 0, string.Join("；", bad));
    });

    [Test("滚动条：记录再多，滑块能抓住的长度也不低于 40；最顶、中间、最底都一样，两头能到头")]
    public static void Length() => EachWay(o =>
    {
        foreach (double rows in new[] { 3000, 100, 100000 })
        {
            var b = Bar(o, 470, 14, rows);
            foreach (double at in new[] { 0, 0.5, 1 })
            {
                b.Value = b.Maximum * at;
                b.UpdateLayout();
                var (from, to) = Grab(b);
                Assert.True(from >= 0 && to - from >= Shortest, $"{rows} 行、位置 {at:P0} 时只有 {to - from:0.#} 能抓住");
                if (at == 0) Assert.True(from < 1, $"{rows} 行时到不了顶，差 {from:0.#}");
                if (at == 1) Assert.True(Long(b) - to < 1, $"{rows} 行时到不了底，差 {Long(b) - to:0.#}");
            }
        }
    });

    [Test("滚动条：整个宽度都能抓住滑块，包括左右（上下）两边的边缘")]
    public static void Edges() => EachWay(o =>
    {
        var b = Bar(o, 470, 14, 100);
        var (from, to) = Grab(b);
        double mid = (from + to) / 2, w = Across(b);
        var miss = Enumerable.Range(0, (int)(w * 2)).Select(i => i / 2.0 + 0.1).Append(w - 0.1).Where(x => !OnThumb(b, mid, x)).ToList();
        Assert.True(miss.Count == 0, $"总宽 {w}，这些位置抓不住：{string.Join(" ", miss.Select(x => x.ToString("0.#")))}");
        Assert.True(w is >= 14 and <= Widest, $"总宽 {w}");
    });

    [Test("滚动条：拖动时滑块跟着鼠标走，不跳，能拖到头")]
    public static void Drag() => EachWay(o =>
    {
        var b = Bar(o, 470, 14, 3000);
        var thumb = b.Track.Thumb;
        double move = 0, start = Grab(b).From;
        void By(double d)
        {
            move += d;
            thumb.RaiseEvent(new DragDeltaEventArgs(Vertical(b) ? 0 : d, Vertical(b) ? d : 0) { RoutedEvent = Thumb.DragDeltaEvent });
            b.UpdateLayout();
        }
        for (int i = 0; i < 40; i++)
        {
            By(10);
            Assert.True(Math.Abs(Grab(b).From - start - move) <= 1, $"鼠标走了 {move}，滑块走了 {Grab(b).From - start:0.#}");
        }
        By(1000);
        Assert.Equal(b.Maximum, b.Value, "拖到底");
        By(-3000);
        Assert.Equal(0.0, b.Value, "拖到顶");
    });

    [Test("滚动条：地方很小时滑块跟着缩短，仍然看得见、两边留有余地")]
    public static void Tiny() => EachWay(o =>
    {
        foreach (double length in new[] { 25, 40, 60 })
        {
            var b = Bar(o, length, 1, 400);
            var (from, to) = Grab(b);
            Assert.True(from >= 0 && to - from >= length * 0.4 && to - from < length * 0.9, $"轨道 {length}，滑块 {to - from:0.#}");
        }
    });

    [Test("滚动条：真的表格里有 3000 行、很多列时，竖向和横向都抓得住")]
    public static void InGrid() => Ui(() =>
    {
        var g = new DataGrid { ItemsSource = Enumerable.Range(0, 3000).Select(i => new { Row = i }).ToList() };
        for (int i = 0; i < 8; i++) g.Columns.Add(new DataGridTextColumn { Header = "列", Width = 700, Binding = new System.Windows.Data.Binding("Row") });
        var host = new Grid { Resources = Theme() };
        host.Children.Add(g);
        Lay(host);
        var bars = Tree(g).OfType<ScrollBar>().Where(b => b.Visibility == Visibility.Visible).ToList();
        Assert.Equal(2, bars.Count, "竖向和横向各一根");
        foreach (var b in bars)
        {
            var (from, to) = Grab(b);
            double w = Across(b);
            Assert.True(from >= 0 && to - from >= Shortest && OnThumb(b, (from + to) / 2, 0.1) && OnThumb(b, (from + to) / 2, w - 0.1), $"{b.Orientation} 能抓住的长度 {to - from:0.#}，总宽 {w}");
        }
    });
}
