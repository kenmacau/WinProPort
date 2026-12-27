namespace WinProPort.Core;

/// <summary>屏幕上的矩形，物理像素。副屏在主屏左边或上边时坐标为负。</summary>
public readonly record struct PxRect(int Left, int Top, int Right, int Bottom)
{
    public long Overlap(PxRect o) =>
        Math.Max(0L, Math.Min(Right, o.Right) - Math.Max(Left, o.Left)) * Math.Max(0L, Math.Min(Bottom, o.Bottom) - Math.Max(Top, o.Top));

    /// <summary>两个矩形之间距离的平方；相交或相邻为 0。</summary>
    public double Distance(PxRect o)
    {
        double x = Math.Max(0L, Math.Max((long)o.Left - Right, (long)Left - o.Right)), y = Math.Max(0L, Math.Max((long)o.Top - Bottom, (long)Top - o.Bottom));
        return x * x + y * y;
    }
}

/// <param name="Work">工作区，不含任务栏。</param>
/// <param name="Scale">缩放，1.5 表示 150%。</param>
public readonly record struct ScreenArea(PxRect Bounds, PxRect Work, double Scale);

/// <summary>
/// 悬浮窗的位置计算，全部用物理像素：各显示器缩放不同时，只有物理像素能唯一确定一个位置。
/// 屏幕列表里主屏排第一。
/// </summary>
public static class MiniPlacement
{
    /// <summary>离工作区边缘这么近就贴上去；以及默认位置离边角的距离。都是缩放前的数值。</summary>
    public const double SnapDistance = 20, DefaultMargin = 16;

    /// <summary>把位置拉回最合适的显示器工作区内；snap 为 true 时靠近边缘就贴边。返回左上角。</summary>
    /// <param name="width">缩放前的窗口宽度；高度同。</param>
    public static (int X, int Y) Fit(PxRect at, double width, double height, IReadOnlyList<ScreenArea> screens, bool snap)
    {
        var s = Nearest(at, screens);
        double near = snap ? SnapDistance * s.Scale : 0;
        return (Axis(at.Left, Px(width, s.Scale), s.Work.Left, s.Work.Right, near), Axis(at.Top, Px(height, s.Scale), s.Work.Top, s.Work.Bottom, near));
    }

    /// <summary>快捷键小窗口：放在这个点所在的显示器上，水平居中，离工作区顶部约四分之一。返回左上角。</summary>
    public static (int X, int Y) Upper(int x, int y, double width, IReadOnlyList<ScreenArea> screens)
    {
        var s = Nearest(new(x, y, x + 1, y + 1), screens);
        int w = Px(width, s.Scale);
        return (Math.Max(s.Work.Left, s.Work.Left + (s.Work.Right - s.Work.Left - w) / 2), s.Work.Top + (s.Work.Bottom - s.Work.Top) / 4);
    }

    /// <summary>重叠最多的显示器；完全在屏幕外时取最近的。</summary>
    private static ScreenArea Nearest(PxRect at, IReadOnlyList<ScreenArea> screens) =>
        screens.OrderByDescending(s => at.Overlap(s.Bounds)).ThenBy(s => at.Distance(s.Bounds)).First();

    private static int Axis(int pos, int size, int min, int max, double near)
    {
        int last = Math.Max(min, max - size); // 工作区比窗口还小时靠左上
        pos = Math.Clamp(pos, min, last);
        return pos - min <= near ? min : last - pos <= near ? last : pos;
    }

    private static int Px(double v, double scale) => (int)Math.Round(v * scale);

    private static PxRect Rect(double left, double top, double width, double height, double scale)
    {
        int x = Px(left, scale), y = Px(top, scale);
        return new(x, y, x + Px(width, scale), y + Px(height, scale));
    }

    /// <summary>
    /// 从保存的数值得出应在的位置（已保证可见）。没保存过或数值离谱时放在主屏右下角。
    /// 旧设置没有记录缩放，只能逐个显示器试，取窗口中心正好落在该显示器里的；都不符合就按主屏缩放算，再拉回可见范围。
    /// </summary>
    public static (int X, int Y) Restore(double? left, double? top, double? scale, double width, double height, IReadOnlyList<ScreenArea> screens)
    {
        var main = screens[0];
        if (left is not { } l || top is not { } t || !(Math.Abs(l) < 1e6 && Math.Abs(t) < 1e6))
            return Fit(Rect((main.Work.Right / main.Scale) - width - DefaultMargin, (main.Work.Bottom / main.Scale) - height - DefaultMargin, width, height, main.Scale), width, height, screens, false);
        if (scale is not (>= 0.5 and <= 10))
        {
            scale = main.Scale;
            foreach (var s in screens)
            {
                var r = Rect(l, t, width, height, s.Scale);
                int cx = r.Left + (r.Right - r.Left) / 2, cy = r.Top + (r.Bottom - r.Top) / 2;
                if (cx < s.Bounds.Left || cx >= s.Bounds.Right || cy < s.Bounds.Top || cy >= s.Bounds.Bottom) continue;
                scale = s.Scale;
                break;
            }
        }
        return Fit(Rect(l, t, width, height, scale.Value), width, height, screens, false);
    }
}
