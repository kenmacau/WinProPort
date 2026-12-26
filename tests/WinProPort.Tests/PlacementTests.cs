using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>悬浮窗位置计算。窗口 318×98（缩放前），任务栏在下方。</summary>
public static class PlacementTests
{
    private const double W = 318, H = 98;
    private static ScreenArea Screen(int l, int t, int w, int h, double scale = 1) => new(new(l, t, l + w, t + h), new(l, t, l + w, t + h - (int)(48 * scale)), scale);
    private static readonly ScreenArea Main = Screen(0, 0, 1920, 1080);
    private static PxRect At(int x, int y, double scale = 1) => new(x, y, x + (int)Math.Round(W * scale), y + (int)Math.Round(H * scale));
    private static (int, int) Drop(PxRect at, params ScreenArea[] s) => MiniPlacement.Fit(at, W, H, s, true);
    private static (int, int) Load(double? l, double? t, double? scale, params ScreenArea[] s) => MiniPlacement.Restore(l, t, scale, W, H, s);

    [Test("悬浮窗：靠近四边贴边，刚好超出距离不贴，四角同时贴")]
    public static void Snap()
    {
        const int right = 1920 - 318, bottom = 1032 - 98;
        Assert.Equal((0, 400), Drop(At(20, 400), Main)); Assert.Equal((21, 400), Drop(At(21, 400), Main));
        Assert.Equal((right, 400), Drop(At(right - 20, 400), Main)); Assert.Equal((right - 21, 400), Drop(At(right - 21, 400), Main));
        Assert.Equal((800, 0), Drop(At(800, 15), Main)); Assert.Equal((800, bottom), Drop(At(800, bottom - 15), Main), "贴任务栏上沿");
        Assert.Equal((0, 0), Drop(At(10, 10), Main)); Assert.Equal((right, bottom), Drop(At(right + 5, bottom + 5), Main));
        Assert.Equal((800, 400), Drop(At(800, 400), Main), "中间不动");
        Assert.Equal((10, 10), MiniPlacement.Fit(At(10, 10), W, H, [Main], false), "恢复位置时不额外贴边");
    }

    [Test("悬浮窗：拖出屏幕（部分、完全、很远）都回到可见范围")]
    public static void Outside()
    {
        foreach (var (x, y) in new[] { (-200, 400), (-5000, 400), (1900, 400), (9000, 9000), (800, -90), (800, 1060), (-300, -90) })
        {
            var (l, t) = Drop(At(x, y), Main);
            Assert.True(l >= 0 && t >= 0 && l + 318 <= 1920 && t + 98 <= 1032, $"({x},{y}) → ({l},{t})");
        }
    }

    [Test("悬浮窗：副屏在左侧或上方（负坐标）时，在副屏里正常贴边，不被拉回主屏")]
    public static void Negative()
    {
        var left = Screen(-1920, -200, 1920, 1080);
        var top = Screen(0, -1440, 2560, 1440);
        Assert.Equal((-1920, 100), Drop(At(-1930, 100), Main, left)); Assert.Equal((-1000, 100), Drop(At(-1000, 100), Main, left));
        Assert.Equal((-318, 100), Drop(At(-330, 100), Main, left), "贴副屏右边缘");
        Assert.Equal((500, -1440), Drop(At(500, -1435), Main, top));
        Assert.Equal((-318, 100), Drop(At(-200, 100), Main, left), "跨两屏时归到占得多的那块"); Assert.Equal((0, 100), Drop(At(-100, 100), Main, left));
        Assert.Equal((-1000, 100), Load(-1000, 100, 1, Main, left), "启动时保持副屏位置");
        Assert.Equal((0, 100), Load(-1000, 100, 1, Main), "副屏拔掉后回到主屏最近的边");
        Assert.Equal((-1000, 100), Load(-1000, 100, 1, Main, left), "接回后回到原处");
    }

    [Test("悬浮窗：缩放不同的显示器用各自的大小和贴边距离")]
    public static void Scales()
    {
        var hi = Screen(0, 0, 3840, 2160, 2);
        var lo = Screen(3840, 0, 1920, 1080);
        Assert.Equal((3840 - 636, 500), Drop(At(3840 - 636 - 40, 500, 2), hi, lo)); Assert.Equal((3840 - 636 - 41, 500), Drop(At(3840 - 636 - 41, 500, 2), hi, lo));
        // 大部分落在 100% 副屏上：按那里的大小算
        Assert.Equal((3840, 500), Drop(At(3700, 500, 2), hi, lo));
        Assert.Equal((5760 - 318, 500), Drop(At(5430, 500, 2), hi, lo));
        // 保存过缩放的位置在两块屏上都能唯一还原
        Assert.Equal((2000, 600), Load(1000, 300, 2, hi, lo)); Assert.Equal((4000, 300), Load(4000, 300, 1, hi, lo));
    }

    [Test("悬浮窗：分辨率或缩放变化后，原位置放不下就拉回来")]
    public static void Changed()
    {
        Assert.Equal((1920 - 318, 1032 - 98), Load(3500, 1900, 1, Main), "4K 换成 1080p");
        var scaled = Screen(0, 0, 1920, 1080, 1.5);
        Assert.Equal((1920 - 477, 1008 - 147), Load(1602, 934, 1, scaled), "100% 改为 150%，窗口变大仍完整可见");
        var movedBar = new ScreenArea(new(0, 0, 1920, 1080), new(0, 48, 1920, 1080), 1);
        Assert.Equal((500, 48), Load(500, 0, 1, movedBar), "任务栏移到上方");
        Assert.Equal((0, 0), Load(50, 50, 1, Screen(0, 0, 300, 140)), "工作区比窗口还小时靠左上");
    }

    [Test("悬浮窗：没保存过、数值离谱、旧设置没有缩放字段都能得到可见位置")]
    public static void Legacy()
    {
        var corner = (1920 - 318 - 16, 1032 - 98 - 16);
        foreach (var (l, t) in new (double?, double?)[] { (null, null), (5, null), (double.NaN, 5), (double.PositiveInfinity, 5), (1e300, 0) }) Assert.Equal(corner, Load(l, t, 1, Main));
        Assert.Equal((3840 - 636 - 32, 2064 - 196 - 32), Load(null, null, null, Screen(0, 0, 3840, 2160, 2)));
        Assert.Equal((800, 400), Load(800, 400, null, Main)); Assert.Equal((800, 400), Load(800, 400, 0, Main), "离谱的缩放当作没有");
        var hi = Screen(0, 0, 3840, 2160, 2);
        var lo = Screen(3840, 0, 1920, 1080);
        Assert.Equal((2000, 600), Load(1000, 300, null, hi, lo), "旧位置在 200% 主屏"); Assert.Equal((4000, 300), Load(4000, 300, null, hi, lo), "旧位置在 100% 副屏");
        Assert.Equal((0, 300), Load(-3000, 300, null, Main), "旧位置在已拔掉的副屏");
    }
}
