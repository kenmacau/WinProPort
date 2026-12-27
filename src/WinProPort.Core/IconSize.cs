namespace WinProPort.Core;

/// <summary>从 ico 里挑尺寸。小尺寸是单独画的简化图，不能拿大图硬缩。</summary>
public static class IconSize
{
    /// <summary>要正好铺满 want 像素（托盘）：取不小于它的最小一张，都不够大就取最大的。</summary>
    public static int Cover(IReadOnlyList<int> sizes, int want)
    {
        int best = 0;
        for (int i = 1; i < sizes.Count; i++)
            if (sizes[best] < want ? sizes[i] > sizes[best] : sizes[i] >= want && sizes[i] < sizes[best]) best = i;
        return best;
    }

    /// <summary>大小可以差一点（标题栏）：取最接近的一张，按原始像素显示，不缩放就不会发糊。一样近时取大的。</summary>
    public static int Nearest(IReadOnlyList<int> sizes, double want)
    {
        int best = 0;
        for (int i = 1; i < sizes.Count; i++)
        {
            double a = Math.Abs(sizes[i] - want), b = Math.Abs(sizes[best] - want);
            if (a < b || (a == b && sizes[i] > sizes[best])) best = i;
        }
        return best;
    }

    /// <summary>ico 目录里各张图的边长。</summary>
    public static int[] Read(ReadOnlySpan<byte> ico)
    {
        var l = new int[ico[4] | ico[5] << 8];
        for (int i = 0; i < l.Length; i++) l[i] = ico[6 + i * 16] is var s and > 0 ? s : 256;
        return l;
    }
}
