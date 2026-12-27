using System.Windows.Controls.Primitives;

namespace WinProPort;

/// <summary>
/// 滚动条的轨道：内容再多，滑块也不短于 Shortest。
/// WPF 的 Track 不看滑块的 MinHeight，只看“滚动条按钮大小”这个系统资源的一半，这里换成我们要的长度。
/// 轨道本身很短时（窗口最小、又开着详情），滑块最多占六成，留出能拖动的余地；否则 WPF 会整个不显示滑块。
/// </summary>
public sealed class LongTrack : Track
{
    /// <summary>滑块外框的长度。平时四周各留 3 像素空白，看得见的部分是 40。</summary>
    public const double Shortest = 46;

    protected override Size ArrangeOverride(Size size)
    {
        bool vertical = Orientation == Orientation.Vertical;
        double half = Math.Min(Shortest, Math.Floor((vertical ? size.Height : size.Width) * 0.6));
        var key = vertical ? SystemParameters.VerticalScrollBarButtonHeightKey : SystemParameters.HorizontalScrollBarButtonWidthKey;
        if (!Equals(Resources[key], half * 2)) Resources[key] = half * 2;
        return base.ArrangeOverride(size);
    }
}
