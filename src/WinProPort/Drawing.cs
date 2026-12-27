using System.Windows.Interop;

namespace WinProPort;

/// <summary>
/// 用 WPF 自己的能力切换绘图方式。显卡绘图对整个进程生效，会多占内存，所以只在主窗口显示时用（见 DrawingPolicy）。
/// 悬浮窗和查端口小窗口单独固定为软件绘图，主窗口开着时也一样。
/// </summary>
internal sealed class WpfDrawing : IDrawingSystem
{
    public bool GpuReady => RenderCapability.Tier >> 16 >= 2;
    public bool Remote => Win32.GetSystemMetrics(0x1000) != 0; // SM_REMOTESESSION

    public void Use(bool gpu) => RenderOptions.ProcessRenderMode = gpu ? RenderMode.Default : RenderMode.SoftwareOnly;

    /// <summary>这个窗口始终用软件绘图。要在窗口句柄建好之后、第一次显示之前调用。</summary>
    public static void KeepSoftware(nint hwnd)
    {
        if (HwndSource.FromHwnd(hwnd)?.CompositionTarget is { } t) t.RenderMode = RenderMode.SoftwareOnly;
    }
}
