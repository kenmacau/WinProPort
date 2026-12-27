using System.Runtime.InteropServices;
using System.Windows.Interop;

namespace WinProPort;

/// <summary>
/// 自绘标题栏窗口的系统行为修正：
/// 最大化严格等于所在显示器的工作区（不盖任务栏、不裁边），并让最大化按钮支持 Win11 贴边布局菜单。
/// </summary>
internal sealed class WindowFrame
{
    private readonly Window _window;
    private readonly Button _maxButton;

    /// <summary>用户开始（true）或结束（false）拖动、改大小。中途按 Esc 或失去鼠标，系统也会发“结束”。</summary>
    public event Action<bool>? MoveSize;

    public static readonly DependencyProperty NcHoverProperty =
        DependencyProperty.RegisterAttached("NcHover", typeof(bool), typeof(WindowFrame), new PropertyMetadata(false));
    public static bool GetNcHover(DependencyObject o) => (bool)o.GetValue(NcHoverProperty);
    public static void SetNcHover(DependencyObject o, bool v) => o.SetValue(NcHoverProperty, v);

    public WindowFrame(Window window, Button maxButton)
    {
        (_window, _maxButton) = (window, maxButton);
        window.SourceInitialized += (_, _) =>
        {
            nint h = new WindowInteropHelper(window).Handle;
            HwndSource.FromHwnd(h)!.AddHook(Hook);
            Win32.DwmSetWindowAttribute(h, 20, 1, 4); // 深色边框
            Win32.DwmSetWindowAttribute(h, 33, 2, 4); // 圆角
        };
    }

    private nint Hook(nint hwnd, int msg, nint w, nint l, ref bool handled)
    {
        switch (msg)
        {
            case 0x231 or 0x232: // WM_ENTERSIZEMOVE / WM_EXITSIZEMOVE
                MoveSize?.Invoke(msg == 0x231);
                break;
            case 0x24: // WM_GETMINMAXINFO
                handled = FillMinMax(hwnd, l);
                break;
            case 0x84 when OverMaxButton(l): // WM_NCHITTEST → HTMAXBUTTON
                handled = true;
                SetNcHover(_maxButton, true);
                return 9;
            case 0x84:
            case 0x2A2: // WM_NCMOUSELEAVE
                SetNcHover(_maxButton, false);
                break;
            case 0xA1 when w == 9: // WM_NCLBUTTONDOWN
                handled = true;
                break;
            case 0xA2 when w == 9: // WM_NCLBUTTONUP
                handled = true;
                SetNcHover(_maxButton, false);
                Toggle();
                break;
        }
        return 0;
    }

    public void Toggle() => _window.WindowState = _window.WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private bool OverMaxButton(nint l)
    {
        if (!_maxButton.IsVisible || PresentationSource.FromVisual(_maxButton) is null) return false;
        var p = _maxButton.PointFromScreen(new Point((short)(l & 0xFFFF), (short)((l >> 16) & 0xFFFF)));
        return p.X >= 0 && p.Y >= 0 && p.X < _maxButton.ActualWidth && p.Y < _maxButton.ActualHeight;
    }

    private bool FillMinMax(nint hwnd, nint l)
    {
        nint monitor = Win32.MonitorFromWindow(hwnd, 2);
        var mi = new Win32.MonitorInfo { Size = Marshal.SizeOf<Win32.MonitorInfo>() };
        if (!Win32.GetMonitorInfo(monitor, ref mi)) return false;
        var m = Marshal.PtrToStructure<Win32.MinMaxInfo>(l);
        var work = mi.Work;
        KeepAutoHideTaskbar(mi, ref work);
        m.MaxX = work.Left - mi.Monitor.Left;
        m.MaxY = work.Top - mi.Monitor.Top;
        m.MaxW = work.Right - work.Left;
        m.MaxH = work.Bottom - work.Top;
        m.MaxTrackW = Math.Max(m.MaxTrackW, m.MaxW);
        m.MaxTrackH = Math.Max(m.MaxTrackH, m.MaxH);
        double scale = Win32.GetDpiForWindow(hwnd) / 96.0;
        m.MinTrackW = (int)(_window.MinWidth * scale);
        m.MinTrackH = (int)(_window.MinHeight * scale);
        Marshal.StructureToPtr(m, l, false);
        return true;
    }

    /// <summary>任务栏设为自动隐藏时工作区等于整屏，要留 1 像素，否则鼠标唤不出任务栏。</summary>
    private static void KeepAutoHideTaskbar(in Win32.MonitorInfo mi, ref Win32.Rect work)
    {
        if (work.Bottom != mi.Monitor.Bottom || work.Top != mi.Monitor.Top || work.Left != mi.Monitor.Left || work.Right != mi.Monitor.Right) return;
        for (uint edge = 0; edge < 4; edge++)
        {
            var d = new Win32.AppBarData { Size = Marshal.SizeOf<Win32.AppBarData>(), Edge = edge, Rc = mi.Monitor };
            if (Win32.SHAppBarMessage(11, ref d) == 0) continue; // ABM_GETAUTOHIDEBAREX
            if (edge == 0) work.Left++;
            else if (edge == 1) work.Top++;
            else if (edge == 2) work.Right--;
            else work.Bottom--;
        }
    }
}
