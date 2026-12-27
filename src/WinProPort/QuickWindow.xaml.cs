using System.Runtime.InteropServices;
using System.Windows.Interop;

namespace WinProPort;

/// <summary>系统热键的真实登记。必须在拥有这个窗口的线程上调用。程序崩溃时系统会自动释放。</summary>
internal sealed class SystemHotkeys(nint hwnd) : IHotkeyApi
{
    private const uint NoRepeat = 0x4000; // 按住不放时只触发一次
    public int Register(int id, HotkeyCombo c) => Win32.RegisterHotKey(hwnd, id, c.Mods | NoRepeat, c.Key) ? 0 : Math.Max(1, Marshal.GetLastPInvokeError());
    public void Unregister(int id) => Win32.UnregisterHotKey(hwnd, id);
}

/// <summary>快捷键弹出的查端口小窗口。Esc、点别处、再按一次快捷键都会关闭。每次新建，用完即弃。</summary>
public partial class QuickWindow : Window
{
    private readonly Func<IReadOnlyList<PortRow>> _rows;
    private readonly Action<EndpointKey> _go;
    private readonly nint _handle;
    private bool _closing;

    /// <summary>已经拿到焦点，可以输入了。</summary>
    public event Action? Ready;

    public QuickWindow(Func<IReadOnlyList<PortRow>> rows, Action<EndpointKey> go)
    {
        InitializeComponent();
        (_rows, _go) = (rows, go);
        Deactivated += (_, _) => Dismiss();
        PreviewKeyDown += OnKey;
        _handle = new WindowInteropHelper(this).EnsureHandle(); // 先定好位置再显示，不会闪一下
        WpfDrawing.KeepSoftware(_handle);
        Place();
    }

    /// <summary>放在鼠标所在的显示器上，水平居中、偏上，结果变长时也不出屏幕。</summary>
    private void Place()
    {
        if (Win32.Screens() is not { Count: > 0 } screens) return;
        Win32.GetCursorPos(out var c);
        var at = MiniPlacement.Upper(c.X, c.Y, Width, screens);
        // 跨到缩放不同的显示器时系统会顺带调整一次，所以最多补一次
        for (int i = 0; i < 2 && !(Win32.GetWindowRect(_handle, out var r) && (r.Left, r.Top) == at); i++)
            Win32.SetWindowPos(_handle, 0, at.X, at.Y, 0, 0, 0x1 | 0x4 | 0x10);
    }

    /// <summary>不显示，只把界面建出来、排一次版。</summary>
    public static void Warm()
    {
        var w = new QuickWindow(() => [], _ => { });
        w.Box.Text = "1";
        var root = (FrameworkElement)w.Content;
        root.Measure(new(w.Width, double.PositiveInfinity));
        root.Arrange(new(root.DesiredSize));
        w.Close();
    }

    public void Open()
    {
        // 先画出来再取焦点：取焦点时系统要切换输入法，偶尔会卡几百毫秒，不能让窗口跟着晚出来
        ContentRendered += (_, _) =>
        {
            if (_closing) return;
            if (!Activate()) Win32.SetForegroundWindow(_handle); // 刚按过热键，系统允许我们到前台
            Box.Focus();
            Ready?.Invoke();
        };
        Show();
    }

    /// <summary>有新的扫描结果时更新；换了语言时 rebuild，连同没变的结果一起重建。</summary>
    public void Refresh(bool rebuild = false)
    {
        if (_closing) return;
        var found = PortLookup.Find(Box.Text, _rows());
        Result.Visibility = found is null ? Visibility.Collapsed : Visibility.Visible;
        if (found is null) return;
        ResultTitle.Text = found.Title.Text;
        ResultSub.Text = found.Sub?.Text ?? "";
        ResultSub.Visibility = found.Sub is null ? Visibility.Collapsed : Visibility.Visible;
        GoHint.Visibility = found.Hits.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
        // 内容没变就不重建，避免每秒刷新时按钮在鼠标下闪动
        if (rebuild || Hits.ItemsSource is not List<RowVm> cur || !cur.Select(v => v.Row).SequenceEqual(found.Hits, ReferenceEqualityComparer.Instance)) Hits.ItemsSource = found.Hits.Select(r => new RowVm(r)).ToList();
    }

    private void Box_Input(object sender, TextCompositionEventArgs e) => e.Handled = !e.Text.All(char.IsAsciiDigit);

    private void Box_Changed(object sender, TextChangedEventArgs e)
    {
        string digits = string.Concat(Box.Text.Where(char.IsAsciiDigit)); // 粘贴进来的可能带空格或冒号
        if (digits != Box.Text) { Box.Text = digits; Box.CaretIndex = digits.Length; return; }
        Refresh();
    }

    private void OnKey(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape) { e.Handled = true; Dismiss(); }
        else if (e.Key == Key.Enter && Box.IsKeyboardFocused && Hits.ItemsSource is List<RowVm> { Count: > 0 } hits) { e.Handled = true; Go(hits[0]); }
    }

    private void Hit_Click(object sender, RoutedEventArgs e) => Go((RowVm)((Button)sender).DataContext);

    private void Go(RowVm vm)
    {
        Dismiss();
        _go(vm.Row.Key);
    }

    public void Dismiss()
    {
        if (_closing) return; // 关闭过程中还会再失去一次焦点
        _closing = true;
        Close();
    }

    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        _closing = true;
        base.OnClosing(e);
    }
}
