namespace WinProPort;

public partial class ConfirmDialog : Window
{
    private bool _other;
    private Action? _fill;
    private ConfirmDialog() => InitializeComponent();
    /// <summary>
    /// 开着的时候换了语言：只换文字，焦点、按钮含义和已经定下来的数量都不变。
    /// 之后点确认，做的仍是打开时说明的那件事。
    /// </summary>
    public void Relabel() => _fill?.Invoke();
    private void Yes_Click(object sender, RoutedEventArgs e) => DialogResult = true;
    private void Other_Click(object sender, RoutedEventArgs e) { _other = true; DialogResult = false; }

    /// <summary>二次确认。默认焦点在“取消”，避免误按回车直接执行危险操作。</summary>
    public static bool Ask(Window? owner, Msg title, Msg body, Msg? impact, Msg yes, bool danger) =>
        Open(owner, title, body, impact, yes, danger, null) == true;

    /// <summary>三选一：true = yes，false = other，null = 取消（包括 Esc 和 Alt+F4）。</summary>
    public static bool? Choose(Window? owner, Msg title, Msg body, Msg? impact, Msg yes, Msg other) =>
        Open(owner, title, body, impact, yes, false, other);

    private static bool? Open(Window? owner, Msg title, Msg body, Msg? impact, Msg yes, bool danger, Msg? other)
    {
        var d = new ConfirmDialog();
        if (owner is { IsVisible: true }) d.Owner = owner;
        else d.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        d._fill = () =>
        {
            d.Title = d.TitleText.Text = title.Text;
            d.BodyText.Text = body.Text;
            d.ImpactText.Text = impact?.Text ?? "";
            d.Yes.Content = yes.Text;
            d.Other.Content = other?.Text;
        };
        d._fill();
        d.ImpactBox.Visibility = impact != null ? Visibility.Visible : Visibility.Collapsed;
        if (other != null) d.Other.Visibility = Visibility.Visible;
        d.Yes.Style = (Style)d.FindResource(danger ? "Danger" : "Primary");
        d.MouseLeftButtonDown += (_, _) => d.DragMove();
        d.Loaded += (_, _) => { if (danger) d.No.Focus(); else d.Yes.Focus(); };
        return d.ShowDialog() == true ? true : d._other ? false : null;
    }
}
