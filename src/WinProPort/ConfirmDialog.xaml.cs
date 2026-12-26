namespace WinProPort;

public partial class ConfirmDialog : Window
{
    private bool _other;
    private ConfirmDialog() => InitializeComponent();
    private void Yes_Click(object sender, RoutedEventArgs e) => DialogResult = true;
    private void Other_Click(object sender, RoutedEventArgs e) { _other = true; DialogResult = false; }

    /// <summary>二次确认。默认焦点在“取消”，避免误按回车直接执行危险操作。</summary>
    public static bool Ask(Window? owner, string title, string body, string impact, string yes, bool danger) =>
        Open(owner, title, body, impact, yes, danger, null) == true;

    /// <summary>三选一：true = yes，false = other，null = 取消（包括 Esc 和 Alt+F4）。</summary>
    public static bool? Choose(Window? owner, string title, string body, string impact, string yes, string other) =>
        Open(owner, title, body, impact, yes, false, other);

    private static bool? Open(Window? owner, string title, string body, string impact, string yes, bool danger, string? other)
    {
        var d = new ConfirmDialog { Title = title };
        if (owner is { IsVisible: true }) d.Owner = owner;
        else d.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        d.TitleText.Text = title;
        d.BodyText.Text = body;
        d.ImpactText.Text = impact;
        d.ImpactBox.Visibility = impact.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        d.Yes.Content = yes;
        if (other != null) (d.Other.Content, d.Other.Visibility) = (other, Visibility.Visible);
        d.Yes.Style = (Style)d.FindResource(danger ? "Danger" : "Primary");
        d.MouseLeftButtonDown += (_, _) => d.DragMove();
        d.Loaded += (_, _) => { if (danger) d.No.Focus(); else d.Yes.Focus(); };
        return d.ShowDialog() == true ? true : d._other ? false : null;
    }
}
