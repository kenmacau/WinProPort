namespace WinProPort;

public partial class ConfirmDialog : Window
{
    private ConfirmDialog() => InitializeComponent();
    private void Yes_Click(object sender, RoutedEventArgs e) => DialogResult = true;

    /// <summary>二次确认。默认焦点在“取消”，避免误按回车直接执行危险操作。</summary>
    public static bool Ask(Window? owner, string title, string body, string impact, string yes, bool danger, string no = "取消")
    {
        var d = new ConfirmDialog { Title = title };
        if (owner is { IsVisible: true }) d.Owner = owner;
        else d.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        d.TitleText.Text = title;
        d.BodyText.Text = body;
        d.ImpactText.Text = impact;
        d.ImpactBox.Visibility = impact.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        d.Yes.Content = yes;
        d.No.Content = no;
        d.Yes.Style = (Style)d.FindResource(danger ? "Danger" : "Primary");
        d.MouseLeftButtonDown += (_, _) => d.DragMove();
        d.Loaded += (_, _) => { if (danger) d.No.Focus(); else d.Yes.Focus(); };
        return d.ShowDialog() == true;
    }
}
