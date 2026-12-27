using System.ComponentModel;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Markup;

namespace WinProPort;

/// <summary>界面上固定文字的来源。换语言时只发一次通知，窗口不用重建，所以选中项、筛选、滚动位置都不动。</summary>
public sealed class Live : INotifyPropertyChanged
{
    public static readonly Live Instance = new();
    public event PropertyChangedEventHandler? PropertyChanged;
    public string this[string key] => L.T(key);
    public bool Chinese => L.Chinese;
    public void Refresh() => PropertyChanged?.Invoke(this, new(""));

    /// <summary>中文界面的字体和顺序保持原样；英文优先用 Segoe UI，里面夹的中文（服务名、路径）仍用雅黑。</summary>
    public static FontFamily Font { get; private set; } = new("Microsoft YaHei UI, Segoe UI");
    /// <summary>雷达和柱状图自己画字用的字体。</summary>
    public static Typeface Face { get; private set; } = new("Microsoft YaHei UI");
    public static void PickFont()
    {
        Font = new(L.Chinese ? "Microsoft YaHei UI, Segoe UI" : "Segoe UI, Microsoft YaHei UI");
        Face = new(L.Chinese ? "Microsoft YaHei UI" : "Segoe UI, Microsoft YaHei UI");
    }
}

/// <summary>XAML 里取文字：{l:T 键名}。</summary>
public sealed class T(string key) : MarkupExtension
{
    public override object ProvideValue(IServiceProvider services) =>
        new Binding($"[{key}]") { Source = Live.Instance, Mode = BindingMode.OneWay }.ProvideValue(services);
}

/// <summary>XAML 里按语言取尺寸：{l:By 中文值, 英文值}。英文普遍更长，中文版面保持不变。</summary>
public sealed class By(string zh, string en) : MarkupExtension, IValueConverter
{
    public override object ProvideValue(IServiceProvider services) =>
        new Binding(nameof(Live.Chinese)) { Source = Live.Instance, Mode = BindingMode.OneWay, Converter = this }.ProvideValue(services);

    public object? Convert(object value, Type target, object parameter, CultureInfo culture) =>
        TypeDescriptor.GetConverter(target).ConvertFromInvariantString((bool)value ? zh : en);
    public object ConvertBack(object value, Type target, object parameter, CultureInfo culture) => throw new NotSupportedException();
}
