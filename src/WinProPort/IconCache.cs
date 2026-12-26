using System.Collections.Concurrent;
using System.Windows.Interop;
using System.Windows.Media.Imaging;

namespace WinProPort;

/// <summary>按路径缓存程序图标；在后台线程提取并冻结，不占用界面线程。</summary>
internal static unsafe class IconCache
{
    private static readonly ConcurrentDictionary<string, Task<ImageSource?>> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static Task<ImageSource?> Get(string path) => Cache.GetOrAdd(path, p => Task.Run(() => Load(p)));

    public static void Clear() => Cache.Clear();

    private static ImageSource? Load(string path)
    {
        nint h = 0;
        try
        {
            if (Win32.ExtractIconEx(path, 0, &h, null, 1) == 0 || h == 0) return null;
            var img = Imaging.CreateBitmapSourceFromHIcon(h, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            img.Freeze();
            return img;
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or ArgumentException or System.ComponentModel.Win32Exception) { return null; }
        finally { if (h != 0) Win32.DestroyIcon(h); }
    }
}
