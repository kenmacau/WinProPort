using WinProPort.Core;

namespace WinProPort.Tests;

public static class IconTests
{
    private static byte[] Ico(string name) => File.ReadAllBytes(Path.Combine(GoldenTests.Dir(), "..", "..", "..", "src", "WinProPort", "Assets", name));

    [Test("图标文件：三个 ico 都有 8 个尺寸，每张都是完整的 PNG，实际大小和目录写的一致")]
    public static void Files()
    {
        foreach (var name in new[] { "app.ico", "notice.ico", "alert.ico" })
        {
            var d = Ico(name); var sizes = IconSize.Read(d);
            Assert.Equal("16,20,24,32,40,48,64,256", string.Join(',', sizes), name);
            for (int i = 0; i < sizes.Length; i++)
            {
                int len = BitConverter.ToInt32(d, 6 + i * 16 + 8), at = BitConverter.ToInt32(d, 6 + i * 16 + 12);
                var p = d.AsSpan(at, len);
                Assert.True(p[..4].SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47 }) && p[^8..^4].SequenceEqual("IEND"u8), $"{name} {sizes[i]} 是完整的 PNG");
                Assert.Equal(sizes[i], p[18] << 8 | p[19], name); // IHDR 里的宽度
            }
        }
    }

    [Test("图标尺寸：各种显示缩放下，托盘和标题栏都取到合适的一张，不拿 256 像素硬缩")]
    public static void Scales()
    {
        var s = IconSize.Read(Ico("app.ico"));
        foreach (var (scale, tray, title) in new[] { (1.0, 16, 20), (1.25, 20, 24), (1.5, 24, 32), (1.75, 32, 32), (2.0, 32, 40), (2.5, 40, 48), (3.0, 48, 64) })
        {
            Assert.Equal(tray, s[IconSize.Cover(s, (int)(16 * scale))], $"托盘 {scale:P0}");
            Assert.Equal(title, s[IconSize.Nearest(s, 20 * scale)], $"标题栏 {scale:P0}");
        }
        Assert.Equal(256, s[IconSize.Cover(s, 300)], "都不够大取最大");
        Assert.Equal(2, IconSize.Cover([64, 16, 24, 32], 20), "不要求按顺序排");
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")] private static extern bool GetIconInfo(nint icon, out IconInfo info);
    [System.Runtime.InteropServices.DllImport("gdi32.dll")] private static extern bool DeleteObject(nint o);
    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)] private struct IconInfo { public int Icon, X, Y; public nint Mask, Color; }
    private static bool Alive(nint icon) { if (!GetIconInfo(icon, out var i)) return false; DeleteObject(i.Mask); DeleteObject(i.Color); return true; }

    [Test("托盘图标：三种颜色都能从程序里取出来，Release 之后三个句柄都已释放")]
    public static void Handles()
    {
        // 不建真的托盘图标：只填好图标字段，再调用 Release
        const System.Reflection.BindingFlags B = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.Instance;
        var type = typeof(App).Assembly.GetType("WinProPort.TrayIcon")!; var load = type.GetMethod("LoadIcon", B)!;
        var icons = new[] { "app.ico", "notice.ico", "alert.ico" }.Select(n => (nint)load.Invoke(null, [n])!).ToArray();
        Assert.True(icons.All(Alive) && icons.Distinct().Count() == 3, "三个都有效");
        var tray = System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(type);
        type.GetField("_icons", B)!.SetValue(tray, icons);
        ((ITrayShell)tray).Release();
        Assert.True(!icons.Any(Alive), "都已释放");
    }
}
