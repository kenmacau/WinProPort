using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>真实登记只用很少有人用的组合，测完注销。不模拟任何按键。</summary>
public static class HotkeyTests
{
    internal static readonly HotkeyCombo Rare = HotkeyCombo.Parse("Ctrl+Alt+Shift+F23")!.Value;

    internal sealed class RealApi : IHotkeyApi
    {
        internal static readonly RealApi Instance = new();
        [DllImport("user32.dll", SetLastError = true)] private static extern bool RegisterHotKey(nint h, int id, uint mods, uint key);
        [DllImport("user32.dll")] private static extern bool UnregisterHotKey(nint h, int id);
        public int Register(int id, HotkeyCombo c) => RegisterHotKey(0, id, c.Mods | 0x4000, c.Key) ? 0 : Marshal.GetLastWin32Error();
        public void Unregister(int id) => UnregisterHotKey(0, id);
    }

    private sealed class Fake : IHotkeyApi
    {
        public readonly Dictionary<int, HotkeyCombo> Held = [];
        public readonly HashSet<string> Others = [];
        public string Log = "";
        public int Register(int id, HotkeyCombo c)
        {
            bool ok = !Others.Contains(c.ToString()) && !Held.ContainsValue(c) && !Held.ContainsKey(id);
            Log += $"{(ok ? "+" : "x")}{c} ";
            if (ok) Held[id] = c;
            return ok ? 0 : HotkeyManager.Taken;
        }
        public void Unregister(int id) { Log += $"-{Held[id]} "; Held.Remove(id); }
    }
    private static HotkeyCombo C(string s) => HotkeyCombo.Parse(s)!.Value;

    [Test("快捷键组合：能认的写法、统一后的写法；太容易误按的、系统保留的、写错的不收")]
    public static void Parse()
    {
        foreach (var (s, want) in new[] { ("Ctrl+Alt+P", "Ctrl+Alt+P"), (" alt + ctrl + p ", "Ctrl+Alt+P"), ("Shift+Alt+9", "Alt+Shift+9"), ("ctrl+shift+f11", "Ctrl+Shift+F11"), ("Ctrl+Alt+Shift+F24", "Ctrl+Alt+Shift+F24") })
            Assert.Equal(want, HotkeyCombo.Parse(s)?.ToString(), s);
        foreach (var s in new[] { null, "", "P", "Ctrl+C", "Alt+F4", "Shift+A", "Ctrl+Alt", "Ctrl+Alt+", "Ctrl+Ctrl+P", "Win+Alt+P", "Ctrl+Alt+F12", "Ctrl+Alt+F25", "Ctrl+Alt+F0", "Ctrl+Alt+PP", "Ctrl+Alt+中", "Ctrl+Alt+,", "+", "Ctrl+Alt+F1x" })
            Assert.True(HotkeyCombo.Parse(s) is null, "不收：" + s);
        Assert.Equal("Ctrl+Alt+P", new AppSettings { Hotkey = "乱写" }.Normalize().Hotkey, "设置里写坏了用默认");
        Assert.Equal("Ctrl+Alt+P", new AppSettings { Hotkey = null! }.Normalize().Hotkey, "空的也一样");
        Assert.True(!new AppSettings().HotkeyOn, "默认关闭");
    }

    [Test("快捷键管理：换组合先登记新的再放掉旧的；新的被占用时旧的照常能用；关闭后不留登记；旧组合迟到的消息不算")]
    public static void Manager()
    {
        var api = new Fake { Others = { "Ctrl+Alt+Q" } };
        var m = new HotkeyManager(api);
        Assert.True(m.Set(C("Ctrl+Alt+Q")) == HotkeyManager.Taken && m.Current is null && api.Held.Count == 0, "被占用：真实状态是没开启");
        Assert.True(!m.IsMine(0) && !m.IsMine(1), "没开启时什么消息都不认");
        Assert.True(m.Set(C("Ctrl+Alt+P")) == 0 && m.Current == C("Ctrl+Alt+P") && m.IsMine(api.Held.Keys.Single()), "开启");
        int old = api.Held.Keys.Single();
        api.Log = "";
        Assert.True(m.Set(C("Ctrl+Alt+Q")) != 0 && m.Current == C("Ctrl+Alt+P") && api.Held.ContainsValue(C("Ctrl+Alt+P")) && m.IsMine(old), "换成被占用的：旧的还在");
        Assert.Equal("xCtrl+Alt+Q ", api.Log, "中途没有放掉过旧的");
        api.Log = "";
        Assert.True(m.Set(C("Ctrl+Alt+R")) == 0 && !m.IsMine(old) && api.Held.Count == 1, "换成功");
        Assert.Equal("+Ctrl+Alt+R -Ctrl+Alt+P ", api.Log, "先登记再放");
        Assert.True(m.Set(C("Ctrl+Alt+R")) == 0 && api.Log.Count(c => c == '+') == 5, "同一个组合不重复登记");
        for (int i = 0; i < 5; i++) Assert.Equal(0, m.Set(C($"Ctrl+Alt+{i}")), "连续换");
        m.Clear(); m.Clear();
        Assert.True(api.Held.Count == 0 && m.Current is null, "关闭后不留登记");
        Assert.True(m.Probe(C("Ctrl+Alt+P")) == 0 && m.Probe(C("Ctrl+Alt+Q")) != 0 && api.Held.Count == 0 && m.Current is null, "没开启时只试不留");
    }

    [Test("真实系统：被别的程序占用时登记失败并给出 1409；那个程序被强行结束后系统自动释放；注销后别人能用")]
    public static void Real()
    {
        var info = new ProcessStartInfo(Environment.ProcessPath!) { RedirectStandardOutput = true, UseShellExecute = false };
        if (Path.GetFileNameWithoutExtension(info.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase)) info.ArgumentList.Add(typeof(HotkeyTests).Assembly.Location);
        info.ArgumentList.Add("--hotkey"); info.ArgumentList.Add("30");
        var m = new HotkeyManager(RealApi.Instance);
        using var other = Process.Start(info)!;
        try
        {
            Assert.Equal("0", other.StandardOutput.ReadLine(), "另一个程序登记成功");
            Assert.Equal(HotkeyManager.Taken, m.Set(Rare), "被占用");
            Assert.Equal(0, m.Set(C("Ctrl+Alt+Shift+F22")), "换一个能用");
            Assert.True(m.Set(Rare) == HotkeyManager.Taken && m.Current == C("Ctrl+Alt+Shift+F22"), "再换成被占用的，保留现在的");
        }
        finally { other.Kill(); other.WaitForExit(); }
        Assert.True(SpinWait.SpinUntil(() => m.Set(Rare) == 0, 3000), "没有注销就被强行结束，系统自动释放");
        m.Clear();
        Assert.True(m.Probe(Rare) == 0 && m.Probe(C("Ctrl+Alt+Shift+F22")) == 0, "注销后两个组合都空出来了");
    }

    [Test("只用系统热键登记：源码里没有键盘钩子、按键轮询或模拟按键")]
    public static void NoHooks()
    {
        string src = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, @"..\..\..\..\..\src"));
        foreach (var f in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories).Where(f => !f.Contains(@"\obj\") && !f.Contains(@"\bin\")))
            Assert.True(Regex.Match(File.ReadAllText(f), @"SetWindowsHookEx|GetAsyncKeyState|GetKeyboardState|RegisterRawInputDevices|SendInput|keybd_event") is { Success: false }, Path.GetFileName(f));
    }

    [Test("查端口：主窗口和小窗口共用的结果文字；小窗口放在鼠标所在的显示器上，缩放不同和副屏在左边都对")]
    public static void Lookup()
    {
        ProcInfo P(string n, uint pid) => new() { Id = new(pid, 1), Name = n, Path = @"C:\Demo\" + n };
        PortRow R(ushort port, ProcInfo p, bool listen = true) => new(new(new(Proto.Tcp, false, 1, 0, port, 0, 0, 0, p.Id.Pid), 1, listen), listen ? TcpState.Listen : TcpState.Established, "", "", default, p, SignatureInfo.Pending, "", default, default, RiskResult.None, false, false, false);
        PortRow[] rows = [R(80, P("c.exe", 3), false), R(80, P("a.exe", 1)), R(80, P("b.exe", 2)), .. Enumerable.Range(10, 7).Select(i => R(90, P("d.exe", (uint)i), false))];
        string Text(string q) { var f = PortLookup.Find(q, rows); return f is null ? "无" : $"{f.Title.Text}|{f.Sub?.Text}|{f.Hits.Count}"; }
        Assert.Equal("无", Text("  "), "没输入");
        Assert.Equal("请输入 1–65535 的端口号||0", Text("0"), "0"); Assert.Equal("请输入 1–65535 的端口号||0", Text("70000"), "太大"); Assert.Equal("请输入 1–65535 的端口号||0", Text("8x"), "不是数字");
        Assert.Equal("端口 80 正被 a.exe、b.exe 占用|另有 1 个使用该端口的连接|2", Text(" 80 "), "占用");
        Assert.Equal("端口 90 没有程序在监听，但有 7 个连接正在使用|以下是正在使用它的程序|5", Text("90"), "只有连接");
        Assert.Equal("端口 81 目前空闲|没有程序在监听或使用它|0", Text("81"), "空闲");

        var main = new ScreenArea(new(0, 0, 3840, 2160), new(0, 0, 3840, 2080), 2);
        var left = new ScreenArea(new(-1920, 200, 0, 1280), new(-1920, 200, 0, 1240), 1);
        Assert.Equal((1480, 520), MiniPlacement.Upper(100, 100, 440, [main, left]), "主屏 200%");
        Assert.Equal((-1180, 460), MiniPlacement.Upper(-5, 700, 440, [main, left]), "左边副屏 100%");
        Assert.Equal((-1180, 460), MiniPlacement.Upper(-3000, 700, 440, [main, left]), "鼠标位置不在任何屏幕上：取最近的");
        Assert.Equal((0, 25), MiniPlacement.Upper(10, 10, 440, [new(new(0, 0, 300, 100), new(0, 0, 300, 100), 1)]), "屏幕比窗口窄：靠左");
    }
}
