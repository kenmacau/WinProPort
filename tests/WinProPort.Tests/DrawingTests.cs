using System.Runtime.InteropServices;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>什么时候用显卡绘图。显卡、远程桌面都是假的，不碰系统。</summary>
public static class DrawingTests
{
    private sealed class Fake : IDrawingSystem
    {
        public bool GpuReady { get; set; } = true;
        public bool Remote { get; set; }
        public string Log = "";
        public void Use(bool gpu) => Log += gpu ? "显" : "软";
    }
    private static void Is(DrawingPolicy p, DrawingState s, Fake f, string log)
    {
        Assert.Equal(s, p.State);
        Assert.Equal(log, f.Log);
    }

    [Test("绘图方式：只在主窗口显示时用显卡，隐藏后回到软件；没有变化时不重复切换")]
    public static void Shown()
    {
        var f = new Fake(); var p = new DrawingPolicy(f, true); int n = 0; p.Changed += () => n++;
        p.Update(); Is(p, DrawingState.Hidden, f, "");
        p.SetShown(true); p.SetShown(true); p.Update(); Is(p, DrawingState.Gpu, f, "显");
        p.SetShown(false); p.SetShown(false); Is(p, DrawingState.Hidden, f, "显软");
        p.SetShown(true); Is(p, DrawingState.Gpu, f, "显软显");
        Assert.Equal(3, n);
    }

    [Test("绘图方式：设置里关掉立即回到软件，再打开立即用显卡；窗口没显示时改设置不会用显卡")]
    public static void Setting()
    {
        var f = new Fake(); var p = new DrawingPolicy(f, false);
        p.SetShown(true); Is(p, DrawingState.Off, f, "");
        p.SetEnabled(true); Is(p, DrawingState.Gpu, f, "显");
        p.SetEnabled(false); Is(p, DrawingState.Off, f, "显软");
        p.SetShown(false); p.SetEnabled(true); Is(p, DrawingState.Hidden, f, "显软");
    }

    [Test("绘图方式：没有可用的显卡、驱动重置时退回软件；恢复后不来回切换，下次打开窗口再试")]
    public static void Lost()
    {
        var f = new Fake { GpuReady = false }; var p = new DrawingPolicy(f, true);
        p.SetShown(true); Is(p, DrawingState.NoGpu, f, "");
        f.GpuReady = true; p.Update(); Is(p, DrawingState.NoGpu, f, "");
        p.SetShown(false); p.SetShown(true); Is(p, DrawingState.Gpu, f, "显");
        f.GpuReady = false; p.Update(); Is(p, DrawingState.NoGpu, f, "显软");           // 驱动重置
        for (int i = 0; i < 5; i++) { f.GpuReady = !f.GpuReady; p.Update(); }
        f.GpuReady = true; p.Update(); Is(p, DrawingState.NoGpu, f, "显软");
        p.SetEnabled(false); p.SetEnabled(true); Is(p, DrawingState.Gpu, f, "显软显");  // 用户重新打开开关也会再试
    }

    [Test("绘图方式：远程桌面连上时用软件，断开回到本机后恢复显卡")]
    public static void Remote()
    {
        var f = new Fake { Remote = true, GpuReady = false }; var p = new DrawingPolicy(f, true);
        p.SetShown(true); Is(p, DrawingState.Remote, f, "");
        (f.Remote, f.GpuReady) = (false, true); p.Update(); Is(p, DrawingState.Gpu, f, "显");
        f.Remote = true; p.Update(); Is(p, DrawingState.Remote, f, "显软");
    }

    [Test("绘图方式：出过错重新启动后，这次运行一直用软件")]
    public static void Failed()
    {
        var f = new Fake(); var p = new DrawingPolicy(f, true, failed: true);
        p.SetShown(true); p.SetShown(false); p.SetShown(true); p.SetEnabled(false); p.SetEnabled(true);
        Is(p, DrawingState.Failed, f, "");
    }

    /// <summary>出错三次，返回做了什么。同一个错误会连续报，只能处理一次。</summary>
    private static string Errors(Action<DrawingPolicy> before, bool software = false, bool canRestart = true)
    {
        string log = "";
        var p = new DrawingPolicy(new Fake(), true, software);
        var r = new RenderRecovery(p, software, tray => { log += tray ? "重启到托盘 " : "重启并显示 "; return canRestart; }, () => log += "退出 ", () => log += "通知 ");
        before(p);
        for (int i = 0; i < 3; i++) r.OnError();
        Assert.True(r.Broken, "记住窗口已经画不出来");
        return log.Trim();
    }

    [Test("绘图出错：主窗口显示时，重启一次并照常显示")]
    public static void ErrorShown() => Assert.Equal("重启并显示 退出", Errors(p => p.SetShown(true)));

    [Test("绘图出错：隐藏或最小化之后才报出来，也要重启，并留在托盘")]
    public static void ErrorHidden() => Assert.Equal("重启到托盘 退出", Errors(p => { p.SetShown(true); p.SetShown(false); }));

    [Test("绘图出错：关掉开关之后才报出来，也要重启；窗口开着的照常显示，没开的留在托盘")]
    public static void ErrorOff()
    {
        Assert.Equal("重启并显示 退出", Errors(p => { p.SetShown(true); p.SetEnabled(false); }));
        Assert.Equal("重启到托盘 退出", Errors(p => { p.SetShown(true); p.SetEnabled(false); p.SetShown(false); }));
    }

    [Test("绘图出错：这次没用过显卡，或者已经是软件重启的，不再重启，只提醒一次")]
    public static void ErrorNoRestart()
    {
        Assert.Equal("通知", Errors(_ => { }));
        Assert.Equal("通知", Errors(p => { p.SetEnabled(false); p.SetShown(true); }));
        Assert.Equal("通知", Errors(p => p.SetShown(true), software: true));
        Assert.Equal("通知", Errors(p => { p.SetShown(true); p.SetShown(false); }, software: true));
    }

    [Test("绘图出错：没能重新启动时不退出，只提醒一次")]
    public static void ErrorRestartFailed()
    {
        Assert.Equal("重启并显示 通知", Errors(p => p.SetShown(true), canRestart: false));
        Assert.Equal("重启到托盘 通知", Errors(p => { p.SetShown(true); p.SetShown(false); }, canRestart: false));
    }

    private sealed class FakeTray : ITrayShell
    {
        public readonly List<(string Title, string Text, bool Warning)> Notes = [];
        public bool Add(string tip, TrayLevel level) => true;
        public bool Update(string tip, TrayLevel level) => true;
        public bool Notify(string title, string text, bool warning) { Notes.Add((title, text, warning)); return true; }
        public void Remove() { }
        public void Release() { }
    }

    [Test("绘图出错的通知：只发一条，中英文都写明监控仍在运行、要退出后重新打开；菜单的名字和托盘里一样，不会被截断")]
    public static void BrokenToast()
    {
        bool was = L.Chinese;
        try
        {
            foreach (bool zh in new[] { true, false })
            {
                L.Use(zh);
                var tray = new FakeTray(); var q = new TrayQueue(tray);
                var p = new DrawingPolicy(new Fake(), true); p.SetShown(true); p.SetShown(false);
                var r = new RenderRecovery(p, false, _ => false, () => throw new AssertException("不该退出"), () => { var t = Toast.DrawingBroken(); q.Notify(t.Title, t.Body, t.Warning); });
                for (int i = 0; i < 5; i++) r.OnError();
                for (int i = 0; i < 10; i++) q.Step(TimeSpan.FromSeconds(i));
                Assert.Equal(1, tray.Notes.Count);
                var n = tray.Notes[0];
                Assert.True(n.Warning && n.Title.Length < 64 && n.Text.Length < 256, "放得下");
                Assert.True(n.Text.Contains(L.T("TrayQuit")), "菜单名字一致");
                foreach (var w in zh ? new[] { "绘图出错", "监控仍在运行", "重新打开" } : ["Drawing failed", "Monitoring is still running", "open WinProPort again"]) Assert.True(n.Text.Contains(w), w);
            }
        }
        finally { L.Use(was); }
    }

    private static void NotifyPartitionIsZombie() => throw new InvalidOperationException();

    [Test("绘图出错：WPF 用普通异常报出来的也认得，别的普通异常不算")]
    public static void Zombie()
    {
        try { NotifyPartitionIsZombie(); } catch (InvalidOperationException e) { Assert.True(Restart.IsRenderFailure(e), "绘图线程出错"); }
        try { throw new InvalidOperationException(); } catch (InvalidOperationException e) { Assert.True(!Restart.IsRenderFailure(e), "别的错误"); }
        Assert.True(!Restart.IsRenderFailure(new InvalidOperationException()), "没有抛出过的");
    }

    [Test("显卡出错后重新启动的参数：保留数据目录，内部参数不重复；能认出要等的进程和这种错误")]
    public static void Args()
    {
        Assert.Equal("--data-dir|C:\\a b|--software|--after|7", string.Join('|', Restart.Args(["--tray", "--data-dir", "C:\\a b"], false, 7)));
        Assert.Equal("--data-dir|--tray|--tray|--software|--after|8", string.Join('|', Restart.Args(["--data-dir", "--tray", "--software", "--after", "7"], true, 8)));
        Assert.Equal("--software|--after|9", string.Join('|', Restart.Args(["--after"], false, 9)));
        Assert.Equal<int?>(7, Restart.WaitFor(["--tray", "--after", "7"]));
        foreach (var bad in new string[][] { [], ["--after"], ["--after", "x"], ["--after", "-1"] }) Assert.Equal<int?>(null, Restart.WaitFor(bad));
        Assert.True(Restart.IsRenderFailure(new COMException("", unchecked((int)0x88980406))), "绘图线程出错");
        Assert.True(!Restart.IsRenderFailure(new COMException("", unchecked((int)0x80004005))), "别的错误");
    }

    [Test("流畅绘图的设置：旧文件（v1.0.0 和没有这一项的 1.1.0）默认打开，关掉后能存能读，其他设置不变")]
    public static void OldSettings()
    {
        string dir = Directory.CreateTempSubdirectory("wpp").FullName, file = Path.Combine(dir, "settings.json");
        try
        {
            foreach (var old in new[] { File.ReadAllText(Path.Combine(GoldenTests.Dir(), "v1.0.0", "settings.json")), """{"Language":"en","HotkeyOn":true,"Hotkey":"Ctrl+Alt+P","ScanSeconds":2,"CloseToTray":false}""" })
            {
                File.WriteAllText(file, old);
                var store = new JsonStore<AppSettings>(file); var s = store.Load().Value.Normalize();
                Assert.True(s.SmoothDrawing, "旧文件默认打开");
                var (scan, tray, trust) = (s.ScanSeconds, s.CloseToTray, s.Trust.Count);
                s.SmoothDrawing = false; Assert.True(store.Save(s), "保存");
                s = new JsonStore<AppSettings>(file).Load().Value.Normalize();
                Assert.True(!s.SmoothDrawing && s.ScanSeconds == scan && s.CloseToTray == tray && s.Trust.Count == trust, "其他设置不变");
            }
        }
        finally { Directory.Delete(dir, true); }
    }
}
