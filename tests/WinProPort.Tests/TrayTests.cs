using System.Diagnostics;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>托盘排队逻辑。前半部分用假时钟逐步推进，不开线程；后半部分用真线程和会卡住的假托盘。</summary>
public static class TrayTests
{
    private const TrayLevel Blue = TrayLevel.Normal, Yellow = TrayLevel.Notice, Red = TrayLevel.Alert;

    private sealed class Fake : ITrayShell
    {
        public readonly List<string> Calls = [];
        public readonly HashSet<int> Threads = [];
        public Func<string, bool> Result = _ => true;
        public ManualResetEventSlim? Block;
        public readonly ManualResetEventSlim Entered = new();

        private bool Do(string call)
        {
            lock (Calls) { Calls.Add(call); Threads.Add(Environment.CurrentManagedThreadId); }
            Entered.Set();
            Block?.Wait();
            return Result(call);
        }
        private static string Look(string tip, TrayLevel level) => $"{tip}/{"常黄红"[(int)level]}";
        public bool Add(string tip, TrayLevel level) => Do("加 " + Look(tip, level));
        public bool Update(string tip, TrayLevel level) => Do("改 " + Look(tip, level));
        public bool Notify(string title, string text, bool warning) => Do("通知 " + title);
        public void Remove() => Do("删");
        public void Release() => Do("释放");
        public string All { get { lock (Calls) return string.Join("，", Calls); } }
    }

    private static TimeSpan S(double s) => TimeSpan.FromSeconds(s);

    /// <summary>在时刻 now 把能做的都做完，返回下一次该来的时刻（无事可做为 null）。</summary>
    private static double? Drain(TrayQueue q, double now)
    {
        for (int i = 0; i < 100; i++)
        {
            var w = q.Step(S(now));
            if (w == Timeout.InfiniteTimeSpan) return null;
            if (w > TimeSpan.Zero) return Math.Round(now + w.TotalSeconds, 3);
        }
        throw new AssertException("一直停不下来");
    }

    private static (Fake, TrayQueue) Added()
    {
        var f = new Fake(); var q = new TrayQueue(f);
        q.Update("a", Blue);
        Assert.Equal(null, Drain(q, 100));
        Assert.Equal("加 a/常", f.All, "第一次加图标就用最新的样子");
        f.Calls.Clear();
        return (f, q);
    }

    [Test("托盘：切换语言时提示马上更新，不等 5 秒；之后的普通更新仍受限制")]
    public static void Now()
    {
        var (f, q) = Added();
        q.Update("b", Blue); Assert.Equal(105, Drain(q, 101), "普通更新要等");
        q.Update("c", Blue, now: true); Assert.Equal(null, Drain(q, 101));
        Assert.Equal("改 c/常", f.All, "马上更新");
        q.Update("d", Blue); Assert.Equal(106, Drain(q, 102), "之后照旧");
    }

    [Test("托盘：积压多次变化只执行最新一次")]
    public static void Latest()
    {
        var (f, q) = Added();
        for (int i = 0; i < 50; i++) q.Update("n" + i, i % 2 == 0 ? Red : Blue);
        q.Update("最后", Red);
        Drain(q, 200);
        Assert.Equal("改 最后/红", f.All);
    }

    [Test("托盘：只变文字时最多每 5 秒一次，期间最后一次变化会准时补上")]
    public static void TextLimit()
    {
        var (f, q) = Added(); // 100 秒时加的
        q.Update("b", Blue);
        Assert.Equal(105, Drain(q, 100.1)); Assert.Equal("", f.All);
        q.Update("c", Blue);
        Assert.Equal(105, Drain(q, 104.9), "后来的变化不会让期限往后推"); Assert.Equal("", f.All);
        Assert.Equal(null, Drain(q, 105)); Assert.Equal("改 c/常", f.All, "没有新变化再来触发，也要补上最后一次");
        q.Update("d", Blue);
        Assert.Equal(null, Drain(q, 111)); Assert.Equal("改 c/常，改 d/常", f.All, "已经隔了 5 秒以上，马上更新");

        // 每 0.1 秒变一次，持续 60 秒
        f.Calls.Clear();
        for (int i = 1; i <= 600; i++) { q.Update("t" + i, Blue); Drain(q, 111 + i * 0.1); }
        Assert.Equal(12, f.Calls.Count);
        Drain(q, 200); Assert.True(f.Calls[^1] == "改 t600/常", f.Calls[^1]);
    }

    [Test("托盘：变回原来的文字就不用更新；内容相同不触发")]
    public static void SameText()
    {
        var (f, q) = Added();
        q.Update("b", Blue); q.Update("a", Blue); q.Update("a", Blue);
        Assert.Equal(null, Drain(q, 100.5)); Assert.Equal("", f.All);
    }

    [Test("托盘：三种颜色互相切换。变得更严重立即更新，变轻要连续平静满 5 秒")]
    public static void Color()
    {
        foreach (var (from, to) in new[] { (Blue, Yellow), (Blue, Red), (Yellow, Red), (Red, Yellow), (Red, Blue), (Yellow, Blue) })
        {
            var (f, q) = Added();
            if (from != Blue) { q.Update("b", from); Drain(q, 100.1); f.Calls.Clear(); }
            q.Update("c", to);
            string want = $"改 c/{"常黄红"[(int)to]}";
            if (to > from) { Assert.Equal(null, Drain(q, 100.2)); Assert.Equal(want, f.All, "立即"); continue; }
            Assert.Equal(105.1, Drain(q, 100.2), "先等文字的期限");
            q.Update("c", to);
            Assert.Equal(105.2, Drain(q, 105.1)); Assert.Equal($"改 c/{"常黄红"[(int)from]}", f.All, "等待期间文字照常更新，颜色不变");
            Assert.Equal(null, Drain(q, 105.2)); Assert.True(f.Calls.Count == 2 && f.Calls[1] == want, f.All);
        }
    }

    [Test("托盘：变轻的等待期间又变严重，要重新平静 5 秒；期间换级也只看有没有回到原来的颜色")]
    public static void Calm()
    {
        var (f, q) = Added();
        q.Update("a", Red); Drain(q, 101);
        q.Update("a", Blue); Assert.Equal(106, Drain(q, 101));
        q.Update("a", Red); q.Update("a", Blue); // 托盘线程没来得及看到中间这一下
        Assert.Equal(110, Drain(q, 105), "重新算 5 秒");
        q.Update("a", Yellow); Assert.Equal(110, Drain(q, 106));
        Assert.Equal(null, Drain(q, 110)); Assert.Equal("改 a/红，改 a/黄", f.All);
        q.Update("a", Blue); Assert.Equal(116, Drain(q, 111), "变黄之后再变蓝，从头算");
        q.AddAgain(); Assert.Equal(116, Drain(q, 112)); Assert.Equal("加 a/黄", f.Calls[^1], "资源管理器重启也保持显示的颜色");
        q.Notify("一", "", false); Assert.Equal(116, Drain(q, 113), "等待期间不耽误通知");
        Assert.Equal(null, Drain(q, 116)); Assert.Equal("改 a/常", f.Calls[^1]);
    }

    [Test("托盘：每秒一开一关的端口，图标只变一次颜色；停下后 5 秒恢复")]
    public static void Flapping()
    {
        foreach (var level in new[] { Yellow, Red })
        {
            var (f, q) = Added();
            int n = 0; string last = "常";
            void At(double t, TrayLevel l) { q.Update(l == Blue ? "关" : "开", l); Drain(q, t); foreach (var c in f.Calls) { if (c[^1..] != last) n++; last = c[^1..]; } f.Calls.Clear(); }
            for (int t = 0; t < 120; t++) At(101 + t, t % 2 == 0 ? level : Blue);
            Assert.Equal(1, n);
            At(224.9, Blue); Assert.Equal(1, n, "最后一次关闭是 220 秒");
            At(225, Blue); Assert.Equal(2, n);
        }
    }

    [Test("托盘：通知按先后逐条发、不合并；颜色更新先于通知，等待中的文字更新不耽误通知")]
    public static void Notes()
    {
        var (f, q) = Added();
        q.Notify("一", "", true); q.Notify("二", "", true); q.Update("b", Red);
        Drain(q, 100.1);
        Assert.Equal("改 b/红，通知 一，通知 二", f.All);
        f.Calls.Clear();
        q.Update("c", Red); q.Notify("三", "", false);
        Assert.Equal(105.1, Drain(q, 100.2)); Assert.Equal("通知 三", f.All);
        Drain(q, 105.1); Assert.Equal("通知 三，改 c/红", f.All);
    }

    [Test("托盘：资源管理器重启后马上按最新样子重新加图标，排队的通知在加好之后发")]
    public static void Restart()
    {
        var (f, q) = Added();
        q.Update("b", Blue); q.Notify("一", "", false); q.AddAgain();
        Assert.Equal(null, Drain(q, 100.1));
        Assert.Equal("加 b/常，通知 一", f.All, "不用等 5 秒，也不再重复更新");
        f.Calls.Clear(); q.AddAgain(); Drain(q, 100.2);
        Assert.Equal("加 b/常", f.All, "内容没变也要重新加");
    }

    [Test("托盘：操作失败或抛异常时 5 秒后重试，不死循环，也不丢最后的样子")]
    public static void Failure()
    {
        var log = new List<string>();
        var f = new Fake(); var q = new TrayQueue(f, log.Add);
        Drain(q, 100); f.Calls.Clear();
        f.Result = _ => false;
        q.Update("b", Red); q.Notify("一", "", false);
        Assert.Equal(105, Drain(q, 100)); Assert.Equal("改 b/红，通知 一", f.All);
        Assert.True(log is [var l] && l.Contains("一"), "通知失败写日志");
        f.Result = _ => throw new InvalidOperationException("x");
        Assert.Equal(110, Drain(q, 105));
        f.Result = _ => true;
        Assert.Equal(null, Drain(q, 110)); Assert.Equal("改 b/红，通知 一，改 b/红，加 b/红，改 b/红", f.All);
    }

    [Test("托盘：开机时图标没加上，之后每 5 秒先更新再重新加，资源管理器恢复后图标能出来")]
    public static void AddFailed()
    {
        bool ready = false, present = false;
        var f = new Fake();
        // 和系统一样：图标不存在时更新必定失败
        f.Result = c => c[0] == '加' ? ready && (present = true) : c[0] == '删' || present;
        var q = new TrayQueue(f);
        q.Update("a", Blue);
        Assert.Equal(105, Drain(q, 100)); Assert.Equal("加 a/常", f.All);
        f.Calls.Clear();
        for (int i = 1; i <= 20; i++) Assert.Equal(105 + i * 5, Drain(q, 100 + i * 5), "一直不成功也只是 5 秒来一次");
        Assert.Equal(40, f.Calls.Count, "每次只更新、添加各一下");
        f.Calls.Clear(); ready = true;
        Assert.Equal(null, Drain(q, 205)); Assert.Equal("改 a/常，加 a/常", f.All);
        f.Calls.Clear(); q.Update("b", Red);
        Assert.Equal(null, Drain(q, 206)); Assert.Equal("改 b/红", f.All, "恢复后照常更新，不再重复添加");

        // 真线程：一直失败时也能停下，停止时仍会删图标
        var g = new Fake { Result = _ => false }; var t = new TrayQueue(g);
        t.Start(); Assert.True(g.Entered.Wait(5000), "已尝试添加");
        Assert.True(t.Stop(S(5)), "能停下"); Assert.Equal("加 WinProPort/常，删，释放", g.All);
    }

    [Test("托盘：图标其实已加上但返回失败时，重试只更新，不会再加一次")]
    public static void AddReportedFailed()
    {
        var f = new Fake { Result = c => c[0] != '加' }; var q = new TrayQueue(f);
        q.Update("a", Blue);
        Assert.Equal(105, Drain(q, 100));
        Assert.Equal(null, Drain(q, 105)); Assert.Equal("加 a/常，改 a/常", f.All);
        Assert.Equal(null, Drain(q, 200)); Assert.Equal("加 a/常，改 a/常", f.All, "成功后不再重试");
    }

    [Test("托盘：停止时先停更新再删图标，最后才释放句柄；全部在同一个后台线程；停止后不再有任何调用")]
    public static void StopOrder()
    {
        for (int i = 0; i < 50; i++)
        {
            var f = new Fake(); var q = new TrayQueue(f);
            q.Start();
            using var go = new CountdownEvent(3);
            var feeders = Enumerable.Range(0, 3).Select(k => new Thread(() => { go.Signal(); for (int n = 0; n < 200; n++) { q.Update($"{k}-{n}", n % 2 == 0 ? Red : Blue); if (n % 50 == 0) q.Notify("x", "", false); } })).ToList();
            feeders.ForEach(t => t.Start()); go.Wait();
            Assert.True(q.Stop(S(5)), "正常情况能停下");
            int count = f.Calls.Count;
            feeders.ForEach(t => t.Join());
            q.AddAgain(); q.Update("z", Red); Assert.True(!q.Notify("z", "", false), "停止后不再接受通知");
            Assert.True(f.Calls.Count == count && f.Calls[^2] == "删" && f.Calls[^1] == "释放", f.All);
            Assert.Equal(1, f.Calls.Count(c => c == "删")); Assert.Equal(1, f.Calls.Count(c => c == "释放"));
            Assert.True(f.Threads.Count == 1 && !f.Threads.Contains(Environment.CurrentManagedThreadId), "只在一个后台线程上调用");
        }
    }

    [Test("托盘：某次调用卡住时，登记不用等，退出最多等到上限，且期间不释放正在用的句柄")]
    public static void Stuck()
    {
        var f = new Fake { Block = new(false) }; var q = new TrayQueue(f);
        q.Start(); Assert.True(f.Entered.Wait(5000), "已进入卡住的调用");
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 1000; i++) q.Update("t" + i, i % 2 == 0 ? Red : Blue);
        q.Notify("一", "", false);
        Assert.True(sw.ElapsedMilliseconds < 200, $"登记 1000 次用了 {sw.ElapsedMilliseconds} ms");
        sw.Restart();
        Assert.True(!q.Stop(S(0.3)), "没停下要如实返回 false");
        Assert.True(sw.ElapsedMilliseconds is >= 250 and < 2000, $"等了 {sw.ElapsedMilliseconds} ms");
        Assert.Equal(1, f.Calls.Count, "卡住期间没有删图标，也没有释放句柄");
        f.Block.Set(); // 后来又响应了：补做收尾，不再处理积压
        Assert.True(q.Stop(S(5)), "恢复后能停下"); Assert.Equal("加 WinProPort/常，删，释放", f.All);
    }

    [Test("托盘：真线程下，限频期末尾的变化不靠新事件也会补上")]
    public static void Trailing()
    {
        var f = new Fake(); var q = new TrayQueue(f);
        q.Start(); Assert.True(f.Entered.Wait(5000), "已加图标");
        var sw = Stopwatch.StartNew();
        q.Update("b", Blue); q.Update("c", Blue);
        while (f.All != "加 WinProPort/常，改 c/常" && sw.ElapsedMilliseconds < 8000) Thread.Sleep(10);
        Assert.True(sw.Elapsed.TotalSeconds is > 4 and < 5.6, $"{sw.Elapsed.TotalSeconds:0.00} 秒：{f.All}");
        q.Stop(S(5));
    }
}
