using System.Reflection;
using WinProPort.Core;

namespace WinProPort.Tests;

public static class AwayTests
{
    private const long Min = 60_000, Hour = 60 * Min;
    private static readonly DateTime T0 = new(2026, 3, 1, 8, 0, 0, DateTimeKind.Utc);
    private const long Boot = 1_000 * Hour;
    /// <summary>正常情况下计时和系统时间一起走。</summary>
    private static DateTime At(long ms) => T0.AddMilliseconds(ms);

    private static HistoryEvent Ev(EventKind k, ushort port, RiskLevel r = RiskLevel.Normal, bool isNew = true, Proto p = Proto.Tcp, string path = @"c:\demo\a.exe", DateTime time = default, Msg? note = null) =>
        new HistoryEvent { TimeUtc = time, Kind = k, Proto = p, Port = port, Path = path, Risk = r, New = isNew ? true : null }.With(note is null ? [] : [note]);

    private static AwayTracker Present(long at = 0)
    {
        var t = new AwayTracker();
        t.Start(Boot, T0, null, null);
        Assert.True(t.IsAway && t.Update(true, Boot + at, At(at)) is null, "刚启动就打开窗口不算离开");
        return t;
    }
    private static AwaySummary? Go(AwayTracker t, bool present, long at) => t.Update(present, Boot + at, At(at));

    [Test("离开摘要：满 10 分钟才算；没有变化就不值得显示；短暂离开之间不累计")]
    public static void TenMinutes()
    {
        var t = Present();
        Go(t, false, Min);
        t.Add([Ev(EventKind.Opened, 80, RiskLevel.High)], 0, T0);
        Assert.True(Go(t, true, 11 * Min - 1) is null, "差一毫秒");
        Go(t, false, 12 * Min);
        Assert.True(Go(t, true, 20 * Min) is null, "两次短的不相加");
        Go(t, false, 21 * Min);
        var s = Go(t, true, 31 * Min)!;
        Assert.True(!s.Worth && s.Length == TimeSpan.FromMinutes(10) && s.Opened == 0, "满 10 分钟但没有变化");
    }

    [Test("离开摘要：同一端口开关多次只算一个，等级以签名核实后的为准；已知、临时 UDP 不算")]
    public static void Counting()
    {
        var t = Present();
        Go(t, false, 0);
        t.Add([Ev(EventKind.Opened, 80, RiskLevel.Medium), Ev(EventKind.Closed, 80), Ev(EventKind.Opened, 80, RiskLevel.Low), Ev(EventKind.Opened, 81), Ev(EventKind.Opened, 82, isNew: false),
            Ev(EventKind.Opened, 50000, p: Proto.Udp), Ev(EventKind.Opened, 50001, RiskLevel.Medium, p: Proto.Udp), Ev(EventKind.Opened, 5353, p: Proto.Udp), Ev(EventKind.Opened, 83), Ev(EventKind.Opened, 81, path: @"c:\demo\b.exe")], 0, T0);
        t.Add([Ev(EventKind.Verified, 81, RiskLevel.High), Ev(EventKind.Verified, 83, isNew: false), Ev(EventKind.Verified, 99, RiskLevel.High)], 0, T0);
        var s = Go(t, true, Hour)!;
        Assert.Equal((5, 1, 2), (s.Opened, s.High, s.Medium), "80、81（两个程序）、5353、UDP 50001");
        Assert.True(s.Worth, "有变化");
        Assert.Equal("离开了 1 小时 0 分钟。新开了 5 个端口，其中可疑 1 个、留意 2 个。", s.Text.Text, "中文");
        L.Use(false);
        try { Assert.Equal("You were away for 1 h 0 min. 5 new ports opened: 1 flagged, 2 to review.", s.Text.Text.TrimEnd(), "英文"); } finally { L.Use(true); }
    }

    [Test("离开摘要：回来之后才出的签名结果会更新摘要；回来后新开的端口不算；再次离开后不再改旧摘要")]
    public static void LateVerified()
    {
        var t = Present();
        Go(t, false, 0);
        t.Add([Ev(EventKind.Opened, 80)], 0, T0);
        Assert.Equal(0, Go(t, true, Hour)!.High, "签名没出来");
        Assert.True(t.Add([Ev(EventKind.Opened, 90, RiskLevel.High)], Boot + Hour, At(Hour)) is null, "回来后新开的");
        var s = t.Add([Ev(EventKind.Verified, 80, RiskLevel.High)], Boot + Hour + 5000, At(Hour + 5000))!;
        Assert.Equal((1, 1, TimeSpan.FromHours(1)), (s.Opened, s.High, s.Length), "更新等级，时长不变");
        Go(t, false, 2 * Hour);
        Assert.True(t.Add([Ev(EventKind.Verified, 80)], 0, T0) is null, "已经又离开");
    }

    [Test("离开摘要：睡眠算没有记录；先锁屏后睡眠、醒来才补发锁屏、解锁通知先到，三种顺序结果一致")]
    public static void Sleep()
    {
        void Same(AwaySummary? s, string what)
        {
            Assert.True(s is { Worth: true, Gaps.Count: 1 }, what);
            Assert.Equal((At(Hour), At(9 * Hour)), s!.Gaps[0], what + " 的空白时段");
            Assert.True(Math.Abs((s.Length - TimeSpan.FromHours(8)).TotalMinutes) <= 2, what + " 的时长 " + s.Length);
        }
        var a = Present();
        Go(a, false, Hour - Min);
        Assert.True(a.Gap(Boot + Hour, Boot + 9 * Hour, Boot + 9 * Hour, At(9 * Hour)) is null, "还没回来");
        Same(Go(a, true, 9 * Hour + Min), "先锁屏");

        var b = Present();
        Go(b, false, 9 * Hour);
        b.Gap(Boot + Hour, Boot + 9 * Hour, Boot + 9 * Hour, At(9 * Hour));
        Same(Go(b, true, 9 * Hour + Min), "醒来才锁屏");

        var c = Present();
        Go(c, false, Hour - Min);
        Assert.True(Go(c, true, 9 * Hour + 1000) is { Gaps.Count: 0 }, "空白还没报上来");
        Same(c.Gap(Boot + Hour, Boot + 9 * Hour, Boot + 9 * Hour + 2000, At(9 * Hour + 2000)), "解锁先到");

        var d = Present();
        Same(d.Gap(Boot + Hour, Boot + 9 * Hour, Boot + 9 * Hour, At(9 * Hour)), "窗口开着、不锁屏就睡眠");
        Assert.True(Present().Gap(Boot + Hour, Boot + Hour + 9 * Min, Boot + Hour + 9 * Min, At(Hour + 9 * Min)) is null, "窗口开着、只睡了 9 分钟");
        Assert.True(Go(a, false, 10 * Hour) is null && Go(a, true, 10 * Hour + 5 * Min) is null, "睡眠不会带进下一次离开");
    }

    [Test("离开摘要：离开期间系统时间被往前、往后调，时长都不变；时间线范围放宽到两种时间都包括")]
    public static void ClockChanged()
    {
        foreach (int shift in new[] { 3, -3 })
        {
            var t = Present();
            Go(t, false, Hour);
            var s = t.Update(true, Boot + 2 * Hour, At((2 + shift) * Hour))!;
            Assert.Equal(TimeSpan.FromHours(1), s.Length, "时长");
            Assert.Equal((At((1 + shift) * Hour), At((2 + shift) * Hour)), (s.FromUtc, s.ToUtc), "按现在的系统时间显示");
            Assert.True(s.ViewFromUtc <= At(Hour) && s.ViewFromUtc <= s.FromUtc && s.ViewToUtc >= s.ToUtc && s.ViewToUtc >= At(2 * Hour), $"范围 {s.ViewFromUtc:HH:mm} 到 {s.ViewToUtc:HH:mm}");
        }
    }

    [Test("离开摘要：程序没运行的时段写明没有记录；上次运行期间的变化、更早的停机、启动时发现的端口都算上")]
    public static void AcrossRuns()
    {
        // 20:00 离开，22:00 重启过一次（停了 1 小时），次日 1:00 退出，8:00 开机，9:00 打开窗口
        var left = T0.AddHours(-12);
        var t = new AwayTracker();
        t.Start(Boot, T0, left, T0.AddHours(-7));
        Assert.Equal((left, T0), t.Prior!.Value, "要读的范围");
        t.Add([Ev(EventKind.Opened, 70, RiskLevel.High, note: new("NoteFoundAtStart"))], Boot, T0);
        var s = Go(t, true, Hour)!;
        Assert.Equal((1, TimeSpan.FromHours(13)), (s.Opened, s.Length), "历史还没读完");
        s = t.AddPrior([Ev(EventKind.Opened, 80, RiskLevel.Medium, time: left.AddHours(1)), new() { Kind = EventKind.MonitorStopped, TimeUtc = left.AddHours(1) }, new() { Kind = EventKind.MonitorStarted, TimeUtc = left.AddHours(2) },
            new HistoryEvent { Kind = EventKind.Notice, TimeUtc = left.AddHours(4) }.With([new("NoteGap", "30")]), new() { Kind = EventKind.MonitorStopped, TimeUtc = T0.AddHours(-7) },
            Ev(EventKind.Opened, 81, time: T0.AddMinutes(1))], Boot + Hour, At(Hour))!;
        Assert.Equal((2, 1, 1), (s.Opened, s.High, s.Medium), "本次运行的事件不重复算");
        Assert.True(s.Text.Text.Contains("有 3 段共 8 小时 30 分钟没有记录"), s.Text.Text);
        s = t.Add([Ev(EventKind.Opened, 71, note: new("NoteFoundAtStart"))], Boot + Hour, At(Hour))!;
        Assert.Equal(3, s.Opened, "启动时发现的端口晚一点才报上来");
    }

    [Test("离开摘要：没有端口变化、只有漏记的时段时照样显示，而且不说“没有变化”")]
    public static void OnlyGap()
    {
        var t = new AwayTracker();
        t.Start(Boot, T0, null, T0.AddHours(-5)); // 窗口开着时异常退出：没有离开时刻，从最后一条记录算
        var s = Go(t, true, 1000)!;
        Assert.True(s.Worth && s.Gaps.Count == 1 && s.Text.Text.Contains("有记录的时间里没有新开的端口") && s.Text.Text.Contains("没有记录（程序没在运行，或电脑在睡眠）"), s.Text.Text);
        t = new(); t.Start(Boot, T0, T0.AddHours(2), T0.AddHours(1));
        Assert.True(t.Prior is null && Go(t, true, 1000) is null, "上次的时间比现在还晚（系统时间被调回）：从现在算起");
        t = new(); t.Start(Boot, T0, T0.AddMinutes(-3), T0.AddMinutes(-2));
        Assert.True(Go(t, true, 1000) is null, "重启程序只隔了几分钟");
        Assert.Equal(T0.AddHours(1), Present().Since(Boot + Hour, At(Hour)), "窗口开着时退出，从退出算起");
        t = Present(); Go(t, false, Hour);
        Assert.Equal(At(Hour), t.Since(Boot + 3 * Hour, At(3 * Hour)), "离开着退出，沿用离开的时刻");
    }

    [Test("锁屏状态：锁屏、解锁、切换用户、远程断开重连；重连时向系统核对，问不到就保持原样")]
    public static void Session()
    {
        var s = new SessionState(false, false);
        bool? now = null;
        void Step(int code, bool gone, string what) { bool was = s.Gone; Assert.Equal(was != gone, s.Apply(code, () => now), what + " 是否变化"); Assert.Equal(gone, s.Gone, what); }
        Step(7, true, "锁屏"); Step(7, true, "重复的锁屏"); Step(8, false, "解锁");
        Step(4, true, "远程断开"); now = true; Step(3, true, "重连时停在锁屏"); Step(8, false, "随后解锁");
        Step(4, true, "再断开"); now = false; Step(3, false, "重连后已经是桌面，系统没有补发解锁");
        Step(7, true, "锁屏后"); Step(2, true, "切到其他用户"); now = null; Step(1, true, "切回来，问不到状态：仍按锁着"); Step(8, false, "解锁");
        Step(9, false, "无关的通知"); Step(6, false, "注销");
        Assert.True(new SessionState(true, false).Gone, "启动时就锁着");
    }

    [Test("扫描中断一分钟以上：写进历史并报告起止时间；短的不写；旧历史没有新字段也能读，新字段不影响旧字段")]
    public static void MonitorGap()
    {
        using var w = new EngineTests.World();
        var gaps = new List<(long, long)>();
        using (var m = w.Run())
        {
            m.Gapped += (a, b) => { lock (gaps) gaps.Add((a, b)); };
            var seen = typeof(PortMonitor).GetField("_seen", BindingFlags.NonPublic | BindingFlags.Instance)!;
            seen.SetValue(m, Clock.Ms - 30_000);
            Thread.Sleep(1300);
            Assert.Equal(0, gaps.Count, "30 秒不算");
            long from = Clock.Ms - 125_000;
            seen.SetValue(m, from);
            EngineTests.World.Wait(() => gaps.Count > 0, "发现中断");
            Assert.True(gaps[0].Item1 == from && gaps[0].Item2 - from is >= 125_000 and < 135_000, "起止时间");
        }
        var e = w.History.Read().Single(x => x.Kind == EventKind.Notice && x.Note!.Contains("没有记录"));
        Assert.Equal("前 2 分钟没有记录（电脑睡眠，或程序被暂停）", e.Note, "历史");
        Assert.Equal(1, gaps.Count, "只报一次");
    }
}
