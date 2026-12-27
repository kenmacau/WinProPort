using WinProPort.Core;

namespace WinProPort.Tests;

public static class WatchTests
{
    private static long _version;
    private static ProcInfo Prog(string path, uint pid = 100, bool exited = false) => new() { Id = new(pid, 1), Name = path.StartsWith("name:") ? path[5..] : Path.GetFileName(path), Path = path.StartsWith("name:") ? null : path, Exited = exited, Signature = new(SignatureState.Unsigned) };
    private static readonly ProcInfo A = Prog(@"C:\Demo\a.exe"), A2 = Prog(@"C:\Demo\a.exe", 200), B = Prog(@"C:\Demo\b.exe", 300);
    private static PortRow Row(ushort port, ProcInfo p, RiskLevel level = RiskLevel.Low, Proto proto = Proto.Tcp, uint ip = 0x7F000001) =>
        new(new(new(proto, false, ip, 0, port, 0, 0, 0, p.Id.Pid), p.Id.StartTime, true), proto == Proto.Tcp ? TcpState.Listen : TcpState.None, "127.0.0.1", "—", BindScope.Loopback, p, p.Signature, "", default, default, new(level, 0, []), true, false, false);
    private static Snapshot Snap(params PortRow[] rows) => new(++_version, DateTime.UtcNow, rows, default);
    private static WatchList Port(ushort port, params PortRow[] now)
    {
        var w = new WatchList(new());
        w.Update(Snap(now), 0);
        Assert.True(w.Add(new() { Proto = Proto.Tcp, Port = port }, Snap(now)), "加入");
        return w;
    }
    private static string Say(IEnumerable<WatchChange> c) => string.Join("；", c.Select(x => $"{x.Kind} {x.PortName} {x.Name}{(x.Old is null ? "" : "←" + x.Old)}{(x.Quiet ? " 静默" : "")}"));

    [Test("关注端口：加入时不提醒；关闭 5 秒后才提醒一次；5 秒内同一程序重开不提醒，只在有待确认时才需要计时")]
    public static void Restart()
    {
        var w = Port(80, Row(80, A));
        Assert.True(w.NextDue is null, "没有计时");
        Assert.Equal("", Say(w.Update(Snap(), 1000)), "刚不见");
        Assert.Equal(6000L, w.NextDue!.Value, "5 秒后确认");
        Assert.Equal("", Say(w.Update(Snap(Row(81, B)), 3000)), "其他端口变化不影响");
        Assert.Equal(6000L, w.NextDue!.Value, "不顺延");
        Assert.Equal("", Say(w.Update(Snap(Row(80, A2)), 5000)), "同一程序、新进程重开");
        Assert.True(w.NextDue is null, "取消计时");
        w.Update(Snap(), 10_000);
        Assert.Equal("", Say(w.Confirm(14_999)), "没到时间");
        Assert.Equal("Closed TCP 80 a.exe", Say(w.Confirm(15_000)), "确认关闭");
        Assert.True(w.NextDue is null && Say(w.Confirm(16_000)) == "" && Say(w.Update(Snap(), 17_000)) == "", "只提醒一次，不再计时");
        Assert.Equal("Opened TCP 80 a.exe", Say(w.Update(Snap(Row(80, A)), 20_000)), "再打开");
    }

    [Test("关注端口：重启后换了程序马上提醒；关掉以后被别的程序占用要说明上次是谁；多一个程序也提醒，其中一个重启不误报")]
    public static void Changed()
    {
        var w = Port(80, Row(80, A));
        w.Update(Snap(), 1000);
        Assert.Equal("Changed TCP 80 b.exe←a.exe", Say(w.Update(Snap(Row(80, B)), 3000)), "5 秒内换程序");
        Assert.Equal("Changed TCP 80 a.exe←b.exe", Say(w.Update(Snap(Row(80, A)), 4000)), "同一次扫描里直接换");
        w.Update(Snap(), 10_000); w.Confirm(15_000);
        Assert.Equal("Opened TCP 80 b.exe←a.exe", Say(w.Update(Snap(Row(80, B)), 99_000)), "关了很久后换程序打开");
        Assert.Equal("Added TCP 80 a.exe←b.exe", Say(w.Update(Snap(Row(80, B), Row(80, A, ip: 0)), 100_000)), "又多一个程序");
        Assert.Equal("", Say(w.Update(Snap(Row(80, B)), 101_000)), "其中一个走了");
        Assert.Equal("", Say(w.Update(Snap(Row(80, B), Row(80, A2, ip: 0)), 105_000)), "它重启回来");
        w.Update(Snap(Row(80, B)), 110_000);
        Assert.Equal("Added TCP 80 a.exe←b.exe", Say(w.Update(Snap(Row(80, B), Row(80, A)), 120_000)), "走了超过 5 秒又回来");
        var moved = Port(80, Row(80, A)).Update(Snap(Row(80, Prog(@"C:\Temp\a.exe"))), 1);
        Assert.Equal("Changed TCP 80 a.exe←a.exe", Say(moved), "同名不同位置");
        Assert.Equal("程序名没变（a.exe），但文件位置和原来不同", moved[0].Detail.Text, "说明");
        Assert.Equal("", Say(Port(80, Row(80, A)).Update(Snap(Row(80, Prog("name:进程已退出", 1, true))), 1)), "读不到是谁，不当成换了程序");
        Assert.Equal("", Say(Port(80, Row(80, A)).Update(Snap(Row(80, Prog("name:a.exe"))), 1)), "这次只读得到名字，名字相同");
        Assert.Equal("Changed TCP 80 c.exe←a.exe", Say(Port(80, Row(80, A)).Update(Snap(Row(80, Prog("name:c.exe"))), 1)), "只读得到名字，名字不同");
    }

    [Test("关注程序：打开新端口、关闭端口都提醒；浏览器类临时 UDP 端口不算；和关注端口重复时只算一次")]
    public static void Program()
    {
        var w = new WatchList(new());
        w.Update(Snap(Row(80, A)), 0);
        w.Add(WatchList.ForProgram(Row(80, A)), Snap(Row(80, A)));
        w.Add(WatchList.ForPort(Row(90, A)), Snap(Row(80, A)));
        Assert.True(!w.Add(WatchList.ForPort(Row(90, B)), Snap()) && w.Has(WatchList.ForProgram(Row(1, A2))) && !w.Has(WatchList.ForProgram(Row(1, B))), "不重复加入");
        Assert.Equal("Opened TCP 90 a.exe", Say(w.Update(Snap(Row(80, A), Row(90, A), Row(50000, A, proto: Proto.Udp), Row(70, B)), 1000)), "一次");
        w.Update(Snap(), 2000);
        Assert.Equal("Closed TCP 80 a.exe；Closed TCP 90 a.exe", Say(w.Confirm(7000).OrderBy(c => c.Port)), "都关了");
        Assert.True(w.Status(w.Items[0]).Text == "现在没有开端口" && w.Status(w.Items[1]).Text == "没开（上次是 a.exe）", w.Status(w.Items[1]).Text);
        w.Update(Snap(Row(80, A), Row(443, A)), 8000);
        Assert.Equal("开着 2 个端口：TCP 80, TCP 443", w.Status(w.Items[0]).Text, "状态");
        w.Remove(w.Items[0]); w.Remove(w.Items[0]);
        Assert.True(w.Items.Count == 0 && w.NextDue is null && Say(w.Update(Snap(), 9000)) == "", "删光后什么都不做");
    }

    [Test("换手只提醒一条：a 换成 b，四种关注组合，同一次扫描或跨两次扫描，都不说端口关闭了")]
    public static void Handover()
    {
        var bad = new List<string>();
        foreach (var (what, want, items) in new (string, string, WatchItem[])[]
        {
            ("端口+a", "Changed TCP 80 b.exe←a.exe", [WatchList.ForPort(Row(80, A)), WatchList.ForProgram(Row(80, A))]),
            ("端口+b", "Changed TCP 80 b.exe←a.exe", [WatchList.ForPort(Row(80, A)), WatchList.ForProgram(Row(80, B))]),
            ("a+b", "Changed TCP 80 b.exe←a.exe", [WatchList.ForProgram(Row(80, A)), WatchList.ForProgram(Row(80, B))]),
            ("只有 a", "Left TCP 80 b.exe←a.exe", [WatchList.ForProgram(Row(80, A))]),
        })
            foreach (bool gap in new[] { false, true })
            {
                var w = new WatchList(new());
                w.Update(Snap(Row(80, A)), 0);
                foreach (var i in items) w.Add(i, Snap(Row(80, A)));
                var all = new List<WatchChange>();
                if (gap) all.AddRange(w.Update(Snap(), 1000));
                all.AddRange(w.Update(Snap(Row(80, B)), 2000));
                if (w.NextDue is { } due) all.AddRange(w.Confirm(due));
                if (Say(all) != want) bad.Add($"{what}{(gap ? "，跨两次扫描" : "")}：{Say(all)}");
            }
        Assert.True(bad.Count == 0, "\n          " + string.Join("\n          ", bad));
    }

    [Test("关闭确认要等到期以后的扫描：间隔 1、2、5 秒，重启都不误报；一直不在才报；一起用端口的程序重启也不误报")]
    public static void Intervals()
    {
        foreach (int gap in new[] { 1000, 2000, 5000 })
        {
            // 每次扫描都比间隔晚一点；到期时扫描循环会提前多扫一次，扫到已经重开
            var w = Port(80, Row(80, A));
            w.Update(Snap(), 10_000, gap);
            Assert.Equal("", Say(w.Confirm(14_990)), $"{gap}：到期之前开始的扫描不算");
            Assert.Equal("", Say(w.Confirm(Snap(Row(80, A2)) with { AtMs = 15_016, PrevMs = 15_016 - gap }, 15_016)), $"{gap}：到期后的扫描看到它回来了");
            Assert.True(w.NextDue is null, "不再等");
            Assert.Equal("", Say(w.Update(Snap(), 30_000, gap)), "又不见");
            Assert.Equal("Changed TCP 80 b.exe←a.exe", Say(w.Confirm(Snap(Row(80, B)) with { AtMs = 35_016, PrevMs = 35_016 - gap }, 35_016)), $"{gap}：到期后的扫描看到换了程序");
            w.Update(Snap(), 50_000, gap);
            Assert.Equal("Closed TCP 80 b.exe", Say(w.Confirm(55_016)), $"{gap}：仍不在");
            Assert.Equal("", Say(w.Confirm(56_000)), "只报一次");

            var two = Port(80, Row(80, A), Row(80, B));
            two.Update(Snap(Row(80, B)), 100_000, gap);
            Assert.Equal("", Say(two.Update(Snap(Row(80, B), Row(80, A2)), 100_000 + gap + 16, gap)), $"{gap}：下一次扫描就回来");
            two.Update(Snap(Row(80, B)), 200_000, gap);
            Assert.Equal("Added TCP 80 a.exe←b.exe", Say(two.Update(Snap(Row(80, B), Row(80, A2)), 215_000, gap)), $"{gap}：走了很久才回来");
        }
    }

    [Test("换手的其他情况：IPv4 和 IPv6 两个监听、TCP 和 UDP 不混淆、一起用端口、启动时发现、读不到新程序")]
    public static void HandoverEdges()
    {
        static PortRow V6(PortRow r) => r with { Key = r.Key with { Raw = r.Key.Raw with { V6 = true, Local = 1 } } };
        WatchList Of(PortRow[] now, params WatchItem[] items) { var w = new WatchList(new()); w.Update(Snap(now), 0); foreach (var i in items) w.Add(i, Snap(now)); return w; }
        WatchItem p80 = WatchList.ForPort(Row(80, A)), a = WatchList.ForProgram(Row(80, A)), b = WatchList.ForProgram(Row(80, B));
        PortRow[] dual = [Row(80, A), V6(Row(80, A))];

        foreach (var items in new WatchItem[][] { [p80, a], [p80, b], [a, b], [p80, a, b] })
        {
            var w = Of(dual, [.. items.Select(Clone)]);
            Assert.Equal("Changed TCP 80 b.exe←a.exe", Say(w.Update(Snap(Row(80, B), V6(Row(80, B))), 1000)), "两个监听一起换，只有一条");
            Assert.True(w.NextDue is null, "没有剩下要确认的");
            w = Of(dual, [.. items.Select(Clone)]);
            Assert.Equal("", Say(w.Update(Snap(Row(80, A)), 1000)), "只少了 IPv6 那个，端口还是它的");
            var got = w.Update(Snap(Row(80, A), V6(Row(80, B))), 2000).Concat(w.Update(Snap(Row(80, B), V6(Row(80, B))), 3000)).ToList();
            if (w.NextDue is { } due) got.AddRange(w.Confirm(due));
            Assert.Equal("Added TCP 80 b.exe←a.exe", Say(got), "IPv6 先换、IPv4 后换，也只有一条");
        }

        // UDP 上的程序不算接手 TCP 端口
        var t = Of([Row(80, A)], Clone(a));
        Assert.Equal("", Say(t.Update(Snap(Row(80, B, proto: Proto.Udp)), 1000)), "TCP 不见了，UDP 上是别的程序");
        Assert.Equal("Closed TCP 80 a.exe", Say(t.Confirm(6000)), "TCP 真的关了");
        t = Of([Row(80, A), Row(80, A, proto: Proto.Udp)], Clone(a), Clone(b));
        Assert.Equal("Changed UDP 80 b.exe←a.exe", Say(t.Update(Snap(Row(80, A), Row(80, B, proto: Proto.Udp)), 1000)), "只有 UDP 换了");
        Assert.True(t.NextDue is null, "TCP 没有受影响");

        // 本来就一起用：走掉的可能在重启，等确认；之后说明不再使用
        t = Of([Row(80, A), Row(80, B)], Clone(a));
        Assert.Equal("", Say(t.Update(Snap(Row(80, B)), 1000)), "先等");
        Assert.Equal("", Say(t.Update(Snap(Row(80, B), Row(80, A2)), 3000)), "重启回来");
        t.Update(Snap(Row(80, B)), 10_000);
        var left = t.Confirm(15_000);
        Assert.Equal("Left TCP 80 b.exe←a.exe", Say(left), "确认后");
        t = Of([Row(80, A), Row(80, B)], Clone(a), Clone(b));
        t.Update(Snap(), 1000);
        Assert.Equal("Closed TCP 80 a.exe、b.exe", Say(t.Confirm(6000)), "两个都关了，合成一条");
        t = Of([Row(80, B)], Clone(a), Clone(b));
        Assert.Equal("Added TCP 80 a.exe←b.exe", Say(t.Update(Snap(Row(80, A), Row(80, B)), 1000)), "只按程序关注时又来一个");

        // 接手的程序读不到
        t = Of([Row(80, A)], Clone(a));
        t.Update(Snap(Row(80, Prog("name:进程已退出", 1, true))), 1000);
        var unknown = t.Confirm(6000);
        Assert.Equal("Left TCP 80 ←a.exe", Say(unknown), "端口还开着，不能说关闭");
        Assert.Equal("", Say(Of([Row(80, A)], Clone(a)).Update(Snap(Row(80, Prog("name:a.exe"))), 1)), "同一个程序这次只读得到名字");

        // 没运行期间换的手
        Assert.Equal("Left TCP 80 b.exe←a.exe 静默", Say(Reload(Of([Row(80, A)], Clone(a))).Update(Snap(Row(80, B)), 1)), "只关注 a");
        Assert.Equal("Changed TCP 80 b.exe←a.exe", Say(Reload(Of([Row(80, A)], Clone(a), Clone(b))).Update(Snap(Row(80, B)), 1)), "a 和 b");

        // 文字：通知、合并、离开摘要说法一致，两种语言
        foreach (var (zh, title, detail, also, away) in new[]
        {
            (true, "关注的 a.exe 不再使用 TCP 80", "端口还开着，现在是 b.exe 在用", "你关注的 a.exe 不再使用这个端口。", "关注的端口有 1 个变化：a.exe 不再使用 TCP 80。"),
            (false, "Watched a.exe no longer uses TCP 80", "The port is still open, now used by b.exe", "a.exe on your watch list no longer uses this port.", "1 watched port changed: a.exe no longer uses TCP 80."),
        })
        {
            L.Use(zh);
            try
            {
                var toast = Toast.Watch(left[0], false);
                Assert.Equal((title, detail), (toast.Title, toast.Body), "单独通知");
                Assert.Equal(L.T("WatchDetailLeftUnknown"), unknown[0].Detail.Text, "读不到");
                Assert.True(Toast.New(new AlertInfo([Row(80, B)], default, AlertDecision.Popup, []) { Watch = left[0] }).Body.Contains(also), "和新端口合成一条");
                Assert.True(Toast.Merged([], [left[0], left[0]]).Body.Contains(left[0].Short.Text), "合并");
                var tr = new AwayTracker();
                tr.Start(0, default, null, null); tr.Update(true, 0, new(2026, 1, 1)); tr.Update(false, 1, new(2026, 1, 1));
                tr.AddWatch(left, 20_000, new(2026, 1, 1));
                Assert.True(tr.Update(true, 3_600_001, new(2026, 1, 2))!.Text.Text.Contains(away), "离开摘要：" + tr.Update(true, 3_600_002, new(2026, 1, 2))?.Text.Text);
            }
            finally { L.Use(true); }
        }
        static WatchItem Clone(WatchItem i) => new() { Proto = i.Proto, Port = i.Port, Program = i.Program, Name = i.Name };
    }

    [Test("换手和新端口告警对得上：变化指向新程序，App 凭它把两者合成一条")]
    public static void HandoverMatchesAlert()
    {
        foreach (var items in new WatchItem[][] { [WatchList.ForPort(Row(80, A)), WatchList.ForProgram(Row(80, A))], [WatchList.ForPort(Row(80, A)), WatchList.ForProgram(Row(80, B))], [WatchList.ForProgram(Row(80, A)), WatchList.ForProgram(Row(80, B))], [WatchList.ForProgram(Row(80, A))] })
        {
            var w = new WatchList(new());
            w.Update(Snap(Row(80, A)), 0);
            foreach (var i in items) w.Add(i, Snap(Row(80, A)));
            w.Update(Snap(), 1000);
            var c = w.Update(Snap(Row(80, B, RiskLevel.High)), 2000);
            Assert.True(c.Count == 1 && w.NextDue is null && c[0].ProgramKey == B.ProgramKey && c[0].Level == RiskLevel.High && c[0].Key!.Value.Raw.Pid == B.Id.Pid && !c[0].Quiet, Say(c));
        }
    }

    private static WatchList Reload(WatchList w)
    {
        string f = Path.Combine(Path.GetTempPath(), "wpp-watch-" + Guid.NewGuid().ToString("N") + ".json");
        try { Assert.True(new JsonStore<WatchData>(f).Save(w.Copy()), "保存"); return new(new JsonStore<WatchData>(f).Load().Value.Normalize()); }
        finally { File.Delete(f); }
    }

    [Test("关注列表重启：上次开着现在没开，只更新状态不说“刚刚关闭”；没变不提醒；启动时已换程序要提醒；待确认时退出不漏")]
    public static void AcrossRuns()
    {
        var w = Port(80, Row(80, A));
        Assert.Equal("", Say(Reload(w).Update(Snap(Row(80, A2)), 1)), "没变");
        var again = Reload(w);
        Assert.Equal("Closed TCP 80 a.exe 静默", Say(again.Update(Snap(), 1)), "没开");
        Assert.True(again.NextDue is null && again.Status(again.Items[0]).Text == "没开（上次是 a.exe）", "状态：" + again.Status(again.Items[0]).Text);
        Assert.Equal("Opened TCP 80 a.exe 静默", Say(Reload(again).Update(Snap(Row(80, A)), 1)), "没运行期间打开的");
        Assert.Equal("Changed TCP 80 b.exe←a.exe", Say(Reload(w).Update(Snap(Row(80, B)), 1)), "没运行期间换了程序");
        w.Update(Snap(), 1000);
        Assert.Equal("Closed TCP 80 a.exe 静默", Say(Reload(w).Update(Snap(), 1)), "等确认的 5 秒里退出，下次启动显示没开");
        var p = new WatchList(new()); p.Update(Snap(Row(80, A), Row(81, A)), 0); p.Add(WatchList.ForProgram(Row(80, A)), Snap(Row(80, A), Row(81, A)));
        Assert.Equal("Closed TCP 81 a.exe 静默", Say(Reload(p).Update(Snap(Row(80, A)), 1)), "关注的程序少了一个端口");
        Assert.Equal("正在读取端口…", Reload(p).Status(Reload(p).Items[0]).Text, "第一次扫描前");
        Assert.Equal("", Say(Reload(w).Update(new(0, default, [], default), 1)), "还没扫描过的空快照不算");
    }

    [Test("关注确认期间睡眠：醒来先再等 5 秒，不拿睡前的快照下结论")]
    public static void SleepWhilePending()
    {
        var w = Port(80, Row(80, A));
        w.Update(Snap(), 1000);
        Assert.Equal("", Say(w.Confirm(8 * 3600_000)), "睡了 8 小时才到点");
        Assert.Equal(8 * 3600_000 + 5000L, w.NextDue!.Value, "重新等");
        Assert.Equal("", Say(w.Update(Snap(Row(80, A)), 8 * 3600_000 + 2000)), "醒来后端口还在");
        w.Update(Snap(), 9 * 3600_000);
        Assert.Equal("Closed TCP 80 a.exe", Say(w.Confirm(9 * 3600_000 + 5100)), "正常确认");
    }

    [Test("关注提醒的次数：同一端口 10 分钟内最多 4 次，第 4 次说明不再提醒；换了程序分开计数")]
    public static void Quota()
    {
        var w = Port(80);
        WatchChange C(WatchKind k, ushort port = 80) => new(k, Proto.Tcp, port, "a.exe", null, "a", RiskLevel.Low, null, 0);
        for (int i = 0; i < 4; i++) Assert.Equal((true, i == 3), w.TryToast(C(i % 2 == 0 ? WatchKind.Opened : WatchKind.Closed), i * 1000), "第 " + (i + 1));
        Assert.Equal((false, false), w.TryToast(C(WatchKind.Opened), 5000), "第 5 次");
        Assert.True(w.TryToast(C(WatchKind.Changed), 5000).Allowed && w.TryToast(C(WatchKind.Closed, 81), 5000).Allowed, "换了程序、别的端口");
        Assert.True(w.TryToast(C(WatchKind.Opened), 600_001).Allowed, "10 分钟后");
    }

    [Test("关注通知的文字：长度在限制内；和新端口合成一条时，风险等级、原因和原来的程序都在；两种语言")]
    public static void Texts()
    {
        var row = Row(8080, Prog(@"C:\Demo\" + new string('长', 90) + ".exe"), RiskLevel.High) with { Risk = new(RiskLevel.High, 80, [new(new("Port4444"), 80)]) };
        var change = new WatchChange(WatchKind.Changed, Proto.Tcp, 8080, row.Process.Name, "old-server.exe", row.Process.ProgramKey, RiskLevel.High, row.Key, 0);
        var alert = new AlertInfo([row], default, AlertDecision.Popup, []) { Watch = change };
        foreach (bool zh in new[] { true, false })
        {
            L.Use(zh);
            try
            {
                var t = Toast.New(alert);
                Assert.True(t.Warning && t.Title.Contains("8080") && t.Title.Contains(L.T("RiskHigh")) && t.Body.Contains("old-server.exe") && t.Body.Contains("Metasploit") && t.Body.Length <= 255 && t.Title.Length <= 63, t.Title + "\n" + t.Body);
                Assert.True(Toast.New(alert with { Watch = null }) != t, "没关注时不提");
                foreach (var k in Enum.GetValues<WatchKind>())
                    foreach (var last in new[] { true, false })
                    {
                        var w = Toast.Watch(change with { Kind = k }, last);
                        Assert.True(w.Title.Contains("TCP 8080") && w.Title.Length <= 63 && w.Body.Length <= 255 && w.Warning, w.Title);
                    }
                Assert.True(!Toast.Watch(change with { Kind = WatchKind.Closed, Level = RiskLevel.Normal }, false).Warning, "普通关闭不用警告图标");
                var many = Enumerable.Range(1, 9).Select(i => change with { Port = (ushort)(60000 + i), Kind = WatchKind.Closed, Level = RiskLevel.Normal }).ToList();
                var m = Toast.Merged([alert, alert, alert], [.. many, change]);
                Assert.True(m.Title == L.T("ToastMerged", 3) && m.Body.Length <= 255 && m.Body.Contains(change.Short.Text), "换了程序的排最前：" + m.Body);
                Assert.True(Toast.Merged([], many) is { Warning: false } x && x.Title == L.T("WatchMerged", 9) && x.Body.Length <= 255, "只有关注的");
                Assert.Equal(Toast.Merged([alert]), Toast.Merged([alert], []), "没有关注变化时和以前一样");
            }
            finally { L.Use(true); }
        }
    }

    [Test("关注文件：坏了从备份恢复，都坏了就清空并保留原文件；手工改坏的条目去掉；保存失败的说明带上关注列表，原有说明不变")]
    public static void File_()
    {
        string dir = Path.Combine(Path.GetTempPath(), "wpp-watch-" + Guid.NewGuid().ToString("N")), f = Path.Combine(dir, "watch.json");
        try
        {
            var store = new JsonStore<WatchData>(f);
            store.Save(new() { Items = [new() { Port = 80 }] });
            store.Save(new() { Items = [new() { Port = 80 }, new() { Program = "a", Name = "a.exe" }] });
            File.WriteAllText(f, "{ 坏了");
            var (v, o) = new JsonStore<WatchData>(f).Load();
            Assert.True(o == LoadOutcome.RecoveredFromBackup && v.Items.Count == 1 && File.Exists(f + ".corrupt"), "从备份恢复");
            File.WriteAllText(f, "x"); File.WriteAllText(f + ".bak", "y");
            Assert.Equal(LoadOutcome.ResetToDefault, new JsonStore<WatchData>(f).Load().Outcome, "都坏了");
            File.WriteAllText(f, """{"Items":[null,{"Port":0},{"Program":""},{"Port":80,"Seen":null},{"Port":80},{"Port":80,"Proto":"Udp","Seen":[null,{"Port":0},{"Port":80,"Programs":null}]},{"Program":"p"}],"Later":1}""");
            var n = new JsonStore<WatchData>(f).Load().Value.Normalize();
            Assert.Equal("TCP 80,UDP 80,p", string.Join(",", n.Items.Select(i => i.Program ?? $"{i.Proto.ToString().ToUpperInvariant()} {i.Port}")), "清理后");
            Assert.True(new WatchList(n).Update(Snap(Row(80, A)), 1).Count > 0, "清理后能用");
            using (new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.None)) Assert.True(!store.Save(new()) && store.SaveError != null, "被占用时保存失败要报出来");
            Assert.True(store.Save(new()) && store.SaveError is null, "之后恢复");
        }
        finally { Directory.Delete(dir, true); }
        Assert.True(SaveNotice.Text(false, false, true)!.StartsWith("关注列表没有保存成功") && SaveNotice.Text(true, true, true)!.StartsWith("设置、信任列表和已知端口，以及关注列表没有保存成功"), "说明");
        Assert.Equal(SaveNotice.Text(true, false), SaveNotice.Text(true, false, false), "原有说明");
    }

    [Test("离开摘要带上关注端口的变化：只留每个端口最后一次；确认时已经回来的按发生时刻补进去；回来后才发生的不算")]
    public static void InAway()
    {
        var t0 = new DateTime(2026, 3, 1, 8, 0, 0, DateTimeKind.Utc);
        WatchChange C(WatchKind k, ushort port, long tick, bool start = false) => new(k, Proto.Tcp, port, "a.exe", null, "a", RiskLevel.Low, null, tick, start, start);
        var t = new AwayTracker();
        t.Start(0, t0, null, null); t.Update(true, 0, t0); t.Update(false, 1000, t0);
        t.AddWatch([C(WatchKind.Opened, 80, 500)], 1000, t0);
        t.AddWatch([C(WatchKind.Closed, 81, 2000), C(WatchKind.Closed, 82, 3000), C(WatchKind.Opened, 81, 4000)], 4000, t0);
        var s = t.Update(true, 3_601_000, t0.AddHours(1))!;
        Assert.True(s.Worth && s.Opened == 0, "只有关注的变化也值得显示");
        Assert.Equal("离开了 1 小时 0 分钟。没有新开的端口。关注的端口有 2 个变化：TCP 81 打开了、TCP 82 关闭了。", s.Text.Text, "文字");
        Assert.True(t.AddWatch([C(WatchKind.Closed, 83, 3_602_000)], 3_607_000, t0) is null, "回来后才关的");
        Assert.Equal(3, t.AddWatch([C(WatchKind.Closed, 84, 3_600_000)], 3_605_000, t0)!.Watched.Count, "回来前刚关、回来后才确认的");
        t = new(); t.Start(0, t0, t0.AddHours(-3), t0.AddHours(-2));
        t.Update(true, 100, t0);
        Assert.Equal(1, t.AddWatch([C(WatchKind.Closed, 80, 900, true)], 900, t0)!.Watched.Count, "没运行期间关的，启动后第一次扫描才知道");
    }
}
