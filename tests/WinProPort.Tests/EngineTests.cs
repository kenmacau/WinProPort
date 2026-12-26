using System.Collections.Concurrent;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>文件身份核对的规则（纯数据）。</summary>
public static class FileIdentityTests
{
    private static readonly DateTime T = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private static SignatureInfo Valid(string p) => new(SignatureState.Valid, p);
    private static SignatureInfo Unsigned(string h) => new(SignatureState.Unsigned, Sha256: h);
    private static readonly SignatureInfo Denied = new(SignatureState.AccessDenied), Missing = new(SignatureState.FileMissing);

    private static KnownEntry Known(SignatureInfo first)
    {
        var k = new KnownEntry { Program = "a", Acked = true, Baseline = true, LastAlertUtc = T };
        k.CheckFile(first);
        return k;
    }

    [Test("文件身份：同一发布者升级、同一哈希 = 没变")]
    public static void Same()
    {
        var k = Known(Valid("A"));
        Assert.Equal(FileCheck.Same, k.CheckFile(Valid("A"))); Assert.True(k.IsKnown, "同发布者升级仍是已知");
        k = Known(Unsigned("X"));
        Assert.Equal(FileCheck.Same, k.CheckFile(Unsigned("X"))); Assert.True(k.IsKnown, "同哈希仍是已知");
        k = Known(new(SignatureState.Invalid, "A", "过期", "X"));
        Assert.Equal(FileCheck.Same, k.CheckFile(new(SignatureState.Invalid, "A", "过期", "X")));
    }

    [Test("文件身份：换发布者、变未签名、哈希变、签名失效 = 变了，且不受冷却期影响")]
    public static void Changed()
    {
        foreach (var (a, b) in new[]
        {
            (Valid("A"), Valid("B")), (Valid("A"), Unsigned("X")), (Unsigned("X"), Unsigned("Y")), (Unsigned("X"), Valid("A")),
            (Valid("A"), new SignatureInfo(SignatureState.Invalid, "A", "内容对不上", "Z")), // 自称还是 A，但签名无效，不能算同一发布者
        })
        {
            var k = Known(a);
            Assert.Equal(FileCheck.Changed, k.CheckFile(b), $"{a} → {b}");
            Assert.Equal(KnownEntry.ChangedNote, k.FileNote);
            Assert.Equal(AlertDecision.Popup, new AlertPolicy().Decide(T.AddSeconds(5), Proto.Tcp, 80, "a", k, false, RiskLevel.Low));
            k.Acknowledge(b);
            Assert.True(k.IsKnown && k.CheckFile(b) == FileCheck.Same, "确认后以新文件为准");
        }
    }

    [Test("文件身份：签名没查完不下结论；读不到文件说“无法确认”，不说“变了”，也不放过")]
    public static void Unknown()
    {
        var k = Known(Unsigned("X"));
        Assert.Equal(FileCheck.Pending, k.CheckFile(SignatureInfo.Pending)); Assert.True(k.IsKnown, "未出结果不改状态");
        Assert.Equal(AlertDecision.SilentVerifying, new AlertPolicy().Decide(T, Proto.Tcp, 80, "a", k, false, RiskLevel.Low, pending: true));
        foreach (var s in new[] { Denied, Missing })
        {
            k = Known(Unsigned("X"));
            Assert.Equal(FileCheck.Unverifiable, k.CheckFile(s)); Assert.Equal(KnownEntry.UnreadableNote, k.FileNote);
            Assert.Equal(AlertDecision.Popup, new AlertPolicy().Decide(T, Proto.Tcp, 80, "a", k, false, RiskLevel.Low));
            Assert.Equal(FileCheck.Same, k.CheckFile(Unsigned("X"))); Assert.True(k.IsKnown, "又读到了且没变，恢复已知");
            k.CheckFile(s);
            Assert.Equal(FileCheck.Changed, k.CheckFile(Unsigned("Y")), "读不到期间不能丢掉原来的记录");
        }
    }

    [Test("文件身份：一直读不到的程序不反复告警；后来读到但未签名则提醒一次")]
    public static void AlwaysUnreadable()
    {
        var k = Known(Denied);
        Assert.Equal(FileCheck.Recorded, k.CheckFile(Denied)); Assert.True(k.IsKnown, "与记录时情况相同");
        Assert.Equal(FileCheck.Recorded, Known(Denied).CheckFile(Valid("A")), "读到有效签名，直接补记");
        Assert.Equal(FileCheck.Unverifiable, k.CheckFile(Unsigned("X"))); Assert.Equal(KnownEntry.LateNote, k.FileNote);
    }

    [Test("信任范围：旧规则缺字段按“仅本机”，说明里写明范围")]
    public static void LegacyTrust()
    {
        var old = new TrustRule { Program = "p", Port = 80, Publisher = "A" };
        Assert.True(old.Matches(Proto.Tcp, 80, BindScope.Loopback, "p", Valid("A")), "仅本机");
        Assert.True(!old.Matches(Proto.Tcp, 80, BindScope.SpecificAddress, "p", Valid("A")), "指定网卡");
        Assert.True(!old.Matches(Proto.Tcp, 80, BindScope.AllInterfaces, "p", Valid("A")), "所有网卡");
        Assert.True(old.Describe.Contains("仅本机"), old.Describe);
        Assert.True((old with { Port = 0 }).Matches(Proto.Udp, 9, BindScope.AllInterfaces, "p", Valid("A")), "所有端口不限范围");
        Assert.True((old with { Port = 0 }).Describe.Contains("不限监听范围"), "写明不限范围");
        Assert.True((old with { Scope = BindScope.AllInterfaces }).Describe.Contains("所有网卡"), "所有网卡");
    }

    [Test("签名未出结果：不显示“正常”或“低”，不占低风险通知名额")]
    public static void Provisional()
    {
        RiskResult Eval(string path, SignatureInfo s) => RiskEngine.Evaluate(new(Proto.Tcp, 8080, BindScope.Loopback, true, "a.exe", path, s));
        Assert.Equal("签名检查中", Eval(@"C:\a\a.exe", SignatureInfo.Pending).Label);
        Assert.Equal("留意（签名检查中）", Eval(@"C:\Users\x\Downloads\a.exe", SignatureInfo.Pending).Label);
        Assert.Equal("正常", Eval(@"C:\a\a.exe", Valid("A")).Label);
        var b = new PopupBudget();
        for (int i = 0; i < PopupBudget.LowLimit; i++) b.TryTake(T, RiskLevel.Low);
        Assert.True(!b.TryTake(T, RiskLevel.Low), "低风险名额已满");
        Assert.True(b.TryTake(T, RiskLevel.Normal, provisional: true), "签名未出结果的不排队");
        Assert.True(PopupBudget.MergeDeadline.TotalSeconds + 1 + 0.2 < 2, "扫描间隔 + 合并截止 + 显示余量必须小于 2 秒");
        var w = new StringWriter();
        CsvExport.Write(w, [new() { TimeUtc = T, Kind = EventKind.Opened, Port = 80, Checking = true }]);
        Assert.True(w.ToString().Contains("签名检查中"), "导出也要写明");
    }

    [Test("已封锁端口列表：只列自己的规则，不依赖端口是否在用，每条都能生成解封参数（假数据，未实机执行）")]
    public static void BlockedList()
    {
        const string head = "v2.33|Action=Block|Active=TRUE|Dir=In|";
        var rules = Firewall.OwnRules([
            head + "Protocol=17|LPort=5353|Name=WinProPort_Block_UDP_5353|",
            head + "Protocol=6|LPort=80|Name=WinProPort_Block_TCP_80|",
            head + "Protocol=6|LPort=80|Name=WinProPort_Block_TCP_80|",
            head + @"Protocol=6|Profile=Public|App=D:\x\wppprobe.exe|Name=WppProbe|",
            head.Replace("Active=TRUE", "Active=FALSE") + "Protocol=6|LPort=81|Name=WinProPort_Block_TCP_81|",
            "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=82|Name=WinProPort_Block_TCP_82|", "", "junk",
        ]);
        Assert.Equal("WinProPort_Block_TCP_80,WinProPort_Block_UDP_5353", string.Join(',', rules.Select(r => r.Name)));
        Assert.Equal("advfirewall firewall delete rule name=WinProPort_Block_TCP_80 dir=in protocol=TCP localport=80", string.Join(' ', Firewall.UnblockArgs(rules[0].Name)));
        Assert.Equal("advfirewall firewall delete rule name=WinProPort_Block_UDP_5353 dir=in protocol=UDP localport=5353", string.Join(' ', Firewall.UnblockArgs(rules[1].Name)));
    }
}

/// <summary>整个监控流程，但端口表和签名结果由测试给出，不真的打开端口。因此可以覆盖“对局域网开放”这类不能实机触发的情况。</summary>
public static class EngineTests
{
    internal sealed class World : IDisposable
    {
        internal readonly string DataDir = Path.Combine(Path.GetTempPath(), "wpp-test-" + Guid.NewGuid().ToString("N"));
        public volatile List<RawRow> Rows = [];
        public Func<SignatureInfo> Sig = () => new(SignatureState.Unsigned, Sha256: "X");
        public readonly ConcurrentQueue<AlertInfo> Alerts = [];
        public readonly AppSettings Settings = new();
        public HistoryStore History => new(Path.Combine(DataDir, "h.jsonl"));

        /// <summary>开始一次运行；释放后再开相当于重启本程序。</summary>
        public PortMonitor Run()
        {
            Alerts.Clear();
            var m = new PortMonitor(DataDir, Settings, History, l => { l.Clear(); l.AddRange(Rows); }, _ => Sig());
            m.Alert += Alerts.Enqueue;
            m.Start();
            Wait(() => m.Latest.Version > 0, "首次扫描");
            return m;
        }

        public void Baseline()
        {
            using var m = Run();
            Wait(() => m.Latest.Rows.All(r => r.Signature.State != SignatureState.Pending), "签名");
            Thread.Sleep(400);
        }

        public static void Wait(Func<bool> done, string what) => Assert.True(SpinWait.SpinUntil(done, 6000), "等待超时：" + what);
        public void Dispose() => Directory.Delete(DataDir, true);
    }

    private static readonly SignatureInfo A = new(SignatureState.Valid, "A");
    internal static RawRow Row(ushort port, uint local = 0x7F000001) => new(new(Proto.Tcp, false, local, 0, port, 0, 0, 0, (uint)Environment.ProcessId), TcpState.Listen);
    private static string Decisions(World w) => string.Join(',', w.Alerts.Select(a => a.Decision));

    [Test("[审查2] 重启后核对基线程序：没变和同发布者静默；变了、签名无效、读不到各告警一次，原因分别写明")]
    public static void KnownMatrix()
    {
        foreach (var (first, second, note) in new (SignatureInfo, SignatureInfo, string?)[]
        {
            (A, A, null),
            (new(SignatureState.Unsigned, Sha256: "X"), new(SignatureState.Unsigned, Sha256: "X"), null),
            (new(SignatureState.Unsigned, Sha256: "X"), new(SignatureState.Unsigned, Sha256: "Y"), KnownEntry.ChangedNote),
            (A, new(SignatureState.Unsigned, Sha256: "Y"), KnownEntry.ChangedNote),
            (A, new(SignatureState.Invalid, "A", "内容对不上", "Y"), KnownEntry.ChangedNote),
            (A, new(SignatureState.AccessDenied), KnownEntry.UnreadableNote),
            (A, new(SignatureState.FileMissing), KnownEntry.UnreadableNote),
        })
        {
            using var w = new World { Rows = [Row(8080)], Sig = () => first };
            w.Baseline();
            w.Sig = () => second;
            using var m = w.Run();
            Thread.Sleep(900);
            Assert.Equal(note is null ? "" : "Popup", Decisions(w), $"{first.State} → {second.State}");
            if (note is null) continue;
            Assert.Equal(note, w.Alerts.Single().Reason);
            Assert.True(m.Latest.Rows.Single().IsNew && m.Latest.Rows.Single().Risk.Reasons.Any(r => r.Text == note), "表格里也要标为新并写明原因");
            Assert.True(w.History.Read().Any(e => e.Port == 8080 && e.Note?.Contains(note) == true), "历史要写明原因");
        }
    }

    [Test("[审查2] 已知端口签名没查完：先记“检查中”不告警，结果没变就静默，变了才告警")]
    public static void KnownPending()
    {
        foreach (bool changed in new[] { false, true })
        {
            using var w = new World { Rows = [Row(8080)] };
            w.Baseline();
            using var gate = new ManualResetEventSlim();
            w.Sig = () => { gate.Wait(8000); return new(SignatureState.Unsigned, Sha256: changed ? "Y" : "X"); };
            w.Rows = [];
            using var m = w.Run();
            w.Rows = [Row(8080)];
            World.Wait(() => !w.Alerts.IsEmpty, "首次判断");
            Assert.Equal("SilentVerifying", Decisions(w));
            Assert.True(w.History.Read().Any(e => e.Kind == EventKind.Opened && e.Checking == true && e.Risk is null), "历史写检查中");
            gate.Set();
            World.Wait(() => w.Alerts.Count == 2, "最终判断");
            Assert.Equal("SilentVerifying," + (changed ? "Popup" : "SilentSettled"), Decisions(w));
            Assert.True(w.History.Read().Any(e => e.Kind == EventKind.Verified && e.Note!.Contains(KnownEntry.ChangedNote) == changed), "历史补记最终结果");
        }
    }

    [Test("[审查1] 一次打开多个端口、签名没查完：每个都有更正和历史补记，端口先关闭也一样")]
    public static void PendingMany()
    {
        using var w = new World { Settings = { NotifyAllPorts = true } };
        using var gate = new ManualResetEventSlim();
        w.Sig = () => { gate.Wait(8000); return new(SignatureState.Unsigned, Sha256: "X"); };
        using var m = w.Run();
        ushort[] ports = [.. Enumerable.Range(7000, 8).Select(i => (ushort)i)];
        w.Rows = [.. ports.Select(p => Row(p))];
        World.Wait(() => w.Alerts.Count == 8, "首次告警");
        Assert.True(w.Alerts.All(a => a.Decision == AlertDecision.Popup && a.Main.Risk.Label == "签名检查中"), "首次");
        Assert.True(w.Alerts.All(a => DateTime.UtcNow - a.DetectedUtc < TimeSpan.FromSeconds(1.5)), "首次告警不等签名");
        w.Rows = [Row(7000)]; // 其余 7 个在结果出来前就关闭
        World.Wait(() => w.History.Read().Count(e => e.Kind == EventKind.Closed) == 7, "关闭");
        gate.Set();
        World.Wait(() => w.Alerts.Count == 16, "更正");
        Assert.Equal(8, w.Alerts.Count(a => a.Correction && a.Main.Risk.Level == RiskLevel.Medium));
        var done = w.History.Read().Where(e => e.Kind == EventKind.Verified).ToList();
        Assert.Equal(string.Join(',', ports), string.Join(',', done.Select(e => e.Port!.Value).Order()));
        Assert.True(done.All(e => e.Risk == RiskLevel.Medium && e.Publisher == "未签名" && e.Alerted), "最终结果");
        Assert.Equal(7, done.Count(e => e.Note!.Contains("端口此时已关闭")));
    }

    [Test("[审查1] 结果是正常签名：只补记历史，不再弹")]
    public static void PendingBenign()
    {
        using var w = new World { Settings = { NotifyAllPorts = true } };
        using var gate = new ManualResetEventSlim();
        w.Sig = () => { gate.Wait(8000); return A; };
        using var m = w.Run();
        w.Rows = [Row(7000)];
        World.Wait(() => w.Alerts.Count == 1, "首次");
        gate.Set();
        World.Wait(() => w.Alerts.Count == 2, "结果");
        Assert.Equal("Popup,SilentSettled", Decisions(w));
        Assert.True(w.History.Read().Any(e => e.Kind == EventKind.Verified && e.Risk == RiskLevel.Normal && e.Publisher == "A"), "补记");
    }

    [Test("[审查5] 信任仅本机端口后改为所有网卡：告警并写明原因；信任所有端口则不告警")]
    public static void TrustWidens()
    {
        foreach (bool all in new[] { false, true })
        {
            using var w = new World { Sig = () => A };
            using var m = w.Run();
            w.Rows = [Row(8080)];
            World.Wait(() => m.Latest.Rows.Any(r => r.Signature.State == SignatureState.Valid) && w.Alerts.Count == 1, "本机端口");
            m.AddTrust(TrustRule.For(m.Latest.Rows.Single(), all));
            World.Wait(() => m.Latest.Rows.Single().Trusted, "已信任");
            w.Rows = [Row(8080, 0)];
            World.Wait(() => w.Alerts.Count == 2, "范围变化");
            var last = w.Alerts.Last();
            Assert.Equal(all ? AlertDecision.SilentTrusted : AlertDecision.Popup, last.Decision, "all=" + all);
            Assert.True(all || last.Reason!.Contains("监听范围比信任时更大"), "原因 " + last.Reason);
        }
    }

    // ---------- 通知门槛 ----------

    private static readonly SignatureInfo B = new(SignatureState.Valid, "B"), UnsignedX = new(SignatureState.Unsigned, Sha256: "X");
    private static RawRow Udp(ushort port) => new(new(Proto.Udp, false, 0x7F000001, 0, port, 0, 0, 0, (uint)Environment.ProcessId), TcpState.None);

    [Test("[门槛] 默认：低风险不弹但照样写历史、标为新；“留意”照弹；选“全部新端口”时低风险也弹")]
    public static void Threshold()
    {
        foreach (var (all, sig, want) in new[]
        {
            (false, A, AlertDecision.SilentLow), (true, A, AlertDecision.Popup), (false, UnsignedX, AlertDecision.Popup),
        })
        {
            using var w = new World { Sig = () => sig };
            w.Settings.NotifyAllPorts = all;
            using var m = w.Run();
            w.Rows = [Row(8080)];
            World.Wait(() => w.Alerts.Any(a => a.Main.Signature.State != SignatureState.Pending), "告警");
            Assert.Equal(want, w.Alerts.Last().Decision, $"all={all} {sig.State}");
            Assert.True(w.History.Read().Any(e => e.Kind == EventKind.Opened && e.Port == 8080 && e.Alerted == (want == AlertDecision.Popup)), "历史照写");
            Assert.True(m.Latest.Rows.Single().IsNew, "照样标为新");
        }
    }

    [Test("[门槛] 签名没查完先不弹；查完是“留意”就补弹，且是首次通知不是更正；查完是低风险就不弹")]
    public static void ThresholdPending()
    {
        foreach (bool bad in new[] { true, false })
        {
            using var w = new World();
            using var gate = new ManualResetEventSlim();
            w.Sig = () => { gate.Wait(8000); return bad ? UnsignedX : A; };
            using var m = w.Run();
            w.Rows = [Row(7000)];
            World.Wait(() => w.Alerts.Count == 1, "首次判断");
            Assert.Equal("SilentLow", Decisions(w));
            gate.Set();
            World.Wait(() => w.Alerts.Count == 2, "最终判断");
            Assert.Equal(bad ? "SilentLow,Popup" : "SilentLow,SilentSettled", Decisions(w));
            Assert.True(w.Alerts.Last().Settled && !w.Alerts.Last().Correction, "是首次通知，不是更正");
            Assert.True(!w.History.Read().Any(e => e.Note?.Contains("更正") == true), "历史不能写已更正");
            Assert.Equal(bad, w.History.Read().Any(e => e.Kind == EventKind.Verified && e.Alerted), "历史记录是否弹过");
        }
    }

    [Test("[门槛] 签名没查完就已达“留意”：立即弹；查完升到“可疑”才是更正")]
    public static void ThresholdPendingNotable()
    {
        using var w = new World();
        using var gate = new ManualResetEventSlim();
        w.Sig = () => { gate.Wait(8000); return UnsignedX; };
        using var m = w.Run();
        w.Rows = [Row(4444)]; // 后门端口 25 分，再加未签名 25 分
        World.Wait(() => w.Alerts.Count == 1, "首次");
        gate.Set();
        World.Wait(() => w.Alerts.Count == 2, "更正");
        Assert.Equal("Popup,Popup", Decisions(w));
        Assert.True(w.Alerts.Last().Correction && w.Alerts.Last().Main.Risk.Level == RiskLevel.High, "更正为可疑");
    }

    [Test("[门槛] 同一端口一行已知、一行是新的且签名没查完：查完是“留意”也不能漏")]
    public static void ThresholdMixedGroup()
    {
        using var w = new World { Rows = [Row(8080, 0)] };
        w.Baseline();
        using var gate = new ManualResetEventSlim();
        w.Sig = () => { gate.Wait(8000); return UnsignedX; };
        w.Rows = [];
        using var m = w.Run();
        w.Rows = [Row(8080, 0), Row(8080)];
        World.Wait(() => w.Alerts.Count == 1, "首次");
        Assert.Equal("SilentLow", Decisions(w), "有新的一行，要高亮");
        gate.Set();
        World.Wait(() => w.Alerts.Count == 2, "最终");
        Assert.Equal("SilentLow,Popup", Decisions(w));
    }

    [Test("[门槛] 文件被替换（换成另一个有效签名，低风险）：默认门槛下也要弹")]
    public static void ThresholdReplaced()
    {
        using var w = new World { Rows = [Row(8080)], Sig = () => A };
        w.Baseline();
        w.Sig = () => B;
        using var m = w.Run();
        World.Wait(() => w.Alerts.Count == 1, "告警");
        Assert.Equal("Popup", Decisions(w));
        Assert.True(w.Alerts.Last().Main.Risk.Level < RiskLevel.Medium && w.Alerts.Last().Reason == KnownEntry.ChangedNote, "前提：低风险，原因是文件变了");
    }

    [Test("[门槛] 信任了所有端口的程序被替换后打开新端口：信任失效，低风险也要弹，并写明原因")]
    public static void ThresholdTrustLost()
    {
        foreach (bool slow in new[] { false, true })
        {
            using var w = new World();
            string program = new ProcInfo { Id = default, Name = "", Path = Environment.ProcessPath }.ProgramKey;
            w.Settings.Trust.Add(new() { Program = program, Port = 0, Publisher = "A" });
            using var gate = new ManualResetEventSlim(!slow);
            w.Sig = () => { gate.Wait(8000); return B; };
            using var m = w.Run();
            w.Rows = [Row(8080)];
            if (slow) { World.Wait(() => w.Alerts.Count == 1, "首次"); Assert.Equal("SilentLow", Decisions(w)); gate.Set(); }
            World.Wait(() => w.Alerts.Any(a => a.Main.Signature.State == SignatureState.Valid), "最终");
            var last = w.Alerts.Last();
            Assert.Equal(AlertDecision.Popup, last.Decision, "slow=" + slow);
            Assert.True(!last.Correction && last.Main.Risk.Level < RiskLevel.Medium && last.Reason!.Contains("信任时不同"), last.Reason ?? "没有原因");
        }
    }

    [Test("[门槛] 监听范围从仅本机变成所有网卡（低风险，从没信任过）：要弹；一开始就监听所有网卡的不弹")]
    public static void ThresholdWidened()
    {
        foreach (bool before in new[] { true, false })
        {
            using var w = new World { Sig = () => A };
            using var m = w.Run();
            if (before)
            {
                w.Rows = [Row(8080)];
                World.Wait(() => w.Alerts.Count == 1, "本机端口");
                Assert.Equal("SilentLow", Decisions(w));
            }
            w.Rows = [Row(8080, 0), Row(8080)];
            World.Wait(() => w.Alerts.Any(a => a.Main.Scope == BindScope.AllInterfaces), "所有网卡");
            var last = w.Alerts.Last();
            Assert.Equal(before ? AlertDecision.Popup : AlertDecision.SilentLow, last.Decision, "before=" + before);
            Assert.Equal(before, last.Reason?.Contains("监听范围比以前更大") == true, last.Reason ?? "没有原因");
        }
    }

    [Test("[门槛] 没弹的低风险 UDP 再多，也不占用随后“留意”端口的限频次数")]
    public static void ThresholdUdpEngine()
    {
        using var w = new World { Sig = () => A };
        using var m = w.Run();
        w.Rows = [.. Enumerable.Range(50000, 6).Select(p => Udp((ushort)p))];
        World.Wait(() => w.Alerts.Count == 6, "低风险");
        Assert.True(w.Alerts.All(a => a.Decision != AlertDecision.Popup), "低风险都不弹");
        w.Rows = [Udp(54321)]; // 常见后门端口，仅本机 = 留意
        World.Wait(() => w.Alerts.Count == 7, "留意");
        Assert.Equal(AlertDecision.Popup, w.Alerts.Last().Decision);
    }

    [Test("[悬浮窗] 接真实监控流程：信任后放行；签名核实后升级也会更新")]
    public static void BoardWithEngine()
    {
        using var w = new World();
        using var gate = new ManualResetEventSlim();
        w.Sig = () => { gate.Wait(8000); return UnsignedX; };
        using var m = w.Run();
        var board = new AlertBoard();
        w.Rows = [Row(7000)];
        World.Wait(() => w.Alerts.Count == 1, "首次");
        board.Add(w.Alerts.Last(), m.Latest);
        Assert.Equal(RiskResult.Checking, board.Current!.Main.Risk.Label);
        gate.Set();
        World.Wait(() => w.Alerts.Count == 2, "最终");
        board.Add(w.Alerts.Last(), m.Latest);
        Assert.Equal(RiskLevel.Medium, board.Current!.Main.Risk.Level, "快照还没更新时也不能退回旧结论");
        World.Wait(() => m.Latest.Rows.Single().Risk.Level == RiskLevel.Medium, "快照");
        m.AddTrust(TrustRule.For(m.Latest.Rows.Single(), false));
        World.Wait(() => m.Latest.Rows.Single().Trusted, "信任");
        board.Update(m.Latest);
        Assert.Equal(AlertState.Trusted, board.State);
    }
}
