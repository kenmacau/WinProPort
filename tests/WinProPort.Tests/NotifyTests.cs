using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>通知门槛的判断规则（纯数据）。</summary>
public static class ThresholdTests
{
    private static readonly DateTime T = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private static AlertDecision Ask(AlertPolicy p, KnownEntry k, RiskLevel r, double min = 0, Proto proto = Proto.Tcp, ushort port = 80, bool all = false, bool special = false) =>
        p.Decide(T.AddMinutes(min), proto, port, "a", k, false, r, notifyAll: all, special: special);

    [Test("门槛：“留意”以上才弹；选全部则都弹；有特别原因不论等级都弹")]
    public static void Levels()
    {
        foreach (var r in Enum.GetValues<RiskLevel>())
        {
            Assert.Equal(r >= RiskLevel.Medium ? AlertDecision.Popup : AlertDecision.SilentLow, Ask(new(), new(), r), r.ToString());
            Assert.Equal(AlertDecision.Popup, Ask(new(), new(), r, all: true), "全部 " + r);
            Assert.Equal(AlertDecision.Popup, Ask(new(), new(), r, special: true), "特别原因 " + r);
        }
    }

    [Test("没弹出的低风险事件不开始冷却：同一端口随后变成“留意”照弹")]
    public static void NoCooldown()
    {
        var (p, k) = (new AlertPolicy(), new KnownEntry());
        Assert.Equal(AlertDecision.SilentLow, Ask(p, k, RiskLevel.Low));
        Assert.True(k.LastAlertUtc is null, "没弹就不能记为已提醒");
        Assert.Equal(AlertDecision.Popup, Ask(p, k, RiskLevel.Medium, 1));
        Assert.Equal(AlertDecision.SilentCooldown, Ask(p, k, RiskLevel.Medium, 2), "弹过才冷却");
    }

    [Test("没弹出的低风险 UDP 不占限频次数；“留意”和特别原因仍各自限 3 次")]
    public static void NoUdpQuota()
    {
        var p = new AlertPolicy();
        for (int i = 0; i < 20; i++) Assert.True(Ask(p, new(), RiskLevel.Low, 0, Proto.Udp, (ushort)(50000 + i)) != AlertDecision.Popup, "低风险不弹");
        for (int i = 0; i < AlertPolicy.UdpBurstLimit; i++) Assert.Equal(AlertDecision.Popup, Ask(p, new(), RiskLevel.Medium, 1, Proto.Udp, (ushort)(51000 + i)));
        Assert.Equal(AlertDecision.SilentUdpBurst, Ask(p, new(), RiskLevel.Medium, 1, Proto.Udp, 51009));
        p = new();
        for (int i = 0; i < 4; i++) Ask(p, new(), RiskLevel.Low, 0, Proto.Udp, (ushort)(50000 + i), all: true);
        Assert.Equal(AlertDecision.Popup, Ask(p, new(), RiskLevel.Low, 0, Proto.Udp, 52000, all: true, special: true), "弹出过的低风险也不挡特别原因");
    }

    [Test("设置：旧文件没有通知门槛字段时能读取，默认只弹“留意”以上；新值能保存")]
    public static void LegacySettings()
    {
        string dir = Path.Combine(Path.GetTempPath(), "wpp-test-" + Guid.NewGuid().ToString("N")), f = Path.Combine(dir, "s.json");
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(f, """{"ScanSeconds":2,"Notifications":false,"CloseToTray":true,"TrayHintShown":true,"Trust":[{"Port":80,"Program":"p","Name":"n","Publisher":"A"}]}""");
            var store = new JsonStore<AppSettings>(f);
            var (s, o) = store.Load();
            s.Normalize();
            Assert.Equal(LoadOutcome.Loaded, o); Assert.True(!s.NotifyAllPorts, "默认只弹留意以上");
            Assert.True(s.ScanSeconds == 2 && !s.Notifications && s.TrayHintShown && s.Trust.Count == 1, "其他设置原样保留");
            s.NotifyAllPorts = true;
            store.Save(s);
            Assert.True(store.Load().Value.NotifyAllPorts, "能保存");
        }
        finally { Directory.Delete(dir, true); }
    }

    [Test("监听范围变大：只在以前确实见过更小范围时才算；同一次扫描一起出现的不算")]
    public static void Widened()
    {
        var k = new KnownPorts(new());
        KnownEntry Add(ushort port, BindScope s, int min) => k.Add(new(Proto.Tcp, port, s, "a"), T.AddMinutes(min), false);
        Add(80, BindScope.Loopback, 0);
        Assert.Equal<BindScope?>(BindScope.Loopback, k.WidenedFrom(Add(80, BindScope.AllInterfaces, 1)));
        Assert.Equal<BindScope?>(null, k.WidenedFrom(Add(80, BindScope.SpecificAddress, 2)), "以前已经更大过");
        Add(81, BindScope.Loopback, 0);
        Assert.Equal<BindScope?>(null, k.WidenedFrom(Add(81, BindScope.AllInterfaces, 0)), "同时出现");
        Assert.Equal<BindScope?>(null, k.WidenedFrom(Add(82, BindScope.AllInterfaces, 0)), "新端口");
    }
}

/// <summary>悬浮窗显示哪条告警。</summary>
public static class BoardTests
{
    /// <summary>用假端口驱动：打开、改行、关闭，每次变化生成一份新快照。</summary>
    private sealed class Desk
    {
        public readonly AlertBoard Board = new();
        private readonly Dictionary<int, PortRow> _rows = [];
        private long _version = 1;
        private Snapshot Snap => new(_version, default, [.. _rows.Values], default);

        private static PortRow Row(int port, RiskLevel r, bool pending) => new(new(new(Proto.Tcp, false, 1, 0, (ushort)port, 0, 0, 0, 9), 1, true), TcpState.Listen, "", "",
            BindScope.Loopback, new() { Id = new(9, 1), Name = "a.exe" }, new(pending ? SignatureState.Pending : SignatureState.Valid), "", default, default, new(r, 0, [], pending), true, false, false);

        public void Open(int port, RiskLevel r, AlertDecision? d = null, bool pending = false)
        {
            _rows[port] = Row(port, r, pending);
            Board.Update(Snap with { Version = ++_version });
            Board.Add(new([_rows[port]], default, d ?? (r >= RiskLevel.Medium ? AlertDecision.Popup : AlertDecision.SilentLow), null, Version: _version), Snap);
        }

        /// <summary>签名查完。快照要到下一次扫描才更新，所以这里先不更新快照。</summary>
        public void Settle(int port, RiskLevel r, AlertDecision d)
        {
            var row = Row(port, r, false);
            Board.Add(new([row], default, d, null, Settled: true, Version: _version), Snap);
            if (_rows.ContainsKey(port)) _rows[port] = row;
        }

        public void Change(int port, Func<PortRow, PortRow> f) { _rows[port] = f(_rows[port]); Scan(); }
        public void Close(int port) { _rows.Remove(port); Scan(); }
        public void Scan() { _version++; Board.Update(Snap); }
        public void Shows(int port, string what, AlertState state = AlertState.Open)
        {
            Assert.Equal(port, (int)Board.Current!.Main.Port, what);
            Assert.Equal(state, Board.State, what);
        }
    }

    [Test("没处理的告警不被低一级的盖住；同级和更高级的可以")]
    public static void NotCovered()
    {
        var d = new Desk();
        d.Open(1, RiskLevel.Low); d.Shows(1, "没有告警时显示低风险");
        d.Open(2, RiskLevel.Medium); d.Open(3, RiskLevel.Low); d.Open(4, RiskLevel.Normal); d.Shows(2, "低风险不能盖住留意");
        d.Open(5, RiskLevel.Medium); d.Shows(5, "同级新告警可以");
        d.Open(6, RiskLevel.High); d.Shows(6, "更高级可以");
        d.Open(7, RiskLevel.Medium); d.Shows(6, "留意不能盖住可疑");
        d.Open(8, RiskLevel.High); d.Shows(8, "同级新告警可以");
    }

    [Test("关闭、标为已知、被信任后都算已处理，之后的低风险事件能显示")]
    public static void Handled()
    {
        foreach (var (state, handle) in new (AlertState, Action<Desk>)[]
        {
            (AlertState.Closed, d => d.Close(1)), (AlertState.Known, d => d.Change(1, r => r with { IsNew = false })),
            (AlertState.Trusted, d => d.Change(1, r => r with { IsNew = false, Trusted = true })),
        })
        {
            var d = new Desk();
            d.Open(1, RiskLevel.High);
            handle(d);
            d.Shows(1, "还没有后来的事件", state);
            d.Open(2, RiskLevel.Low); d.Shows(2, state + " 之后显示新事件");
            d = new();
            d.Open(1, RiskLevel.High); d.Open(2, RiskLevel.Low); d.Shows(1, "被挡住");
            handle(d); d.Shows(2, state + " 之后显示被挡住的最近事件");
        }
    }

    [Test("多个告警并存：处理掉当前这条后，露出剩下的最高级告警，低风险仍不能盖过去")]
    public static void Several()
    {
        var d = new Desk();
        d.Open(1, RiskLevel.Medium); d.Open(2, RiskLevel.High); d.Open(3, RiskLevel.Medium); d.Open(4, RiskLevel.Low); d.Shows(2, "可疑最优先");
        d.Close(2); d.Shows(3, "剩下的里最新的留意");
        d.Open(5, RiskLevel.Low); d.Shows(3, "低风险仍不能盖");
        d.Change(3, r => r with { IsNew = false }); d.Shows(1, "还有一条留意");
        d.Open(6, RiskLevel.Low); d.Shows(1, "低风险仍不能盖");
        d.Close(1); d.Shows(6, "全部处理完才显示后来的事件");
    }

    [Test("被限频、冷却的低风险事件不覆盖悬浮窗；“留意”以上仍显示")]
    public static void Limited()
    {
        foreach (var quiet in new[] { AlertDecision.SilentUdpBurst, AlertDecision.SilentCooldown, AlertDecision.SilentKnown, AlertDecision.SilentVerifying })
        {
            var d = new Desk();
            d.Open(1, RiskLevel.Low); d.Open(2, RiskLevel.Low, quiet);
            d.Shows(1, quiet.ToString());
        }
        var e = new Desk();
        e.Open(1, RiskLevel.Low); e.Open(2, RiskLevel.Medium, AlertDecision.SilentCooldown); e.Shows(2, "冷却中的留意");
    }

    [Test("签名核实后升级：更新并压过低风险；没弹过的也不漏；快照滞后时不退回旧结论")]
    public static void Raised()
    {
        var d = new Desk();
        d.Open(1, RiskLevel.Low, pending: true); d.Open(2, RiskLevel.Low); d.Shows(2, "都还是低");
        d.Settle(1, RiskLevel.Medium, AlertDecision.Popup); d.Shows(1, "核实后升为留意");
        Assert.Equal("留意", d.Board.Current!.Main.Risk.Label);
        d.Scan(); d.Open(3, RiskLevel.Low); d.Shows(1, "升级后也不能被盖");
        d.Open(4, RiskLevel.Low, AlertDecision.SilentUdpBurst, pending: true); d.Shows(1, "限频");
        d.Settle(4, RiskLevel.High, AlertDecision.Popup); d.Shows(4, "被限频的核实为可疑");
        d.Open(5, RiskLevel.Low, pending: true); d.Close(5);
        d.Settle(5, RiskLevel.High, AlertDecision.Popup); d.Shows(4, "核实前已关闭的不挡住还开着的");
    }

    [Test("签名核实后降级：等级跟着更新，不再挡住别的事件")]
    public static void Lowered()
    {
        var d = new Desk();
        d.Open(1, RiskLevel.High, pending: true); d.Open(2, RiskLevel.Medium); d.Open(3, RiskLevel.Low); d.Shows(1, "先显示可疑");
        d.Settle(1, RiskLevel.Low, AlertDecision.SilentSettled); d.Shows(2, "降级后让给留意");
        d.Scan(); d.Close(2); d.Shows(3, "没有告警了，显示最近的事件");
        d = new();
        d.Open(1, RiskLevel.High, pending: true);
        d.Change(1, r => r with { Risk = new(RiskLevel.Normal, 0, []) });
        Assert.Equal("正常", d.Board.Current!.Main.Risk.Label, "只有快照变化也要跟着更新");
    }

    [Test("端口关闭后重新打开、或标为已知后文件又变了：重新算未处理")]
    public static void Reopened()
    {
        var d = new Desk();
        d.Open(1, RiskLevel.Medium); d.Close(1);
        d.Open(1, RiskLevel.Medium, AlertDecision.SilentCooldown); d.Open(2, RiskLevel.Low); d.Shows(1, "冷却中重新打开，仍未处理");
        d.Change(1, r => r with { IsNew = false }); d.Shows(2, "已知");
        d.Open(1, RiskLevel.High); d.Open(3, RiskLevel.Low); d.Shows(1, "再次告警");
    }
}
