using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Microsoft.Win32;
using WinProPort.Core;

namespace WinProPort.Tests;

public static class RiskTests
{
    private static readonly SignatureInfo Signed = new(SignatureState.Valid, "Contoso"), Unsigned = new(SignatureState.Unsigned, Sha256: "AA");
    private static RiskResult Eval(string path, SignatureInfo sig, BindScope scope = BindScope.Loopback, ushort port = 8080, Proto proto = Proto.Tcp, bool listener = true) =>
        RiskEngine.Evaluate(new(proto, port, scope, listener, Path.GetFileName(path), path, sig));
    private static bool Says(RiskResult r, string text) => r.Reasons.Any(x => x.Text.Contains(text));

    [Test("签名程序只听本机 = 正常")]
    public static void Normal() => Assert.Equal(RiskLevel.Normal, Eval(@"C:\Program Files\A\a.exe", Signed).Level);

    [Test("签名程序监听所有网卡 = 低，并说明原因")]
    public static void AllInterfaces()
    {
        var r = Eval(@"C:\Program Files\A\a.exe", Signed, BindScope.AllInterfaces);
        Assert.Equal(RiskLevel.Low, r.Level);
        Assert.True(Says(r, "所有网卡"), "应说明监听所有网卡");
    }

    [Test("未签名 = 留意")]
    public static void UnsignedApp()
    {
        var r = Eval(@"C:\Tools\a.exe", Unsigned);
        Assert.Equal(RiskLevel.Medium, r.Level);
        Assert.True(Says(r, "没有数字签名"), "应说明未签名");
    }

    [Test("未签名 + 从 Temp 运行 = 可疑")]
    public static void Temp()
    {
        var r = Eval(@"C:\Users\x\AppData\Local\Temp\a.exe", Unsigned);
        Assert.Equal(RiskLevel.High, r.Level);
        Assert.True(Says(r, "Temp"), "应说明 Temp");
    }

    [Test("未签名 + 从 Downloads 运行 = 可疑")]
    public static void Downloads() => Assert.Equal(RiskLevel.High, Eval(@"C:\Users\x\Downloads\a.exe", Unsigned).Level);

    [Test("常见后门端口：签名程序对外监听 = 可疑，仅本机 = 留意")]
    public static void Backdoor()
    {
        Assert.Equal(RiskLevel.High, Eval(@"C:\Program Files\A\a.exe", Signed, BindScope.AllInterfaces, 4444).Level);
        Assert.Equal(RiskLevel.Medium, Eval(@"C:\Program Files\A\a.exe", Signed, BindScope.Loopback, 4444).Level);
    }

    [Test("系统进程名但路径不对 = 可疑，即使有签名")]
    public static void FakeSystem()
    {
        var r = Eval(@"C:\ProgramData\svchost.exe", Signed);
        Assert.Equal(RiskLevel.High, r.Level);
        Assert.True(Says(r, "可能是冒充"), "应说明冒充");
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.Equal(RiskLevel.Normal, Eval(win + @"\System32\svchost.exe", Signed).Level);
        Assert.Equal(RiskLevel.High, Eval(win + @"\System32\sub\svchost.exe", Signed).Level, "System32 的子目录不算");
        Assert.Equal(RiskLevel.High, Eval(@"C:\x\svch0st.exe", Signed).Level, "形近名");
    }

    [Test("签名无效比未签名更严重")]
    public static void InvalidSig() =>
        Assert.True(Eval(@"C:\a.exe", new(SignatureState.Invalid, "X", "被改过")).Score > Eval(@"C:\a.exe", Unsigned).Score, "分数应更高");

    [Test("PowerShell 监听所有网卡 = 留意")]
    public static void Script() =>
        Assert.Equal(RiskLevel.Medium, Eval(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", Signed, BindScope.AllInterfaces).Level);

    [Test("任何结果都有原因，且不断言是病毒")]
    public static void Wording()
    {
        foreach (var path in new[] { @"C:\a.exe", @"C:\Users\x\Downloads\svchost.exe" })
        foreach (var sig in Enum.GetValues<SignatureState>())
        foreach (var port in new ushort[] { 80, 4444, 445, 3389 })
        {
            var r = Eval(path, new(sig), BindScope.AllInterfaces, port);
            Assert.True(r.Reasons.Count > 0, "必须有原因");
            Assert.True(!r.Reasons.Any(x => x.Text.Contains("是病毒") || x.Text.Contains("是木马")), "不得断言");
        }
    }

    [Test("监听范围判断：0.0.0.0、127/8、::、::1、映射地址")]
    public static void Scopes()
    {
        static BindScope S(string a)
        {
            var ip = IPAddress.Parse(a);
            UInt128 v = 0;
            foreach (var b in ip.GetAddressBytes()) v = (v << 8) | b;
            return AddressText.ScopeOf(ip.AddressFamily == AddressFamily.InterNetworkV6, v);
        }
        Assert.Equal(BindScope.AllInterfaces, S("0.0.0.0"));
        Assert.Equal(BindScope.AllInterfaces, S("::"));
        Assert.Equal(BindScope.Loopback, S("127.0.0.1"));
        Assert.Equal(BindScope.Loopback, S("127.9.9.9"));
        Assert.Equal(BindScope.Loopback, S("::1"));
        Assert.Equal(BindScope.Loopback, S("::ffff:127.0.0.1"));
        Assert.Equal(BindScope.SpecificAddress, S("192.168.1.5"));
        Assert.Equal(BindScope.SpecificAddress, S("fe80::1"));
    }
}

public static class DiffTests
{
    private static EndpointKey K(ushort port, uint pid = 10, long start = 100, bool v6 = false) =>
        new(new(Proto.Tcp, v6, 0, 0, port, 0, 0, 0, pid), start, true);

    [Test("新增、关闭、不变")]
    public static void Basic()
    {
        var (o, c) = DiffEngine.Compare([K(1), K(2)], new HashSet<EndpointKey> { K(2), K(3) });
        Assert.Equal(1, o.Count); Assert.Equal((ushort)3, o[0].Raw.LocalPort);
        Assert.Equal(1, c.Count); Assert.Equal((ushort)1, c[0].Raw.LocalPort);
    }

    [Test("相同内容没有差异")]
    public static void Same()
    {
        var (o, c) = DiffEngine.Compare([K(1), K(2)], new HashSet<EndpointKey> { K(1), K(2) });
        Assert.Equal(0, o.Count + c.Count);
    }

    [Test("PID 被复用（同 PID 不同启动时间）= 关闭 + 打开")]
    public static void PidReuse()
    {
        var (o, c) = DiffEngine.Compare([K(1, 10, 100)], new HashSet<EndpointKey> { K(1, 10, 200) });
        Assert.Equal(1, o.Count); Assert.Equal(1, c.Count);
    }

    [Test("同端口的 IPv4 与 IPv6 分开比较")]
    public static void V4V6()
    {
        var (o, _) = DiffEngine.Compare([K(1)], new HashSet<EndpointKey> { K(1), K(1, v6: true) });
        Assert.Equal(1, o.Count);
    }
}

public static class PolicyTests
{
    private static KnownEntry E(bool acked = false) => new() { Program = "a", Acked = acked };
    private static readonly DateTime T = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    [Test("首次弹、冷却期内不弹、过后再弹")]
    public static void Cooldown()
    {
        var p = new AlertPolicy(); var e = E();
        Assert.Equal(AlertDecision.Popup, p.Decide(T, Proto.Tcp, 80, "a", e, false, RiskLevel.High));
        Assert.Equal(AlertDecision.SilentCooldown, p.Decide(T.AddMinutes(1), Proto.Tcp, 80, "a", e, false, RiskLevel.High));
        Assert.Equal(AlertDecision.Popup, p.Decide(T.AddMinutes(11), Proto.Tcp, 80, "a", e, false, RiskLevel.High));
    }

    [Test("基线和已信任不弹")]
    public static void Known()
    {
        var p = new AlertPolicy();
        Assert.Equal(AlertDecision.SilentKnown, p.Decide(T, Proto.Tcp, 80, "a", E(true), false, RiskLevel.Low));
        Assert.Equal(AlertDecision.SilentTrusted, p.Decide(T, Proto.Tcp, 80, "a", E(), true, RiskLevel.Low));
    }

    [Test("UDP 动态端口限频，高风险不限")]
    public static void Udp()
    {
        var p = new AlertPolicy();
        for (int i = 0; i < 3; i++) Assert.Equal(AlertDecision.Popup, p.Decide(T, Proto.Udp, (ushort)(50000 + i), "a", E(), false, RiskLevel.Low));
        Assert.Equal(AlertDecision.SilentUdpBurst, p.Decide(T, Proto.Udp, 50009, "a", E(), false, RiskLevel.Low));
        Assert.Equal(AlertDecision.Popup, p.Decide(T, Proto.Udp, 50010, "a", E(), false, RiskLevel.High));
        Assert.Equal(AlertDecision.Popup, p.Decide(T, Proto.Udp, 50011, "b", E(), false, RiskLevel.Low), "其他程序不受影响");
    }

    [Test("通知限额：低风险端口再多也不挤掉值得留意的端口")]
    public static void Budget()
    {
        var b = new PopupBudget();
        Assert.True(b.TryTake(T, RiskLevel.Low) && b.TryTake(T, RiskLevel.Low), "前两条");
        Assert.True(!b.TryTake(T, RiskLevel.Low), "低风险超额应合并");
        for (int i = 0; i < PopupBudget.NotableLimit; i++) Assert.True(b.TryTake(T, RiskLevel.Medium), "留意不受影响");
        Assert.True(!b.TryTake(T, RiskLevel.High), "超过上限合并");
        Assert.True(b.TryTake(T.AddSeconds(5), RiskLevel.Low), "窗口过后恢复");
    }

    [Test("从仅本机变成对外开放算新端口")]
    public static void ScopeWiden()
    {
        var k = new KnownPorts(new());
        k.Add(new(Proto.Tcp, 80, BindScope.Loopback, "a"), T, true);
        Assert.True(k.Find(new(Proto.Tcp, 80, BindScope.AllInterfaces, "a")) is null, "范围不同不应命中");
    }

    [Test("信任规则：发布者或哈希变了就失效")]
    public static void Trust()
    {
        static ProcInfo Proc(string? path, bool exited = false, uint pid = 9) => new() { Id = new(pid, 1), Name = "a.exe", Path = path, Exited = exited };
        Assert.True(TrustRule.CanTrust(Proc(@"C:\a.exe")) && TrustRule.CanTrust(Proc(null, pid: 4)), "有路径或内核可信任");
        Assert.True(!TrustRule.CanTrust(Proc(null)) && !TrustRule.CanTrust(Proc(null, true)), "身份无法核实不可信任");
        var signed = new TrustRule { Program = "p", Port = 80, Publisher = "A" };
        Assert.True(signed.Matches(Proto.Tcp, 80, BindScope.Loopback, "p", new(SignatureState.Valid, "A")), "应匹配");
        Assert.True(!signed.Matches(Proto.Tcp, 80, BindScope.Loopback, "p", new(SignatureState.Valid, "B")), "发布者变了");
        Assert.True(!signed.Matches(Proto.Tcp, 80, BindScope.Loopback, "p", new(SignatureState.Unsigned, Sha256: "X")), "变成未签名");
        Assert.True(!signed.Matches(Proto.Tcp, 80, BindScope.Loopback, "p", SignatureInfo.Pending), "未核实完不算信任");
        Assert.True(!signed.Matches(Proto.Udp, 80, BindScope.Loopback, "p", new(SignatureState.Valid, "A")), "协议不同");
        var hash = new TrustRule { Program = "p", Port = 0, Sha256 = "X" };
        Assert.True(hash.Matches(Proto.Udp, 999, BindScope.Loopback, "p", new(SignatureState.Unsigned, Sha256: "X")), "Port=0 匹配所有端口");
        Assert.True(!hash.Matches(Proto.Udp, 999, BindScope.Loopback, "p", new(SignatureState.Unsigned, Sha256: "Y")), "文件被替换");
    }

    [Test("已知端口表有容量上限，优先保留基线")]
    public static void KnownCap()
    {
        var k = new KnownPorts(new());
        k.Add(new(Proto.Tcp, 1, BindScope.Loopback, "base"), T, true);
        for (int i = 0; i < KnownPorts.MaxEntries + 50; i++) k.Add(new(Proto.Udp, (ushort)(i + 1), BindScope.AllInterfaces, "x"), T.AddSeconds(i), false);
        var d = k.ToData();
        Assert.True(d.Entries.Count <= KnownPorts.MaxEntries, "应裁剪");
        Assert.True(d.Entries.Any(e => e.Baseline), "基线应保留");
    }
}

public static class KillTests
{
    private static Process Child()
    {
        var psi = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
        // 用 dotnet xxx.dll 方式启动时需要补上 dll 路径
        if (Path.GetFileNameWithoutExtension(Environment.ProcessPath!).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
            psi.ArgumentList.Add(typeof(KillTests).Assembly.Location);
        psi.ArgumentList.Add("--sleep");
        psi.ArgumentList.Add("60");
        return Process.Start(psi)!;
    }

    [Test("启动时间不符（PID 复用）拒绝结束，进程仍存活")]
    public static void Reused()
    {
        using var p = Child();
        try
        {
            long start = p.StartTime.ToFileTimeUtc();
            Assert.Equal(KillResult.IdentityMismatch, ProcessKiller.Kill(new((uint)p.Id, start - 10_000_000)));
            Assert.True(!p.WaitForExit(300), "进程不应被结束");
        }
        finally { p.Kill(); p.WaitForExit(); }
    }

    [Test("进程表的启动时间与 GetProcessTimes 一致，身份相符时能结束自己启动的进程")]
    public static void Match()
    {
        using var p = Child();
        try
        {
            using var t = new ProcessTable();
            t.Refresh();
            Assert.True(t.TryGetStart((uint)p.Id, out long start), "应能找到子进程");
            Assert.Equal(p.StartTime.ToFileTimeUtc(), start, "启动时间");
            Assert.True(string.Equals(ProcessTable.PathOf((uint)p.Id), p.MainModule!.FileName, StringComparison.OrdinalIgnoreCase), "路径");
            Assert.True(t.ParentText((uint)p.Id).Contains($"PID {Environment.ProcessId}"), "父进程");
            Assert.Equal(KillResult.Success, ProcessKiller.Kill(new((uint)p.Id, start)));
            Assert.True(p.WaitForExit(2000), "应已结束");
            Assert.True(ProcessKiller.Kill(new((uint)p.Id, start)) is KillResult.NotFound or KillResult.IdentityMismatch or KillResult.AccessDenied, "再次结束不应成功");
        }
        finally { if (!p.HasExited) p.Kill(); }
    }

    [Test("系统关键进程和自己受保护，冒名者不受保护")]
    public static void Protected()
    {
        string sys = Environment.SystemDirectory;
        Assert.True(ProcessKiller.ProtectedReason(4, "System", null) is not null, "System");
        foreach (var n in new[] { "lsass.exe", "csrss.exe", "svchost.exe", "winlogon.exe" })
            Assert.True(ProcessKiller.ProtectedReason(999, n, Path.Combine(sys, n)) is not null, n);
        Assert.True(ProcessKiller.ProtectedReason(999, "lsass.exe", null) is not null, "路径未知时从严");
        Assert.True(ProcessKiller.ProtectedReason(999, "svchost.exe", @"C:\Temp\svchost.exe") is null, "冒名者可结束");
        Assert.Equal(KillResult.Protected, ProcessKiller.Kill(new((uint)Environment.ProcessId, 1)));
        Assert.Equal(KillResult.Protected, ProcessKiller.Kill(new(4, 1)));
    }

    [Test("父进程启动晚于子进程 = PID 已复用，不当作父进程")]
    public static void Parent()
    {
        Assert.True(ProcessTable.IsPlausibleParent(1, 2), "正常");
        Assert.True(!ProcessTable.IsPlausibleParent(3, 2), "复用");
    }
}

public static class FirewallTests
{
    [Test("封锁参数（未实机执行）")]
    public static void Block() => Assert.Equal(
        "advfirewall firewall add rule name=WinProPort_Block_TCP_8080 dir=in action=block protocol=TCP localport=8080 profile=any enable=yes",
        string.Join(' ', Firewall.BlockArgs(Proto.Tcp, 8080)));

    [Test("解封参数（未实机执行）")]
    public static void Unblock() => Assert.Equal(
        "advfirewall firewall delete rule name=WinProPort_Block_UDP_53 dir=in protocol=UDP localport=53",
        string.Join(' ', Firewall.UnblockArgs(Firewall.RuleName(Proto.Udp, 53))));

    [Test("拒绝删除不是自己建的规则")]
    public static void Foreign()
    {
        foreach (var n in new[] { "all", "", "Core Networking", "WinProPort_Block_", "WinProPort_Block_TCP_80 x", "WinProPort_Block_TCP_80\n",
            "WinProPort_Block_TCP_99999", "WinProPort_Block_TCP_0", "winproport_block_tcp_80", "x_WinProPort_Block_TCP_80", "WinProPort_Block_ICMP_1" })
            Assert.Throws<ArgumentException>(() => Firewall.UnblockArgs(n));
        Assert.Throws<ArgumentOutOfRangeException>(() => Firewall.BlockArgs(Proto.Tcp, 0));
    }

    [Test("解析注册表规则：只认自己的、启用的、端口一致的封锁规则")]
    public static void Registry()
    {
        const string ok = "v2.33|Action=Block|Active=TRUE|Dir=In|Protocol=6|LPort=8080|Name=WinProPort_Block_TCP_8080|";
        Assert.Equal(new FirewallRule("WinProPort_Block_TCP_8080", Proto.Tcp, 8080), Firewall.ParseRegistryRule(ok));
        Assert.Equal(null, Firewall.ParseRegistryRule(ok.Replace("Active=TRUE", "Active=FALSE")));
        Assert.Equal(null, Firewall.ParseRegistryRule(ok.Replace("LPort=8080", "LPort=1")));
        Assert.Equal(null, Firewall.ParseRegistryRule(ok.Replace("Name=WinProPort_Block_TCP_8080", "Name=Other")));
        Assert.True(Firewall.ReadOwnRules() is not null, "只读查询应成功");
    }
}

public static class AutoStartTests
{
    [Test("自启命令与开关（写临时测试子键，不碰真实 Run 项）")]
    public static void Toggle()
    {
        Assert.Equal("\"C:\\a b\\WinProPort.exe\" --tray", AutoStart.Command(@"C:\a b\WinProPort.exe"));
        string sub = @"Software\WinProPort_UnitTest_" + Guid.NewGuid().ToString("N");
        try
        {
            Assert.True(!AutoStart.IsEnabled("x.exe", Registry.CurrentUser, sub), "默认关");
            AutoStart.Set(true, "x.exe", Registry.CurrentUser, sub);
            Assert.True(AutoStart.IsEnabled("x.exe", Registry.CurrentUser, sub), "打开后");
            AutoStart.Set(false, "x.exe", Registry.CurrentUser, sub);
            Assert.True(!AutoStart.IsEnabled("x.exe", Registry.CurrentUser, sub), "关闭后");
        }
        finally { Registry.CurrentUser.DeleteSubKeyTree(sub, false); }
    }
}

public static class StorageTests
{
    private static void InTemp(Action<string> body)
    {
        string dir = Path.Combine(Path.GetTempPath(), "wpp-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try { body(dir); } finally { Directory.Delete(dir, true); }
    }

    [Test("设置：没有文件 = 默认值；自启不在设置文件里")]
    public static void Fresh() => InTemp(d =>
    {
        var (v, o) = new JsonStore<AppSettings>(Path.Combine(d, "s.json")).Load();
        Assert.Equal(LoadOutcome.Fresh, o); Assert.Equal(1, v.ScanSeconds);
    });

    [Test("设置损坏：从备份恢复")]
    public static void Backup() => InTemp(d =>
    {
        string f = Path.Combine(d, "s.json");
        var s = new JsonStore<AppSettings>(f);
        s.Save(new() { ScanSeconds = 2 });
        s.Save(new() { ScanSeconds = 5 });
        File.WriteAllText(f, "{ \"ScanSeconds\": 5, broken");
        var (v, o) = s.Load();
        Assert.Equal(LoadOutcome.RecoveredFromBackup, o); Assert.Equal(2, v.ScanSeconds);
        Assert.True(File.Exists(f + ".corrupt"), "损坏文件应保留");
    });

    [Test("设置和备份都损坏：回默认值，之后能正常保存")]
    public static void Reset() => InTemp(d =>
    {
        string f = Path.Combine(d, "s.json");
        foreach (var junk in new[] { "", "null", "[]", "\0\0\0\0", "{\"Trust\": 5}" })
        {
            File.WriteAllText(f, junk); File.WriteAllText(f + ".bak", junk);
            var s = new JsonStore<AppSettings>(f);
            var (v, o) = s.Load();
            Assert.Equal(LoadOutcome.ResetToDefault, o, junk); Assert.Equal(1, v.ScanSeconds);
            Assert.True(s.Save(v), "应能保存");
            Assert.Equal(LoadOutcome.Loaded, s.Load().Outcome);
        }
    });

    [Test("设置数值离谱时拉回合理范围")]
    public static void Normalize()
    {
        var v = new AppSettings { ScanSeconds = -7, WindowWidth = double.NaN, WindowHeight = 1, Trust = null! }.Normalize();
        Assert.Equal(1, v.ScanSeconds); Assert.Equal(1320.0, v.WindowWidth); Assert.Equal(AppSettings.MinHeight, v.WindowHeight); Assert.Equal(0, v.Trust.Count);
    }

    [Test("历史：坏行跳过、半截行不影响新记录、容量有上限")]
    public static void History() => InTemp(d =>
    {
        string f = Path.Combine(d, "h.jsonl");
        var h = new HistoryStore(f, 100);
        h.Append([new() { TimeUtc = DateTime.UtcNow, Kind = EventKind.Opened, Port = 1 }]);
        File.AppendAllText(f, "not json\n{\"TimeUtc\":\"2026-");
        h = new HistoryStore(f, 100);
        h.Append([new() { TimeUtc = DateTime.UtcNow, Kind = EventKind.Closed, Port = 2 }]);
        var all = h.Read();
        Assert.Equal(2, all.Count); Assert.Equal((ushort)2, all[1].Port!.Value);
        for (int i = 0; i < 300; i++) h.Append([new() { TimeUtc = DateTime.UtcNow, Kind = EventKind.Opened, Port = (ushort)(1000 + i) }]);
        all = h.Read();
        Assert.True(all.Count is > 50 and <= 100, "条数应受限，实际 " + all.Count);
        Assert.Equal((ushort)1299, all[^1].Port!.Value, "最新的必须保留");
        Assert.Equal((ushort)1299, h.ReadLatest(5)[^1].Port!.Value); Assert.Equal(5, h.ReadLatest(5).Count);
    });

    [Test("历史：按时间范围读取，边界包含起点、不含终点")]
    public static void HistoryRange() => InTemp(d =>
    {
        var h = new HistoryStore(Path.Combine(d, "h.jsonl"));
        var t = new DateTime(2026, 1, 1, 3, 0, 0, DateTimeKind.Utc);
        h.Append([.. new[] { -0.5, 0, 0.5, 3599.9, 3600, 3600.5 }.Select((s, i) => new HistoryEvent { TimeUtc = t.AddSeconds(s), Kind = EventKind.Opened, Port = (ushort)(i + 1) })]);
        Assert.Equal("2,3,4", string.Join(',', h.Read(t, t.AddHours(1)).Select(e => e.Port)));
        Assert.Equal(6, h.Read().Count);
    });

    [Test("CSV：转义与公式注入防护")]
    public static void Csv()
    {
        Assert.Equal("\"a,\"\"b\"\"\"", CsvExport.Field("a,\"b\""));
        Assert.Equal("'=cmd()", CsvExport.Field("=cmd()"));
        var w = new StringWriter();
        CsvExport.Write(w, [new() { TimeUtc = DateTime.UtcNow, Kind = EventKind.Opened, Name = "@x.exe", Port = 80 }]);
        Assert.True(w.ToString().Contains("'@x.exe"), "程序名应防注入");
    }
}

public static class LiveTests
{
    [Test("端口表能读到自己打开的 TCP/UDP/IPv6 监听，PID 与范围正确")]
    public static void Table()
    {
        using var a = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        using var b = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
        using var c = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using var d = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
        a.Bind(new IPEndPoint(IPAddress.Loopback, 0)); a.Listen();
        b.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0)); b.Listen();
        c.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        d.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        using var t = new PortTable();
        var rows = new List<RawRow>();
        t.Read(rows);
        foreach (var (s, p, v6) in new[] { (a, Proto.Tcp, false), (b, Proto.Tcp, true), (c, Proto.Udp, false), (d, Proto.Udp, true) })
        {
            int port = ((IPEndPoint)s.LocalEndPoint!).Port;
            var hit = rows.Where(r => r.Key.Proto == p && r.Key.V6 == v6 && r.Key.LocalPort == port && r.IsListener).ToList();
            Assert.True(hit.Any(h => h.Key.Pid == Environment.ProcessId && AddressText.ScopeOf(v6, h.Key.Local) == BindScope.Loopback), $"{p} v6={v6} 端口 {port}");
        }
    }

    [Test("签名校验：系统目录签名文件有效、测试程序未签名、缺失文件")]
    public static void Signature()
    {
        var s = new SignatureChecker();
        var cmd = s.Check(Path.Combine(Environment.SystemDirectory, "cmd.exe"));
        Assert.Equal(SignatureState.Valid, cmd.State, "cmd.exe"); Assert.True(cmd.Publisher!.Contains("Microsoft"), "发布者 " + cmd.Publisher);
        var self = s.Check(typeof(LiveTests).Assembly.Location);
        Assert.Equal(SignatureState.Unsigned, self.State); Assert.Equal(64, self.Sha256!.Length);
        Assert.Equal(SignatureState.FileMissing, s.Check(@"C:\no\such.exe").State);
    }

    [Test("监控引擎：基线静默、新监听弹一次、关闭入历史、句柄不泄漏")]
    public static void Monitor()
    {
        string dir = Path.Combine(Path.GetTempPath(), "wpp-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var history = new HistoryStore(Path.Combine(dir, "h.jsonl"));
            var alerts = new System.Collections.Concurrent.ConcurrentQueue<AlertInfo>();
            using (var m = new PortMonitor(dir, new() { NotifyAllPorts = true }, history))
            {
                m.Alert += alerts.Enqueue;
                m.Start();
                Thread.Sleep(2500);
                Assert.True(m.Latest.Rows.Count > 0, "应有数据");
                Assert.True(m.Latest.Rows.Where(r => r.IsListener).All(r => r.Process.PathOrNote.Length > 0), "路径不能留空");
                int port;
                using (var l = new TcpListener(IPAddress.Loopback, 0))
                {
                    l.Start();
                    port = ((IPEndPoint)l.LocalEndpoint).Port;
                    var sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < 3000 && !alerts.Any(a => a.Main.Port == port)) Thread.Sleep(20);
                    Assert.True(sw.ElapsedMilliseconds < 2000, $"告警耗时 {sw.ElapsedMilliseconds} ms");
                    var hit = alerts.Single(a => a.Main.Port == port);
                    Assert.Equal(AlertDecision.Popup, hit.Decision); Assert.Equal((uint)Environment.ProcessId, hit.Main.Process.Id.Pid);
                    Thread.Sleep(1500);
                    Assert.Equal(1, alerts.Count(a => a.Main.Port == port), "不得重复");
                }
                Thread.Sleep(1500);
                Assert.True(history.Read().Any(e => e.Kind == EventKind.Closed && e.Port == port), "关闭应入历史");
                using var me = Process.GetCurrentProcess();
                int before = me.HandleCount;
                Thread.Sleep(5000);
                me.Refresh();
                Assert.True(me.HandleCount - before < 15, $"句柄 {before} → {me.HandleCount}");
            }
        }
        finally { Directory.Delete(dir, true); }
    }
}
