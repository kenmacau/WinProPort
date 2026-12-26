using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>
/// 第 1 轮审查发现的问题。只使用 7a83e6f 就有的接口，因此同一份文件可以放到旧代码上运行，确认那里会失败。
/// 被监控的程序是测试程序自己的副本（未签名），只监听 127.0.0.1。
/// </summary>
public static class RegressionTests
{
    /// <summary>放在输出目录而不是 Temp：从 Temp 运行本身会加风险分，掩盖问题。</summary>
    private sealed class Sandbox : IDisposable
    {
        public readonly string Dir = Path.Combine(AppContext.BaseDirectory, "sandbox-" + Guid.NewGuid().ToString("N"));
        public readonly string Data, Exe;
        public readonly int Port;
        public readonly ConcurrentQueue<AlertInfo> Alerts = [];
        public readonly HistoryStore History;
        private readonly List<Process> _children = [];

        public Sandbox()
        {
            Directory.CreateDirectory(Dir);
            string name = typeof(Sandbox).Assembly.GetName().Name!;
            foreach (var f in Directory.GetFiles(AppContext.BaseDirectory)) File.Copy(f, Path.Combine(Dir, Path.GetFileName(f)));
            Exe = Path.Combine(Dir, name + ".exe");
            Data = Path.Combine(Dir, "data");
            History = new(Path.Combine(Data, "history.jsonl"));
            using var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            Port = ((IPEndPoint)l.LocalEndpoint).Port;
        }

        /// <summary>改掉程序文件。进程刚结束或还在算哈希时文件可能仍被占用，稍等再试。</summary>
        public void Grow(long bytes)
        {
            for (int i = 0; ; i++)
                try { using var f = File.OpenWrite(Exe); f.SetLength(f.Length + bytes); return; }
                catch (IOException) when (i < 40) { Thread.Sleep(100); }
        }

        public Process Listen(int seconds)
        {
            var p = Process.Start(new ProcessStartInfo(Exe, ["--listen", Port.ToString(), seconds.ToString()]) { UseShellExecute = false, CreateNoWindow = true })!;
            _children.Add(p);
            Assert.True(Wait(() => System.Net.NetworkInformation.IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(e => e.Port == Port), 8000), "测试进程应已开始监听");
            return p;
        }

        public void Stop(Process p) { p.Kill(); p.WaitForExit(); }

        /// <param name="all">通知门槛选“全部新端口”。旧代码没有这个设置，本来就全部弹。</param>
        public PortMonitor Monitor(bool all = false)
        {
            var settings = new AppSettings();
            if (all) typeof(AppSettings).GetProperty("NotifyAllPorts")?.SetValue(settings, true);
            var m = new PortMonitor(Data, settings, History);
            m.Alert += a => { if (a.Main.Port == Port) Alerts.Enqueue(a); };
            m.Start();
            return m;
        }

        public List<HistoryEvent> Events() => [.. History.Read().Where(e => e.Port == Port)];

        public static bool Wait(Func<bool> done, int ms)
        {
            for (var sw = Stopwatch.StartNew(); sw.ElapsedMilliseconds < ms; Thread.Sleep(25)) if (done()) return true;
            return done();
        }

        /// <summary>等基线建好，且目标程序的签名已有结果。</summary>
        public void WaitSettled(PortMonitor m) => Assert.True(
            Wait(() => m.Latest.Rows.Any(r => r.Port == Port && r.IsListener && r.Signature.State == SignatureState.Unsigned), 15000), "基线里应有测试端口且签名已查完");

        public void Dispose()
        {
            foreach (var p in _children) { if (!p.HasExited) Stop(p); p.Dispose(); }
            for (int i = 0; ; i++)
                try { Directory.Delete(Dir, true); return; }
                catch (Exception e) when (i < 40 && e is IOException or UnauthorizedAccessException) { Thread.Sleep(250); }
        }
    }

    private static readonly AlertDecision Popup = AlertDecision.Popup;

    [Test("[审查1] 签名没查完：首次告警不写“正常”，查完升级后只更正一次，历史补记结果")]
    public static void SlowSignature()
    {
        using var s = new Sandbox();
        s.Grow(1_500_000_000);
        using var m = s.Monitor(all: true);
        Thread.Sleep(2500);
        s.Listen(60);
        Assert.True(Sandbox.Wait(() => s.Alerts.Any(a => a.Decision == Popup), 4000), "应及时告警");
        Assert.Equal(SignatureState.Pending, s.Alerts.First().Main.Signature.State, "前提：文件够大，首次告警时签名未完成");
        Assert.True(s.Events().Count == 0 || s.Events()[0].Risk != RiskLevel.Normal, "签名未完成时历史不能写“正常”");
        Assert.True(s.Alerts.First().Main.Risk.Label != "正常", "签名未完成时通知不能写“正常”");
        Assert.True(Sandbox.Wait(() => s.Alerts.Count(a => a.Decision == Popup) == 2, 40000), "升到“留意”后应补发更正");
        Assert.Equal(RiskLevel.Medium, s.Alerts.Last().Main.Risk.Level);
        Assert.True(s.Events().Any(e => e.Publisher == "未签名" && e.Risk == RiskLevel.Medium), "历史应补记最终结果");
        Thread.Sleep(2500);
        Assert.Equal(2, s.Alerts.Count(a => a.Decision == Popup), "更正只能有一次");
    }

    [Test("[审查1] 签名没查完端口就关了：历史仍补记最终结果")]
    public static void SlowSignatureClosed()
    {
        using var s = new Sandbox();
        s.Grow(1_500_000_000);
        using var m = s.Monitor(all: true);
        Thread.Sleep(2500);
        var p = s.Listen(60);
        Assert.True(Sandbox.Wait(() => s.Alerts.Any(a => a.Decision == Popup), 4000), "应及时告警");
        Assert.Equal(SignatureState.Pending, s.Alerts.First().Main.Signature.State, "前提：首次告警时签名未完成");
        s.Stop(p);
        Assert.True(Sandbox.Wait(() => s.Events().Any(e => e.Publisher == "未签名" && e.Risk == RiskLevel.Medium), 40000), "历史应补记最终结果");
    }

    [Test("[审查2] 基线里的程序文件被替换后再打开端口：要告警；没替换时不告警")]
    public static void ReplacedWhileRunning()
    {
        using var s = new Sandbox();
        var p = s.Listen(60);
        using var m = s.Monitor();
        s.WaitSettled(m);
        s.Stop(p);
        Thread.Sleep(1500);
        p = s.Listen(60);
        Assert.True(Sandbox.Wait(() => s.Alerts.Any(), 4000), "重新打开应有事件");
        Assert.Equal(AlertDecision.SilentKnown, s.Alerts.Last().Decision, "文件没变");
        s.Stop(p);
        Thread.Sleep(1500);
        s.Grow(4096);
        s.Listen(60);
        Assert.True(Sandbox.Wait(() => s.Alerts.Any(a => a.Decision == Popup), 4000), "文件被替换后应告警，实际 " + string.Join(',', s.Alerts.Select(a => a.Decision)));
        Assert.True(s.Events().Any(e => e.Note?.Contains("程序文件和上次不同") == true), "历史应写明原因");
    }

    [Test("[审查2] 本程序没运行期间文件被替换：启动时要告警")]
    public static void ReplacedWhileStopped()
    {
        using var s = new Sandbox();
        var p = s.Listen(60);
        using (var m = s.Monitor()) s.WaitSettled(m);
        s.Stop(p);
        s.Grow(4096);
        s.Listen(60);
        using var m2 = s.Monitor();
        Assert.True(Sandbox.Wait(() => s.Alerts.Any(a => a.Decision == Popup), 10000), "启动后应告警");
    }

    [Test("[审查2] 旧 known.json 没有身份字段：升级后不告警并补记，之后被替换才告警")]
    public static void LegacyKnown()
    {
        using var s = new Sandbox();
        Directory.CreateDirectory(s.Data);
        File.WriteAllText(Path.Combine(s.Data, "known.json"), $$"""
            {"BaselineUtc":"2026-01-01T00:00:00Z","Entries":[{"Proto":"Tcp","Port":{{s.Port}},"Scope":"Loopback","Program":{{System.Text.Json.JsonSerializer.Serialize(s.Exe.ToLowerInvariant())}},
            "FirstSeenUtc":"2026-01-01T00:00:00Z","LastSeenUtc":"2026-01-01T00:00:00Z","Baseline":true,"Acked":true}]}
            """);
        var p = s.Listen(60);
        using (var m = s.Monitor()) { s.WaitSettled(m); Thread.Sleep(1500); }
        Assert.True(!s.Alerts.Any(a => a.Decision == Popup), "升级后不能因为缺字段就告警");
        s.Stop(p);
        s.Grow(4096);
        s.Listen(60);
        using var m2 = s.Monitor();
        Assert.True(Sandbox.Wait(() => s.Alerts.Any(a => a.Decision == Popup), 10000), "补记后被替换应告警");
    }

    [Test("[审查5] 信任“仅本机”端口后改为对局域网开放：信任失效")]
    public static void TrustScope()
    {
        // 只监听回环，无法实机打开对外端口，这里直接核对规则。旧接口没有范围参数，用反射按类型传参，新旧代码都能运行
        static bool Match(BindScope trustedOn, BindScope now, bool all)
        {
            var sig = new SignatureInfo(SignatureState.Valid, "Contoso");
            var proc = new ProcInfo { Id = new(9, 1), Name = "a.exe", Path = @"C:\a.exe" };
            var row = new PortRow(new(new(Proto.Tcp, false, 1, 0, 8080, 0, 0, 0, 9), 1, true), TcpState.Listen, "", "", trustedOn, proc, sig, "", default, default, RiskResult.None, false, false, false);
            var rule = TrustRule.For(row, all);
            var method = typeof(TrustRule).GetMethod(nameof(TrustRule.Matches))!;
            object[] args = [.. method.GetParameters().Select(p => p.ParameterType == typeof(Proto) ? Proto.Tcp : p.ParameterType == typeof(ushort) ? (ushort)8080
                : p.ParameterType == typeof(string) ? proc.ProgramKey : p.ParameterType == typeof(BindScope) ? now : (object)sig)];
            return (bool)method.Invoke(rule, args)!;
        }
        Assert.True(Match(BindScope.Loopback, BindScope.Loopback, false), "范围没变应继续信任");
        Assert.True(!Match(BindScope.Loopback, BindScope.AllInterfaces, false), "从仅本机变为所有网卡，信任应失效");
        Assert.True(!Match(BindScope.Loopback, BindScope.SpecificAddress, false), "从仅本机变为指定网卡，信任应失效");
        Assert.True(Match(BindScope.AllInterfaces, BindScope.Loopback, false), "范围缩小应继续信任");
        Assert.True(Match(BindScope.Loopback, BindScope.AllInterfaces, true), "信任所有端口不限范围");
    }
}
