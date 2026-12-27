using System.Text;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>
/// 中文文案逐字对照。Golden\zh.txt 由加入双语之前的代码（681400d）生成，不能随便改；
/// 有意改中文文案时用环境变量 WPP_GOLDEN=1 重新生成，并在提交里说明。
/// </summary>
public static class GoldenTests
{
    internal static string Dir([System.Runtime.CompilerServices.CallerFilePath] string me = "") => Path.Combine(Path.GetDirectoryName(me)!, "Golden");

    [Test("中文文案和加入双语之前逐字相同（风险原因、各种标签、管理动作、CSV、监控写的历史）")]
    public static void Chinese()
    {
        string file = Path.Combine(Dir(), "zh.txt"), now = Dump().Replace("\r\n", "\n");
        if (Environment.GetEnvironmentVariable("WPP_GOLDEN") == "1") { File.WriteAllText(file, now); return; }
        var (a, b) = (File.ReadAllText(file).Replace("\r\n", "\n").Split('\n'), now.Split('\n'));
        for (int i = 0; i < Math.Max(a.Length, b.Length); i++)
            Assert.Equal(a.ElementAtOrDefault(i), b.ElementAtOrDefault(i), $"第 {i + 1} 行");
    }

    internal static string Dump()
    {
        var sb = new StringBuilder();
        void P(string what, string? text) => sb.Append(what).Append(" = ").Append(text?.Replace("\n", "⏎")).Append('\n');

        foreach (var x in Enum.GetValues<BindScope>()) P("范围 " + x, AddressText.ScopeLabel(x));
        foreach (var x in Enum.GetValues<TcpState>()) P("状态 " + x, AddressText.StateLabel(Proto.Tcp, x));
        P("状态 UDP", AddressText.StateLabel(Proto.Udp, TcpState.None));
        foreach (var x in Enum.GetValues<SignatureState>()) P("签名 " + x, $"{new SignatureInfo(x).Label} | {new SignatureInfo(x, "Contoso").Label}");
        foreach (var x in Enum.GetValues<RiskLevel>()) P("等级 " + x, $"{RiskResult.LabelOf(x)} | {RiskResult.LabelOf(x, true)}");
        foreach (var x in Enum.GetValues<EventKind>()) P("事件 " + x, new HistoryEvent { Kind = x }.KindLabel);
        foreach (var x in Enum.GetValues<KillResult>()) P("结束 " + x, ProcessKiller.Describe(x));

        string sys = Environment.SystemDirectory;
        P("保护 内核", ProcessKiller.ProtectedReason(4, "System", null)); P("保护 自己", ProcessKiller.ProtectedReason((uint)Environment.ProcessId, "x.exe", null));
        P("保护 安全", ProcessKiller.ProtectedReason(9, "MsMpEng.exe", null)); P("保护 服务", ProcessKiller.ProtectedReason(9, "svchost.exe", Path.Combine(sys, "svchost.exe")));
        P("保护 关键", ProcessKiller.ProtectedReason(9, "lsass.exe", null));
        P("保存 设置", SaveNotice.Text(true, false)); P("保存 已知", SaveNotice.Text(false, true)); P("保存 都失败", SaveNotice.Text(true, true));

        foreach (var s in new BindScope?[] { null, BindScope.Loopback, BindScope.SpecificAddress, BindScope.AllInterfaces })
            P("规则 " + s, string.Join(" | ", new TrustRule { Port = 80, Scope = s }.Describe, new TrustRule { Port = 80, Scope = s, Proto = Proto.Udp, Publisher = "Contoso" }.Describe, new TrustRule { Port = 80, Scope = s, Sha256 = "X" }.Describe));
        P("规则 所有端口", new TrustRule { Publisher = "Contoso" }.Describe);

        void Risk(string what, RiskFacts f) { var r = RiskEngine.Evaluate(f); P("风险 " + what, $"{r.Label} {r.Score}: " + string.Join(" / ", r.Reasons.Select(x => $"{x.Text}[{x.Weight}]"))); }
        var ok = new SignatureInfo(SignatureState.Valid, "Contoso");
        RiskFacts F(ushort port, BindScope scope, string name, string? path, SignatureInfo? sig = null) => new(Proto.Tcp, port, scope, true, name, path, sig ?? ok);
        foreach (var p in RiskEngine.BackdoorPorts.Keys.Order()) Risk("端口 " + p, F(p, BindScope.Loopback, "a.exe", @"C:\a\a.exe"));
        foreach (var p in RiskEngine.SensitivePorts.Keys.Order()) Risk("端口 " + p, F(p, BindScope.AllInterfaces, "a.exe", @"C:\a\a.exe"));
        foreach (var s in Enum.GetValues<BindScope>()) Risk("范围 " + s, F(80, s, "a.exe", @"C:\a\a.exe"));
        foreach (var x in Enum.GetValues<SignatureState>()) Risk("签名 " + x, F(80, BindScope.Loopback, "a.exe", @"C:\a\a.exe", new(x, x == SignatureState.Valid ? null : "Contoso", "说明")));
        foreach (var p in new[] { @"C:\$Recycle.Bin\a.exe", @"C:\Users\x\AppData\Local\Temp\a.exe", @"C:\Users\x\Downloads\a.exe", @"D:\下载\a.exe", @"C:\Users\Public\a.exe", @"\\server\share\a.exe" }) Risk("位置 " + p, F(80, BindScope.Loopback, "a.exe", p));
        Risk("冒充 同名", F(80, BindScope.Loopback, "svchost.exe", @"C:\a\svchost.exe")); Risk("冒充 近似", F(80, BindScope.Loopback, "scvhost.exe", @"C:\a\scvhost.exe"));
        Risk("脚本", F(80, BindScope.Loopback, "powershell.exe", @"C:\a\powershell.exe"));
        Risk("没有路径", F(80, BindScope.Loopback, "a.exe", null, new(SignatureState.NotApplicable))); Risk("没有路径 无权限", F(80, BindScope.Loopback, "a.exe", null, new(SignatureState.AccessDenied)));
        Risk("内核", F(445, BindScope.AllInterfaces, "System", null) with { IsKernel = true });
        Risk("已退出 监听", F(80, BindScope.Loopback, "进程已退出", null) with { IsExited = true }); Risk("已退出 连接", F(80, BindScope.Loopback, "无归属进程", null) with { IsExited = true, IsListener = false });
        foreach (var n in new[] { KnownEntry.ChangedNote, KnownEntry.UnreadableNote, KnownEntry.LateNote }) Risk("文件", F(80, BindScope.Loopback, "a.exe", @"C:\a\a.exe") with { FileNote = n });

        var w = new StringWriter { NewLine = "\n" };
        var t = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Local).ToUniversalTime();
        CsvExport.Write(w, [new() { TimeUtc = t, Kind = EventKind.MonitorStarted, Note = "WinProPort 开始监控" },
            new() { TimeUtc = t, Kind = EventKind.Opened, Proto = Proto.Tcp, Address = "0.0.0.0", Port = 8080, Name = "a.exe", Pid = 7, Path = @"C:\a\a.exe", Publisher = "未签名", Services = "甲 (a)、乙 (b)", Risk = RiskLevel.High, Checking = true, Note = "签名检查中，结果出来后会补记" },
            new() { TimeUtc = t, Kind = EventKind.Closed, Proto = Proto.Udp, Port = 53, Risk = RiskLevel.Low, Note = "持续 5 秒" }]);
        P("CSV", w.ToString());
        Monitor(P);
        return sb.ToString();
    }

    /// <summary>用假端口表和假签名把监控跑一遍，记下它写进历史和告警的文字。时长这类会变的数字统一换成 N。</summary>
    private static void Monitor(Action<string, string?> p)
    {
        static RawRow Of(ushort port, uint pid, uint local = 0x7F000001) => new(new(Proto.Tcp, false, local, 0, port, 0, 0, 0, pid), TcpState.Listen);
        uint me = (uint)Environment.ProcessId;
        var valid = new SignatureInfo(SignatureState.Valid, "A");
        using var w = new EngineTests.World { Rows = [Of(100, 4), Of(101, 0), Of(102, 3), Of(103, me), Of(104, me)], Sig = () => valid };
        void Wait(Func<bool> f, string what) => EngineTests.World.Wait(f, what);
        void Alerts(string name)
        {
            foreach (var a in w.Alerts.OrderBy(a => a.Main.Port).ThenBy(a => a.Settled)) p($"告警 {name} {a.Main.Port}", $"{a.Note} | {a.Reason}");
        }
        using (var m = w.Run())
        {
            Wait(() => m.Latest.Rows.All(r => r.Signature.State != SignatureState.Pending), "签名");
            foreach (var r in m.Latest.Rows.Where(r => r.Process.Id.Pid != me).OrderBy(r => r.Port))
                p("归属 " + r.Port, $"{r.Process.ProgramKey} | {r.Process.PathOrNote} | {r.Process.ParentText} | {r.Signature.Label}");
            m.AddTrust(TrustRule.For(m.Latest.Rows.Single(r => r.Port == 103), false));
            Thread.Sleep(300);
        }
        // 重启：范围变大（以前已知、以前信任），新端口，文件变了
        w.Rows = [Of(100, 4), Of(103, me, 0), Of(104, me, 0), Of(200, me)];
        using (var m = w.Run()) { Wait(() => w.Alerts.Count == 3, "三个告警"); m.ResetBaseline(); m.LogAction(Proto.Tcp, 9, Msg.Raw("操作")); }
        Alerts("范围");
        w.Sig = () => new(SignatureState.Unsigned, Sha256: "X");
        w.Rows = [Of(200, me)];
        using (w.Run()) Wait(() => w.Alerts.Count == 1, "文件变了");
        Alerts("文件变了");
        // 信任后换文件、读不到文件
        foreach (var (sig, port) in new[] { (new SignatureInfo(SignatureState.Unsigned, Sha256: "Y"), (ushort)301), (new SignatureInfo(SignatureState.AccessDenied), (ushort)302) })
        {
            w.Settings.Trust.Add(new() { Port = port, Program = Environment.ProcessPath!.ToLowerInvariant(), Name = "t", Sha256 = "X", Scope = BindScope.Loopback });
            w.Sig = () => sig; w.Rows = [];
            using var m = w.Run();
            w.Rows = [Of(port, me)];
            Wait(() => !w.Alerts.IsEmpty, "信任失效");
            Alerts("信任失效");
        }
        // 签名很慢：先告警，后补记；补记时端口已关闭
        var go = new ManualResetEventSlim();
        w.Sig = () => { go.Wait(8000); return new(SignatureState.Unsigned, Sha256: "Z"); };
        w.Settings.Trust.Clear(); w.Rows = [];
        using (var m = w.Run())
        {
            w.Rows = [Of(400, me)];
            Wait(() => w.Alerts.Count == 1, "先告警");
            w.Rows = [];
            Wait(() => m.Latest.Rows.Count == 0, "关闭");
            go.Set();
            Wait(() => w.Alerts.Count == 2, "补记");
        }
        Alerts("补记");
        var seen = w.History.Read().Select(e => $"{e.Kind} {e.Port}: {e.Name} | {e.Path} | {e.Publisher} | {e.RiskLabel} | {e.Note}"
            .Replace(Environment.ProcessPath!, "<自己>").Replace(Path.GetFileName(Environment.ProcessPath!), "<自己>"));
        foreach (var line in seen.Select(s => System.Text.RegularExpressions.Regex.Replace(s, @"持续 [\d.]+ (秒|分钟)", "持续 N 秒")).Distinct().Order(StringComparer.Ordinal)) p("历史", line);
        go.Dispose();
    }
}
