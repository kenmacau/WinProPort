using System.Text;
using System.Text.Json;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>语言和数据文件：旧文件原样保留，已知端口、信任规则、新增数量不受语言影响，历史两种语言都能看能搜。</summary>
public static class LanguageDataTests
{
    private static string Old(string name) => Path.Combine(GoldenTests.Dir(), "v1.0.0", name);
    private static bool Han(string s) => s.Any(c => c is >= '\u3400' and <= '\u9fff');
    private static void In(bool chinese, Action a) { L.Use(chinese); try { a(); } finally { L.Use(true); } }

    /// <summary>把 v1.0.0 写的样本放进临时目录，占位的程序路径换成本测试程序。</summary>
    private static void Copy(string dir)
    {
        Directory.CreateDirectory(dir);
        string self = JsonSerializer.Serialize(Environment.ProcessPath!.ToLowerInvariant(), JsonStore<AppSettings>.Options)[1..^1];
        foreach (var f in new[] { "settings.json", "known.json" }) File.WriteAllText(Path.Combine(dir, f), File.ReadAllText(Old(f)).Replace("<self>", self));
        File.Copy(Old("history.jsonl"), Path.Combine(dir, "h.jsonl"));
    }

    private static Dictionary<string, string> Bytes(string dir) => Directory.GetFiles(dir).ToDictionary(f => Path.GetFileName(f), f => Convert.ToHexString(File.ReadAllBytes(f)));

    [Test("旧数据：两种语言下读 v1.0.0 写的文件并显示，一个字节都不改")]
    public static void OldFilesUntouched()
    {
        using var w = new EngineTests.World();
        Copy(w.DataDir);
        var before = Bytes(w.DataDir);
        foreach (bool zh in new[] { true, false, true }) In(zh, () =>
        {
            Assert.Equal(4, new JsonStore<AppSettings>(Path.Combine(w.DataDir, "settings.json")).Load().Value.Normalize().Trust.Count(r => r.Describe.Length > 0), "信任规则");
            Assert.Equal(12, new JsonStore<KnownData>(Path.Combine(w.DataDir, "known.json")).Load().Value.Entries.Count, "已知端口");
            var h = w.History.Read();
            Assert.True(h.Count >= 17 && h.All(e => e.KindLabel.Length > 0 && e.SearchText.Length > 0), "历史");
            CsvExport.Write(TextWriter.Null, h);
        });
        foreach (var (f, b) in Bytes(w.DataDir)) Assert.Equal(before[f], b, f);
        Assert.Equal(3, before.Count, "没有多出文件");
    }

    /// <summary>端口 100～110 和 445 对应样本里各种已知状态，200 是没见过的端口。</summary>
    private static List<RawRow> Rows()
    {
        uint me = (uint)Environment.ProcessId;
        RawRow Of(ushort port, uint pid, uint local = 0x7F000001) => new(new(Proto.Tcp, false, local, 0, port, 0, 0, 0, pid), TcpState.Listen);
        return [Of(100, 4), Of(101, 0), Of(103, me), Of(104, me, 0), Of(105, me), Of(106, me), Of(107, me), Of(108, me), Of(200, me), Of(445, 4, 0)];
    }

    private static string State(PortMonitor m) => string.Join(" ", m.Latest.Rows.OrderBy(r => r.Port).Select(r =>
        $"{r.Port}:{(r.IsNew ? "新" : "")}{(r.IsBaseline ? "基" : "")}{(r.Trusted ? "信" : "")}{r.Risk.Level}{r.Risk.Score}")) + $" 新增 {m.Latest.Rows.Count(r => r.IsNew)}";

    [Test("切换语言前后，已知端口、信任规则、新增数量、风险分数、写下的文件完全相同（v1.0.0 的数据，运行中切换和重启后各核对）")]
    public static void SwitchKeepsState()
    {
        var results = new List<(string State, string Known, string Settings, string Alerts)>();
        // 一直中文；一直英文；运行中来回切换
        foreach (string mode in new[] { "zh", "en", "switch" })
        {
            using var w = new EngineTests.World { Rows = Rows() };
            Copy(w.DataDir);
            var store = new JsonStore<AppSettings>(Path.Combine(w.DataDir, "settings.json"));
            w.Settings.Trust = store.Load().Value.Trust;
            var seen = new List<string>(); string alerts = "";
            In(mode != "en", () =>
            {
                for (int run = 0; run < 2; run++) // 第二次相当于重启
                    using (var m = w.Run())
                    {
                        EngineTests.World.Wait(() => m.Latest.Rows.All(r => r.Signature.State != SignatureState.Pending), "签名");
                        Thread.Sleep(300);
                        seen.Add(State(m));
                        if (mode == "switch")
                            for (int i = 0; i < 4; i++) { L.Use(i % 2 == 1); long v = m.Latest.Version; EngineTests.World.Wait(() => m.Latest.Version > v || m.Latest.TimeUtc < DateTime.UtcNow.AddSeconds(-1.5), "又扫了一次"); Assert.Equal(seen[^1], State(m), "切换后"); }
                        alerts += string.Join(" ", w.Alerts.OrderBy(a => a.Main.Port).Select(a => $"{a.Main.Port}{a.Decision}")) + "|";
                        store.Save(w.Settings);
                    }
            });
            results.Add((string.Join(" / ", seen), Known(w.DataDir), File.ReadAllText(Path.Combine(w.DataDir, "settings.json")), alerts));
        }
        Assert.True(results[0].State.Contains("新") && results[0].State.Contains("信") && results[0].State.Contains("基"), "样本里三种都有：" + results[0].State);
        foreach (var r in results.Skip(1))
        {
            Assert.Equal(results[0].State, r.State, "状态"); Assert.Equal(results[0].Known, r.Known, "known.json");
            Assert.Equal(results[0].Settings, r.Settings, "settings.json"); Assert.Equal(results[0].Alerts, r.Alerts, "通知");
        }
        // 时间会变，其余逐项比较
        static string Known(string dir) => string.Join("\n", new JsonStore<KnownData>(Path.Combine(dir, "known.json")).Load().Value.Entries.OrderBy(e => (e.Port, e.Scope, e.Program)).Select(e => $"{e.Proto} {e.Port} {e.Scope} {e.Program} {e.Baseline} {e.Acked} {e.Sha256} {e.Publisher} {e.Unreadable} {e.FileNote}"));
    }

    [Test("界面运行在英文时，写进文件的仍是中文固定文字，另有可翻译的写法")]
    public static void EnglishWritesChinese() => In(false, () =>
    {
        using var w = new EngineTests.World { Rows = Rows() };
        using (var m = w.Run()) { EngineTests.World.Wait(() => m.Latest.Rows.All(r => r.Signature.State != SignatureState.Pending), "签名"); m.ResetBaseline(); m.LogAction(Proto.Tcp, 9, new("NoteKillFailed", ProcessKiller.DescribeMsg(KillResult.AccessDenied))); }
        var h = w.History.Read();
        foreach (var e in h.Where(e => e.Note != null))
        {
            Assert.True(Han(e.Note!) && !Han(e.NoteText!), $"{e.Note} → {e.NoteText}");
            Assert.True(e.Codes is { Count: > 0 }, "有可翻译的写法：" + e.Note);
            string text = e.NoteText!; L.Use(true); Assert.Equal(e.Note, string.Join("；", e.Codes!.Select(c => c.Zh)), "两种写法一致"); Assert.Equal(e.Note, e.NoteText, "中文界面原样"); L.Use(false);
        }
        Assert.True(h.Any(e => e.NoteText == "Process was not ended: Not enough rights; admin rights are needed."), "带参数的操作：" + h[^1].NoteText);
        Assert.True(File.ReadAllText(Path.Combine(w.DataDir, "known.json")).Contains("name:无归属进程"), "固定标识不翻译");
    });

    [Test("历史记录：每一种说明写进文件再读出来，两种语言都不走样；没有新字段的旧记录也能翻译")]
    public static void NotesRoundTrip()
    {
        using var w = new EngineTests.World();
        var notes = L.Keys(true).Where(k => k.StartsWith("Note", StringComparison.Ordinal) && k != "NoteJoin").Order().Select(k => k switch
        {
            "NoteWiderThanTrust" => new Msg(k, AddressText.ScopeMsg(BindScope.AllInterfaces)), "NoteWider" => new(k, AddressText.ScopeMsg(BindScope.Loopback), AddressText.ScopeMsg(BindScope.AllInterfaces)),
            "NoteSigDone" => new(k, new Msg("SigInvalidClaims", "Contoso"), RiskResult.LabelMsg(RiskLevel.High, false)), "NoteKillFailed" => new(k, ProcessKiller.DescribeMsg(KillResult.Protected)),
            _ => new(k, 3),
        }).ToList();
        w.History.Append([.. notes.Select(n => new HistoryEvent { Kind = EventKind.Notice }.With([n, new("NoteCorrected")]))]);
        var back = w.History.Read();
        Assert.Equal(notes.Count, back.Count, "条数");
        foreach (var (n, e) in notes.Zip(back))
        {
            Assert.Equal(n.Zh + "；已补发更正通知", e.NoteText, n.Key);
            string want = n.In(false) + "; A correction notification was sent";
            In(false, () => { Assert.Equal(want, e.NoteText, n.Key); Assert.Equal(want, (e with { Codes = null }).NoteText, "旧记录 " + n.Key); });
            Assert.True(!Han(want), want);
            Assert.True(e.SearchText.Contains(e.Note!) && e.SearchText.Contains(want), "两种语言都能搜到");
        }
        var future = new HistoryEvent { Note = "以后的说明", Codes = [new("NoteFromTheFuture", "x")] };
        In(false, () => Assert.Equal("以后的说明", future.NoteText, "不认识的键名就显示原文"));
    }

    [Test("旧历史在英文界面里：固定文字都有英文，认不出的原样显示，CSV 表头和内容用英文，中文和英文都能搜到")]
    public static void OldHistoryEnglish()
    {
        using var w = new EngineTests.World();
        Copy(w.DataDir);
        var h = w.History.Read();
        In(false, () =>
        {
            foreach (var e in h.Where(e => e.Note != "将来某个版本写的、谁也不认识的说明"))
                Assert.True(!Han($"{e.KindLabel}{e.NameText}{e.PathText}{e.PublisherText}{e.ServicesText}{e.RiskLabel}{e.NoteText}"), $"{e.NameText}|{e.PathText}|{e.PublisherText}|{e.NoteText}");
            Assert.True(h.Any(e => e.NoteText == "将来某个版本写的、谁也不认识的说明"), "认不出的原样显示");
            Assert.True(h.Single(e => e.Kind == EventKind.Verified).NoteText!.StartsWith("Signature check finished: Invalid signature (claims Contoso), risk Flagged; ", StringComparison.Ordinal), h.Single(e => e.Kind == EventKind.Verified).NoteText!);
            var csv = new StringWriter(); CsvExport.Write(csv, h.Where(e => e.Port == 8083));
            Assert.True(!Han(csv.ToString()) && csv.ToString().Contains("Process exited") && csv.ToString().Contains("Low"), csv.ToString());
            foreach (var q in new[] { "进程已退出", "Process exited", "需要管理员权限", "Admin rights needed" }) Assert.True(h.Any(e => e.SearchText.Contains(q)), q);
        });
    }

    [Test("设置：语言写成 zh／en，跟随系统时不写这个字段；不认识的值当作跟随系统，不影响其他设置")]
    public static void Setting()
    {
        using var w = new EngineTests.World();
        Directory.CreateDirectory(w.DataDir);
        string f = Path.Combine(w.DataDir, "settings.json"); var store = new JsonStore<AppSettings>(f);
        foreach (var v in new[] { "zh", "en", null }) { store.Save(new() { Language = v, ScanSeconds = 5 }); Assert.Equal(v, store.Load().Value.Normalize().Language, "存取"); Assert.Equal(v != null, File.ReadAllText(f).Contains("\"Language\""), "字段"); }
        File.WriteAllText(f, "{\"Language\":\"fr\",\"ScanSeconds\":2}");
        var s = store.Load().Value.Normalize();
        Assert.Equal(null, s.Language, "不认识的值"); Assert.Equal(2, s.ScanSeconds, "其他设置");
    }

    [Test("已有的行和告警在切换语言后跟着变，不用重新扫描")]
    public static void LiveText()
    {
        var r = RiskEngine.Evaluate(new(Proto.Tcp, 4444, BindScope.AllInterfaces, true, "a.exe", @"C:\Users\Public\a.exe", new(SignatureState.Unsigned)));
        string zh = r.Label + string.Join("", r.Reasons.Select(x => x.Text));
        In(false, () => { string en = r.Label + string.Join("", r.Reasons.Select(x => x.Text)); Assert.True(!Han(en) && en.Contains("Flagged"), en); });
        Assert.Equal(zh, r.Label + string.Join("", r.Reasons.Select(x => x.Text)), "换回来");
    }
}
