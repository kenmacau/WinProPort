namespace WinProPort.Core;

/// <summary>
/// 托盘提示和通知的文字。Windows 限制标题 63 个字符、提示 127、正文 255，超出部分会被直接切掉，
/// 所以这里先按重要程度安排好：端口号和风险等级始终保留，最先让位的是路径。
/// </summary>
public static class Toast
{
    public const int TitleMax = 63, TipMax = 127, BodyMax = 255;
    /// <summary>路径剩下的位置少于这么多就整行不写。</summary>
    private const int PathMin = 12;

    /// <summary>截掉末尾。不会把一个表情之类的字符切成两半。</summary>
    public static string Cut(string s, int max)
    {
        if (s.Length <= max) return s;
        int n = max - 1;
        if (n > 0 && char.IsHighSurrogate(s[n - 1])) n--;
        return n <= 0 ? "" : s[..n] + "…";
    }

    /// <summary>省略中间，保留盘符和文件名。</summary>
    public static string Shorten(string s, int max)
    {
        if (s.Length <= max) return s;
        int tail = max * 2 / 3, head = max - tail - 1;
        if (head > 0 && char.IsHighSurrogate(s[head - 1])) head--;
        if (tail > 0 && char.IsLowSurrogate(s[^tail])) tail--;
        return s[..head] + "…" + s[^tail..];
    }

    /// <summary>放不下时先缩中间那段（监听范围），再不够就不要它。</summary>
    public static string Title(string port, string scope, string risk)
    {
        int room = TitleMax - port.Length - risk.Length - 6;
        return room >= Math.Min(scope.Length, 6) ? $"{port} · {Cut(scope, room)} · {risk}" : $"{Cut(port, TitleMax - risk.Length - 3)} · {risk}";
    }

    /// <param name="must">程序名或端口清单，必须保留。</param>
    /// <param name="first">原因放在最前面（文件变了、信任失效这类比路径重要）；否则放得下才加在最后。</param>
    public static string Body(string must, string? reason, bool first, Func<string, string> pathLine, string path, int pathMax)
    {
        string text = Cut(must, BodyMax);
        if (first && reason is { Length: > 0 } && BodyMax - text.Length - 1 is > PathMin and var room) text = Cut(reason, room) + "\n" + text;
        int left = Math.Min(pathMax, BodyMax - text.Length - 1 - pathLine("").Length);
        if (left >= Math.Min(path.Length, PathMin)) text += "\n" + pathLine(Shorten(path, left));
        if (!first && reason is { Length: > 0 } && text.Length + reason.Length < 250) text += "\n" + reason;
        return text;
    }

    /// <param name="notice">新增里要留意的个数，和图标变黄用同一个数。</param>
    public static string Tip(int listen, int connections, int isNew, int notice, int high) => Cut(L.T("TrayTip", listen, connections, isNew, notice, high), TipMax);

    private static string Path(string p) => L.T("CopyPath", p);
    private static string PortName(PortRow r) => $"{(r.Proto == Proto.Tcp ? "TCP" : "UDP")} {r.Port}";
    private static string? Why(PortRow r) => r.Risk.Reasons.FirstOrDefault(x => x.Weight >= RiskEngine.LowScore)?.Text;

    /// <summary>窗口画不出来，又没能自动重新启动。</summary>
    public static (string Title, string Body, bool Warning) DrawingBroken() => (L.T("ToastDrawing"), L.T("ToastDrawingText"), true);

    /// <summary>一个新端口。</summary>
    public static (string Title, string Body, bool Warning) New(AlertInfo a)
    {
        var r = a.Main;
        string scope = L.List(a.Rows.Select(x => AddressText.ScopeLabel(x.Scope)).Distinct());
        string svc = r.ServicesText.Length > 0 ? L.T("ToastService", Shorten(L.List(r.ServicesText), 40)) : "";
        return (Title(L.T("ToastNew", r.Proto == Proto.Tcp ? "TCP" : "UDP", r.Port), scope, r.Risk.Label),
            // 英文句子长，原因总是放在最前面，保证读得到
            Body(L.T("ToastProgram", Shorten(r.Process.DisplayName, 48)) + svc, a.Watch is null ? a.Reason ?? Why(r) : string.Join("\n", new[] { Watched(a.Watch), a.Reason ?? Why(r) }.OfType<string>()), a.Why != null || a.Watch != null || !L.Chinese, Path, r.Process.DisplayPath, 110),
            r.Risk.Level >= RiskLevel.Medium);
    }

    /// <param name="list">等级最高的在最前。</param>
    public static (string Title, string Body, bool Warning) Corrected(IReadOnlyList<AlertInfo> list)
    {
        var top = list[0].Main;
        string why = L.T("ToastSigDone", Shorten(list[0].Reason ?? Why(top) ?? "", L.Chinese ? 70 : 110));
        return (list.Count == 1 ? Cut(L.T("ToastCorrected", PortName(top), top.Risk.Label), TitleMax) : L.T("ToastCorrectedMany", list.Count),
            Body(Names(list), why, true, Path, top.Process.DisplayPath, 80), true);
    }

    /// <summary>短时间内太多，合并成一条。</summary>
    /// <param name="list">等级最高的在最前。</param>
    public static (string Title, string Body, bool Warning) Merged(IReadOnlyList<AlertInfo> list)
    {
        var top = list[0].Main;
        return (list.Count == 1 ? Cut(L.T("ToastMergedOne", top.Port, top.Risk.Label), TitleMax) : L.T("ToastMerged", list.Count),
            Body(Names(list), list.FirstOrDefault(a => a.Why != null)?.Reason, true, Path, top.Process.DisplayPath, 80), top.Risk.Level >= RiskLevel.Medium);
    }

    /// <summary>新端口通知里顺带说明它在关注列表里。换过程序的写清楚原来是谁。</summary>
    private static string Watched(WatchChange c) => c.Old is null ? L.T("WatchAlso") : c.Kind == WatchKind.Left ? L.T("WatchAlsoLeft", WatchChange.Shown(c.Old)) : L.T("WatchAlsoWas", Shorten(L.List(Stored.Show(c.Old)), 48));

    /// <summary>关注的端口有变化。</summary>
    /// <param name="last">这个端口变得太频繁，之后一段时间不再单独提醒。</param>
    public static (string Title, string Body, bool Warning) Watch(WatchChange c, bool last) =>
        (Cut(c.Level >= RiskLevel.Medium ? $"{c.Title.Text} · {RiskResult.LabelOf(c.Level)}" : c.Title.Text, TitleMax), Cut(c.Detail.Text + (last ? "\n" + L.T("WatchLast") : ""), BodyMax),
            c.Level >= RiskLevel.Medium || c.Kind is WatchKind.Changed or WatchKind.Added);

    /// <summary>短时间内太多，几个关注的变化合并成一条；也可以和新端口的合并通知放在一起。</summary>
    /// <param name="alerts">等级最高的在最前；可以没有。</param>
    public static (string Title, string Body, bool Warning) Merged(IReadOnlyList<AlertInfo> alerts, IReadOnlyList<WatchChange> watch)
    {
        if (watch.Count == 0) return Merged(alerts);
        var sorted = watch.OrderByDescending(w => w.Level).ThenByDescending(w => w.Handover).ToList();
        string list = L.List(sorted.Take(4).Select(w => w.Short.Text));
        if (watch.Count > 4) list = L.T("ToastNamesMore", list, watch.Count);
        bool warn = sorted.Exists(w => w.Level >= RiskLevel.Medium || w.Kind is WatchKind.Changed or WatchKind.Added);
        if (alerts.Count == 0) return (L.T("WatchMerged", watch.Count), Cut(list, BodyMax), warn);
        var m = Merged(alerts);
        return (m.Title, Cut(Cut(Names(alerts), 120) + "\n" + L.T("WatchMergedLine", list), BodyMax), m.Warning || warn);
    }

    private static string Names(IReadOnlyList<AlertInfo> list)
    {
        string names = L.List(list.Take(4).Select(a => $"{PortName(a.Main)} {Shorten(a.Main.Process.DisplayName, 18)}"));
        return list.Count > 4 ? L.T("ToastNamesMore", names, list.Count) : names;
    }
}
