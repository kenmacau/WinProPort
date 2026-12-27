using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinProPort.Core;

public enum EventKind { Opened, Closed, MonitorStarted, MonitorStopped, Notice, Action, Verified }

public sealed record HistoryEvent
{
    public DateTime TimeUtc { get; init; }
    public EventKind Kind { get; init; }
    public Proto? Proto { get; init; }
    public string? Address { get; init; }
    public ushort? Port { get; init; }
    public string? Name { get; init; }
    public uint? Pid { get; init; }
    public string? Path { get; init; }
    public string? Publisher { get; init; }
    public string? Services { get; init; }
    public RiskLevel? Risk { get; init; }
    public string? Note { get; init; }
    public bool Alerted { get; init; }
    /// <summary>记录时签名还没查完；最终结果见随后的“核实”记录。</summary>
    public bool? Checking { get; init; }
    /// <summary>打开（或核实）时还没标为已知，也没有被信任。旧记录没有这个字段；v1.0.0 会忽略它。</summary>
    public bool? New { get; init; }

    /// <summary>Note 的可翻译写法，一句一项。Note 本身始终写中文：v1.0.0 只认它，多出来的这个字段会被忽略。</summary>
    public IReadOnlyList<Msg>? Codes { get; init; }

    /// <summary>生成中文 Note 和对应的 Codes。</summary>
    public HistoryEvent With(IReadOnlyList<Msg> notes) => notes.Count == 0 ? this : this with { Note = string.Join("；", notes.Select(n => n.Zh)), Codes = notes };

    // 下面几个按当前语言显示。中文界面原样用文件里的文字；英文界面优先用 Codes，旧记录没有就按固定句式对照翻译，认不出的原样显示
    [JsonIgnore] public string? NoteText => NoteIn(L.Chinese);
    [JsonIgnore] public string? NameText => Name is null ? null : Stored.Show(Name);
    [JsonIgnore] public string? PathText => Path is null ? null : Stored.Show(Path);
    [JsonIgnore] public string? PublisherText => Publisher is null ? null : Stored.Show(Publisher);
    [JsonIgnore] public string? ServicesText => Services is null ? null : L.List(Services);
    private string? NoteIn(bool chinese) =>
        Note is null || chinese ? Note : Codes is { Count: > 0 } c && c.All(m => m.Known) ? string.Join(L.Get("NoteJoin", false), c.Select(m => m.In(false))) : Stored.NoteIn(Note, false);

    /// <summary>中英文写法都放进去，用哪种语言搜都能找到。</summary>
    [JsonIgnore] public string SearchText => $"{Name}\n{Stored.In(Name, false)}\n{Path}\n{Stored.In(Path, false)}\n{Address}\n{Pid}\n{Publisher}\n{Stored.In(Publisher, false)}\n{Services}\n{Note}\n{NoteIn(false)}";

    [JsonIgnore] public string? RiskLabel => Checking == true ? RiskResult.LabelOf(Risk ?? RiskLevel.Normal, true) : Risk is { } r ? RiskResult.LabelOf(r) : null;

    [JsonIgnore] public string KindLabel => L.T(Kind switch
    {
        EventKind.Opened => "KindOpened", EventKind.Closed => "KindClosed", EventKind.MonitorStarted => "KindStarted",
        EventKind.MonitorStopped => "KindStopped", EventKind.Action => "KindAction", EventKind.Verified => "KindVerified", _ => "KindNotice",
    });
}

/// <summary>事件历史，每行一个 JSON。超过条数或大小上限时丢弃最旧的四分之一。坏行跳过，不影响其他记录。</summary>
public sealed class HistoryStore(string file, int maxEvents = 100000, long maxBytes = 40L << 20)
{
    private static readonly JsonSerializerOptions Json = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };
    private readonly Lock _gate = new();
    private int _count = -1;

    public void Append(IReadOnlyCollection<HistoryEvent> events)
    {
        if (events.Count == 0) return;
        lock (_gate)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                if (_count < 0) _count = File.Exists(file) ? CountLinesAndSeal() : 0;
                var sb = new StringBuilder();
                foreach (var e in events) sb.Append(JsonSerializer.Serialize(e, Json)).Append('\n');
                File.AppendAllText(file, sb.ToString());
                _count += events.Count;
                if (_count > maxEvents || new FileInfo(file).Length > maxBytes) Trim();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { DiagLog.Write("写历史失败：" + e.Message); }
        }
    }

    // 上次可能在写到一半时断电：补一个换行，避免新记录粘在坏行后面
    private int CountLinesAndSeal()
    {
        int n = 0, last = '\n';
        using (var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 16))
            for (int b; (b = fs.ReadByte()) >= 0; last = b) if (b == '\n') n++;
        if (last != '\n') { File.AppendAllText(file, "\n"); n++; }
        return n;
    }

    private void Trim()
    {
        int keep = Math.Min(_count * 3 / 4, maxEvents * 3 / 4);
        string tmp = file + ".tmp";
        File.WriteAllLines(tmp, File.ReadLines(file).Skip(_count - keep)); // 流式复制，不把整个文件读进内存
        File.Move(tmp, file, true);
        _count = keep;
    }

    private const string TimePrefix = "{\"TimeUtc\":\"", SortableSecond = "yyyy-MM-ddTHH:mm:ss";

    /// <summary>只读文件末尾，取最近的若干条。</summary>
    public List<HistoryEvent> ReadLatest(int count)
    {
        lock (_gate)
        {
            try
            {
                if (!File.Exists(file)) return [];
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                fs.Seek(-Math.Min(fs.Length, count * 1024L), SeekOrigin.End);
                using var reader = new StreamReader(fs);
                var list = new List<HistoryEvent>();
                while (reader.ReadLine() is { } line)
                    try { if (JsonSerializer.Deserialize<HistoryEvent>(line, Json) is { } e) list.Add(e); }
                    catch (JsonException) { } // 第一行多半是半截
                return list.Count > count ? list[^count..] : list;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { DiagLog.Write("读历史失败：" + e.Message); return []; }
        }
    }

    public List<HistoryEvent> Read(DateTime? fromUtc = null, DateTime? toUtc = null)
    {
        var list = new List<HistoryEvent>();
        // 每行以 {"TimeUtc":"ISO 时间" 开头，先按文字比较到秒级，不在范围内的行不必解析
        string? lo = fromUtc?.ToString(SortableSecond), hi = toUtc?.ToString(SortableSecond);
        lock (_gate)
        {
            if (!File.Exists(file)) return list;
            try
            {
                foreach (var line in File.ReadLines(file))
                {
                    if (line.Length < 2) continue;
                    if (line.Length > 32 && line.StartsWith(TimePrefix, StringComparison.Ordinal))
                    {
                        var t = line.AsSpan(TimePrefix.Length, 19);
                        if ((lo != null && t.CompareTo(lo, StringComparison.Ordinal) < 0) || (hi != null && t.CompareTo(hi, StringComparison.Ordinal) > 0)) continue;
                    }
                    HistoryEvent? e;
                    try { e = JsonSerializer.Deserialize<HistoryEvent>(line, Json); }
                    catch (JsonException) { continue; }
                    if (e is null || e.TimeUtc < fromUtc || e.TimeUtc >= toUtc) continue;
                    list.Add(e);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { DiagLog.Write("读历史失败：" + e.Message); }
        }
        return list;
    }
}

public static class CsvExport
{
    public static void Write(TextWriter w, IEnumerable<HistoryEvent> events)
    {
        w.WriteLine(L.T("CsvHeader"));
        foreach (var e in events)
            w.WriteLine(string.Join(',', new[]
            {
                e.TimeUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"), e.KindLabel, e.Proto?.ToString().ToUpperInvariant(), e.Address,
                e.Port?.ToString(), e.NameText, e.Pid?.ToString(), e.PathText, e.PublisherText, e.ServicesText, e.RiskLabel, e.NoteText,
            }.Select(Field)));
    }

    /// <summary>转义分隔符；对会被 Excel 当公式执行的开头字符加单引号（程序名可由第三方控制）。</summary>
    public static string Field(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        if (s[0] is '=' or '+' or '-' or '@' or '\t' or '\r') s = "'" + s;
        return s.AsSpan().IndexOfAny(",\"\r\n") >= 0 ? $"\"{s.Replace("\"", "\"\"")}\"" : s;
    }
}
