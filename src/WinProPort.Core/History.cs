using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinProPort.Core;

public enum EventKind { Opened, Closed, MonitorStarted, MonitorStopped, Notice, Action }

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

    [JsonIgnore] public string KindLabel => Kind switch
    {
        EventKind.Opened => "打开", EventKind.Closed => "关闭", EventKind.MonitorStarted => "监控开始",
        EventKind.MonitorStopped => "监控停止", EventKind.Action => "操作", _ => "提示",
    };
}

/// <summary>事件历史，每行一个 JSON。超过条数或大小上限时丢弃最旧的四分之一。坏行跳过，不影响其他记录。</summary>
public sealed class HistoryStore(string file, int maxEvents = 20000, long maxBytes = 12L << 20)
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
        var lines = File.ReadAllLines(file);
        int keep = Math.Min(lines.Length * 3 / 4, maxEvents * 3 / 4);
        string tmp = file + ".tmp";
        File.WriteAllLines(tmp, lines[^keep..]);
        File.Move(tmp, file, true);
        _count = keep;
    }

    public List<HistoryEvent> Read(DateTime? fromUtc = null, DateTime? toUtc = null)
    {
        var list = new List<HistoryEvent>();
        lock (_gate)
        {
            if (!File.Exists(file)) return list;
            try
            {
                foreach (var line in File.ReadLines(file))
                {
                    if (line.Length < 2) continue;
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
        w.WriteLine("时间,事件,协议,本地地址,端口,程序,PID,路径,发布者,服务,风险,说明");
        foreach (var e in events)
            w.WriteLine(string.Join(',', new[]
            {
                e.TimeUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"), e.KindLabel, e.Proto?.ToString().ToUpperInvariant(), e.Address,
                e.Port?.ToString(), e.Name, e.Pid?.ToString(), e.Path, e.Publisher, e.Services, e.Risk is { } r ? RiskResult.LabelOf(r) : null, e.Note,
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
