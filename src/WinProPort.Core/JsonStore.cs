using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinProPort.Core;

public enum LoadOutcome { Fresh, Loaded, RecoveredFromBackup, ResetToDefault }

/// <summary>
/// JSON 文件的安全读写：先写临时文件再原子替换，并保留上一份为 .bak。
/// 主文件损坏时依次尝试备份、默认值；损坏文件改名保留，便于排查。
/// </summary>
public sealed class JsonStore<T>(string path) where T : class, new()
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull, Converters = { new JsonStringEnumConverter() },
    };

    private readonly Lock _gate = new();
    public string FilePath => path;
    private string Backup => path + ".bak";

    public (T Value, LoadOutcome Outcome) Load()
    {
        lock (_gate)
        {
            bool existed = File.Exists(path) || File.Exists(Backup);
            if (!existed) return (new T(), LoadOutcome.Fresh);
            if (TryRead(path) is { } main) return (main, LoadOutcome.Loaded);
            Quarantine();
            if (TryRead(Backup) is { } bak) return (bak, LoadOutcome.RecoveredFromBackup);
            return (new T(), LoadOutcome.ResetToDefault);
        }
    }

    public bool Save(T value)
    {
        lock (_gate)
        {
            string tmp = path + ".tmp";
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    JsonSerializer.Serialize(fs, value, Options);
                    fs.Flush(true);
                }
                if (File.Exists(path)) File.Replace(tmp, path, Backup, true);
                else File.Move(tmp, path);
                return true;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                DiagLog.Write($"保存 {Path.GetFileName(path)} 失败：{e.Message}");
                return false;
            }
        }
    }

    private static T? TryRead(string file)
    {
        try
        {
            using var fs = File.OpenRead(file);
            return JsonSerializer.Deserialize<T>(fs, Options);
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException) { return null; }
    }

    private void Quarantine()
    {
        try { if (File.Exists(path)) File.Move(path, path + ".corrupt", true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}

/// <summary>诊断日志，约 1 MB 封顶（保留一份旧文件）。</summary>
public static class DiagLog
{
    private static readonly Lock Gate = new();
    private static string? _file;

    public static void Init(string dir)
    {
        try { Directory.CreateDirectory(dir); _file = Path.Combine(dir, "app.log"); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    public static void Write(string text)
    {
        if (_file is not { } file) return;
        lock (Gate)
        {
            try
            {
                var f = new FileInfo(file);
                if (f.Exists && f.Length > 1 << 20) File.Move(file, file + ".old", true);
                File.AppendAllText(file, $"{DateTime.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} {text}{Environment.NewLine}");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
    }
}
