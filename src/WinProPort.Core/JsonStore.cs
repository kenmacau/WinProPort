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

    /// <summary>最近一次保存失败的原因；保存成功后为 null。不为 null 时磁盘上仍是上次成功保存的内容。</summary>
    public string? SaveError { get; private set; }
    /// <summary>只在“由成功变失败”和“由失败变成功”时触发，连续失败不重复。在调用 Save 的线程上触发。</summary>
    public event Action? SaveStateChanged;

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
                if (SaveError != null)
                {
                    DiagLog.Write($"保存 {Path.GetFileName(path)} 已恢复正常");
                    SaveError = null;
                    SaveStateChanged?.Invoke();
                }
                return true;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                bool first = SaveError is null;
                if (SaveError != e.Message) DiagLog.Write($"保存 {Path.GetFileName(path)} 失败：{e.Message}");
                SaveError = e.Message;
                if (first) SaveStateChanged?.Invoke();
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

/// <summary>保存失败时给用户看的说明。界面显示的和现在生效的始终是内存里的值，磁盘上是上次成功保存的值。</summary>
public static class SaveNotice
{
    public static string? Text(bool settingsFailed, bool knownFailed, bool watchFailed = false)
    {
        if (!settingsFailed && !knownFailed) return watchFailed ? L.T("SaveFailed", new Msg("SaveFailedWatch")) : null;
        var what = new Msg(settingsFailed && knownFailed ? "SaveFailedBoth" : settingsFailed ? "SaveFailedSettings" : "SaveFailedKnown");
        return L.T("SaveFailed", watchFailed ? new("SaveFailedAnd", what) : what);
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
