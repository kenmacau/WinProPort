using System.Collections.Concurrent;
using System.Globalization;
using System.Resources;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WinProPort.Core;

/// <summary>
/// 界面文字。只有中文和英文两种，整张表一次读进内存，切换语言只是换一张表。
/// 英文在主程序集里；中文在 zh-Hans 文件夹里，缺了就只能显示英文。
/// </summary>
public static class L
{
    private static readonly ConcurrentDictionary<bool, Dictionary<string, string>?> Tables = new();

    public static bool Chinese { get; private set; }
    /// <summary>有没有中文资源。没有时不管怎么选都是英文。</summary>
    public static bool HasChinese => Table(true) != null;
    /// <summary>日期、小数按哪种习惯写。系统本来就是同一种语言时沿用系统的地区设置。</summary>
    public static CultureInfo Culture { get; private set; } = Pick(false);

    public static void Use(bool chinese)
    {
        Chinese = chinese && HasChinese;
        Culture = Pick(Chinese);
    }

    private static CultureInfo Pick(bool chinese)
    {
        var system = CultureInfo.CurrentCulture;
        return LanguageRule.IsChinese(system.Name) == chinese && (chinese || system.TwoLetterISOLanguageName == "en") ? system : CultureInfo.GetCultureInfo(chinese ? "zh-CN" : "en-US");
    }

    private static Dictionary<string, string>? Table(bool chinese) => Tables.GetOrAdd(chinese, static zh =>
    {
        var rm = new ResourceManager("WinProPort.Core.Strings.Text", typeof(L).Assembly);
        try
        {
            using var set = rm.GetResourceSet(zh ? CultureInfo.GetCultureInfo("zh-Hans") : CultureInfo.InvariantCulture, true, false);
            return set?.Cast<System.Collections.DictionaryEntry>().ToDictionary(e => (string)e.Key, e => (string)e.Value!);
        }
        catch (Exception e) when (e is MissingManifestResourceException or IOException or BadImageFormatException) { return null; }
    });

    public static bool Has(string key) => Table(false)!.ContainsKey(key);
    internal static IEnumerable<string> Keys(bool chinese) => Table(chinese)!.Keys;

    /// <summary>当前语言的文字。</summary>
    public static string T(string key) => Get(key, Chinese);
    public static string T(string key, params object?[] args) => Format(key, args, Chinese);

    internal static string Get(string key, bool chinese) =>
        chinese && Table(true) is { } zh && zh.TryGetValue(key, out var s) ? s : Table(false)!.GetValueOrDefault(key, key);

    /// <summary>用当前语言的顿号或逗号连接。</summary>
    public static string List(IEnumerable<string> items) => string.Join(T("ListComma"), items);
    /// <summary>服务名等在中文环境下用顿号连好的文字，英文界面换成逗号。</summary>
    public static string List(string joined) => Chinese ? joined : joined.Replace("、", ", ");

    /// <summary>句子里的一个空位：第几个参数、数字格式、单数和复数的写法。</summary>
    internal readonly record struct Hole(int Start, int End, int Arg, string? Pattern, string? One, string? Many);

    /// <summary>找出 {0}、{0:00}、{0|port|ports}。自己解析，不用正则：常驻托盘时少占内存。</summary>
    internal static List<Hole> Holes(string text)
    {
        var holes = new List<Hole>();
        for (int at = 0, end; (at = text.IndexOf('{', at)) >= 0 && (end = text.IndexOf('}', at)) > 0; at = end + 1)
        {
            string body = text[(at + 1)..end];
            if (body.Length == 0 || !char.IsAsciiDigit(body[0])) continue;
            var parts = body[1..].Split('|');
            if (parts.Length is not (1 or 3) || (parts[0].Length > 0 && parts[0][0] != ':')) continue;
            holes.Add(new(at, end + 1, body[0] - '0', parts[0].Length > 1 ? parts[0][1..] : null, parts.ElementAtOrDefault(1), parts.ElementAtOrDefault(2)));
        }
        return holes;
    }

    /// <summary>{0} 填参数；{0:00} 带格式；{0|port|ports} 按数量选单数或复数。</summary>
    internal static string Format(string key, object?[] args, bool chinese)
    {
        string text = Get(key, chinese);
        if (args.Length == 0) return text;
        var culture = chinese == Chinese ? Culture : Pick(chinese);
        var sb = new StringBuilder();
        int at = 0;
        foreach (var h in Holes(text))
        {
            var a = args.ElementAtOrDefault(h.Arg);
            sb.Append(text, at, h.Start - at).Append(
                h.One != null ? Convert.ToString(a, CultureInfo.InvariantCulture) == "1" ? h.One : h.Many
                : a is Msg n ? n.In(chinese)
                : a is IFormattable f ? f.ToString(h.Pattern, culture)
                : a?.ToString());
            at = h.End;
        }
        return sb.Append(text, at, text.Length - at).ToString();
    }
}

/// <summary>用哪种语言。纯函数，方便测试。</summary>
public static class LanguageRule
{
    public const string Chinese = "zh", English = "en";

    /// <summary>任何中文都算，包括繁体地区（zh-HK、zh-TW、zh-MO、zh-Hant）：看得懂简体总比英文好。</summary>
    public static bool IsChinese(string? culture) =>
        culture is { Length: >= 2 } && culture.StartsWith("zh", StringComparison.OrdinalIgnoreCase) && (culture.Length == 2 || culture[2] is '-' or '_');

    /// <param name="setting">设置里存的值；空或不认识的值都当作“跟随系统”。</param>
    /// <param name="systemUi">Windows 的显示语言（不是地区格式）。</param>
    public static bool UseChinese(string? setting, string? systemUi) => Normalize(setting) switch { Chinese => true, English => false, _ => IsChinese(systemUi) };

    public static string? Normalize(string? setting) => setting is Chinese or English ? setting : null;
}

/// <summary>
/// 还没定语言的一句话：键名加参数，显示时才按当前语言写出来，所以切换语言后已有的行、告警都能跟着变。
/// 键名为空表示把各个参数原样连起来。
/// </summary>
[JsonConverter(typeof(MsgJson))]
public sealed class Msg(string key, params object?[] args)
{
    public string Key => key;
    public IReadOnlyList<object?> Args => args;
    public string Text => In(L.Chinese);
    /// <summary>中文写法。历史文件里始终用它，这样 v1.0.0 也读得懂。</summary>
    public string Zh => In(true);
    public string In(bool chinese) => key.Length > 0 ? L.Format(key, args, chinese) : string.Concat(args.Select(a => a is Msg m ? m.In(chinese) : a?.ToString()));
    public override string ToString() => Text;

    /// <summary>不翻译的文字：路径、程序名、系统给出的错误等。</summary>
    public static Msg Raw(string text) => new("", text);
    public static Msg Join(params Msg?[] parts) => new("", [.. parts]);

    /// <summary>里面用到的键名这个版本都认识吗（以后的版本可能会写进新的键名）。</summary>
    internal bool Known => (key.Length == 0 || L.Has(key)) && args.OfType<Msg>().All(m => m.Known);
}

/// <summary>写成 ["键名","参数",["嵌套的键名"]]。</summary>
internal sealed class MsgJson : JsonConverter<Msg>
{
    public override Msg Read(ref Utf8JsonReader r, Type type, JsonSerializerOptions o)
    {
        if (r.TokenType != JsonTokenType.StartArray || !r.Read() || r.TokenType != JsonTokenType.String) throw new JsonException();
        string key = r.GetString()!;
        var args = new List<object?>();
        while (r.Read() && r.TokenType != JsonTokenType.EndArray)
            args.Add(r.TokenType == JsonTokenType.String ? r.GetString() : Read(ref r, type, o));
        return new(key, [.. args]);
    }

    public override void Write(Utf8JsonWriter w, Msg m, JsonSerializerOptions o)
    {
        w.WriteStartArray();
        w.WriteStringValue(m.Key);
        foreach (var a in m.Args)
            if (a is Msg n) Write(w, n, o);
            else w.WriteStringValue(Convert.ToString(a, CultureInfo.InvariantCulture));
        w.WriteEndArray();
    }
}

/// <summary>
/// 内部和文件里固定使用的中文文字（进程占位名、路径说明、签名标签、旧版历史说明）→ 当前语言。
/// 这些中文是存储内容：known.json 和信任规则靠它们比对，永不翻译、永不改写，只在显示时换一种写法。
/// </summary>
public static class Stored
{
    // 括号里的顺序也是匹配顺序：先整句，后带参数的
    private static readonly string[] Keys =
    [
        "NeedAdmin", "NotApplicable", "SigValid", "SigPending", "SigUnsigned", "SigInvalid", "SigInvalidClaims", "SigFileMissing",
        "RiskHigh", "RiskMedium", "RiskLow", "RiskNormal", "RiskProvisional", "ScopeLoopback", "ScopeAll", "ScopeSpecific",
        "PathPid0", "PathKernel", "PathExited", "NamePid0", "NameExited", "NameIdle", "KernelPublisher",
        "ParentNone", "ParentUnknown", "ParentUnknownExited", "ParentSystem", "ParentExited", "ParentRunning",
        "SigBadDigest", "SigExpired", "SigUntrusted", "SigRevoked", "SigDistrust", "SigError",
        "KillNotFound", "KillMismatch", "KillProtected", "KillDenied", "KillCancelled", "KillFailed",
    ];
    /// <summary>带参数的句子：Texts 是空位之间的固定文字，Args 是各个空位对应第几个参数。</summary>
    private sealed record Pattern(string Key, string[] Texts, int[] Args)
    {
        /// <summary>整句对得上时取出各个参数（至少一个字）；前面的参数尽量取长。</summary>
        public string[]? Match(string text)
        {
            if (!text.StartsWith(Texts[0], StringComparison.Ordinal)) return null;
            var found = new string[Args.Length];
            return Fill(text, Texts[0].Length, 0, found) ? found : null;
        }

        private bool Fill(string text, int from, int i, string[] found)
        {
            string next = Texts[i + 1];
            bool last = i == Args.Length - 1;
            for (int at = text.Length - next.Length; at > from; at--)
            {
                if (string.CompareOrdinal(text, at, next, 0, next.Length) == 0 && (last || Fill(text, at + next.Length, i + 1, found)))
                {
                    found[Args[i]] = text[from..at];
                    return true;
                }
                if (last) break; // 最后一段必须正好在句尾
            }
            return false;
        }
    }

    private static readonly Lazy<(Dictionary<string, string> Whole, List<Pattern> Patterns)> Map = new(() =>
    {
        var whole = new Dictionary<string, string>();
        var patterns = new List<Pattern>();
        foreach (var key in Keys.Concat(L.Keys(true).Where(k => k.StartsWith("Note", StringComparison.Ordinal) && k != "NoteJoin").Order()))
        {
            string zh = L.Get(key, true);
            var holes = L.Holes(zh);
            if (holes.Count == 0) { whole.TryAdd(zh, key); continue; }
            patterns.Add(new(key, [.. holes.Select((h, i) => zh[(i == 0 ? 0 : holes[i - 1].End)..h.Start]), zh[holes[^1].End..]], [.. holes.Select(h => h.Arg)]));
        }
        return (whole, patterns);
    });
    private static readonly ConcurrentDictionary<string, string> Cache = new();

    /// <summary>按当前语言显示；中文界面原样返回，不认识的也原样返回。</summary>
    public static string Show(string? text) => In(text, L.Chinese);

    public static string In(string? text, bool chinese)
    {
        if (chinese || !L.HasChinese || string.IsNullOrEmpty(text)) return text ?? "";
        if (Cache.TryGetValue(text, out var known)) return known;
        if (Cache.Count > 5000) Cache.Clear();
        return Cache[text] = Parse(text) is { } m ? m.In(false) : text;
    }

    /// <summary>同上，但先不定语言，显示时才翻译。</summary>
    public static Msg Msg(string text) => (L.HasChinese ? Parse(text) : null) ?? Core.Msg.Raw(text);

    /// <summary>旧版历史的说明：几句话用“；”连在一起，有的句子自己也带“；”，所以每次先试最长的一段。</summary>
    internal static string NoteIn(string note, bool chinese)
    {
        if (chinese || !L.HasChinese) return note;
        var parts = note.Split('；');
        var done = new List<string>();
        for (int i = 0, n; i < parts.Length; i += Math.Max(n, 1))
        {
            Core.Msg? m = null;
            for (n = parts.Length - i; n > 0; n--)
                if ((m = Parse(string.Join('；', parts, i, n))) != null) break;
            done.Add(m?.In(false) ?? parts[i]);
        }
        return string.Join(L.Get("NoteJoin", false), done);
    }

    internal static Core.Msg? Parse(string text)
    {
        if (Map.Value.Whole.TryGetValue(text, out var key)) return new(key);
        foreach (var p in Map.Value.Patterns)
            if (p.Match(text) is { } found && !found.Any(a => a.Contains('；'))) // 参数里有分号说明跨了句
                return new(p.Key, [.. found.Select(a => (object?)(Parse(a) ?? Core.Msg.Raw(a)))]);
        return null;
    }
}
