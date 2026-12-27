using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>中英双语：资源齐全、源码里没有漏翻的文字、语言判断、托盘文字截断、旧数据不变、切换语言不影响判断。</summary>
public static class LanguageTests
{
    private static string Src => Path.GetFullPath(Path.Combine(GoldenTests.Dir(), "..", "..", "..", "src"));
    private static bool Han(string s) => s.Any(c => c is >= '\u3400' and <= '\u9fff' or >= '\u3001' and <= '\u3011' or >= '\uff01' and <= '\uff5e');

    /// <summary>用某种语言跑一段，结束后换回中文：其他测试核对的都是中文。</summary>
    private static void In(bool chinese, Action a) { L.Use(chinese); try { a(); } finally { L.Use(true); } }

    // ---------- 资源 ----------

    [Test("双语资源：键名完全相同，参数一一对应，没有空的；英文里没有中文，中文里都有中文或本来就一样")]
    public static void Keys()
    {
        var (zh, en) = (L.Keys(true).Order().ToList(), L.Keys(false).Order().ToList());
        Assert.Equal("", string.Join(",", zh.Except(en).Concat(en.Except(zh))), "只有一边有的键");
        Assert.True(zh.Count > 400, "键的数量");
        static string Args(string s) => string.Join(",", L.Holes(s).Select(h => h.Arg).Distinct().Order());
        foreach (var k in zh)
        {
            var (z, e) = (L.Get(k, true), L.Get(k, false));
            Assert.True(z.Length > 0 && e.Length > 0, k + " 是空的");
            Assert.Equal(Args(z), Args(e), k + " 的参数");
            Assert.True(!Han(e), $"{k} 的英文里有中文：{e}");
        }
    }

    [Test("句子里的空位：和正则写法的结果完全一样，写错的括号当普通文字；旧中文说明能还原出键名和参数")]
    public static void Holes()
    {
        var reference = new Regex(@"\{(\d)(?::([^{}|]+))?(?:\|([^{}|]*)\|([^{}|]*))?\}");
        var samples = L.Keys(true).SelectMany(k => new[] { L.Get(k, true), L.Get(k, false) })
            .Concat(["", "{", "}", "{}", "{x}", "{0", "0}", "{12}", "{0|a}", "{0||s}", "{0:00}{1}", "a{0}b{0|x|y}c"]).ToList();
        foreach (var s in samples)
            Assert.Equal(string.Join(";", reference.Matches(s).Select(m => $"{m.Index},{m.Length},{m.Groups[1].Value},{m.Groups[2].Value},{m.Groups[3].Value},{m.Groups[4].Value}")),
                string.Join(";", L.Holes(s).Select(h => $"{h.Start},{h.End - h.Start},{h.Arg},{h.Pattern},{h.One},{h.Many}")), "空位：" + s);

        int n = 0;
        foreach (var k in L.Keys(true).Where(k => k.StartsWith("Note", StringComparison.Ordinal) && k != "NoteJoin"))
        {
            var args = L.Holes(L.Get(k, true)).Select(h => h.Arg).Distinct().Order().Select(i => (object?)$"参数（{i}）x").ToArray();
            if (args.Length == 0) continue;
            string text = new Msg(k, args).Zh;
            Assert.Equal(text, Stored.Parse(text)?.Zh, k + " 还原后再写成中文");
            Assert.Equal(new Msg(k, args).In(false), Stored.Parse(text)!.In(false), k + " 的英文");
            n++;
        }
        Assert.True(n >= 8, "带参数的说明数量：" + n);
    }

    [Test("双语资源：代码和界面里用到的键都存在，资源里也没有没人用的键")]
    public static void KeysUsed()
    {
        string all = string.Join("\n", Sources("*.cs").Concat(Sources("*.xaml")).Select(f => Regex.Replace(File.ReadAllText(f), @"^\s*//.*$", "", RegexOptions.Multiline)));
        foreach (Match m in Regex.Matches(all, """(?:\bL\.T\(|new Msg\(|\bMsg\w* \w+ = new\(|\{l:T )"?(\w+)"?[,)}]"""))
            if (m.Value.Contains('"') || m.Value.StartsWith("{l:T")) Assert.True(L.Has(m.Groups[1].Value), "没有这个键：" + m.Value);
        var unused = L.Keys(false).Where(k => !Regex.IsMatch(all, $"\\b{k}\\b")).Order().ToList();
        // 这些由代码按枚举名或编号拼出来
        unused.RemoveAll(k => Regex.IsMatch(k, @"^(Port|State|Sig|Scope|Risk|Kill)\w+$"));
        Assert.Equal("", string.Join(",", unused), "没人用的键");
    }

    // ---------- 防漏翻扫描 ----------

    private static IEnumerable<string> Sources(string pattern) =>
        Directory.EnumerateFiles(Src, pattern, SearchOption.AllDirectories).Where(f => !f.Contains(@"\obj\") && !f.Contains(@"\bin\"));

    /// <summary>去掉注释，列出每个字符串（连同所在的整行）。</summary>
    internal static List<(string File, int Line, string Text, string Code)> Leftovers(string file, string text)
    {
        var found = new List<(string, int, string, string)>();
        void Add(int at, string s)
        {
            int from = text.LastIndexOf('\n', Math.Max(0, at - 1)) + 1, to = text.IndexOf('\n', at);
            string code = text[from..(to < 0 ? text.Length : to)].Trim();
            if (Han(s) && !Allowed(s, code)) found.Add((Path.GetFileName(file), text[..at].Count(c => c == '\n') + 1, s, code));
        }
        if (file.EndsWith(".xaml", StringComparison.Ordinal))
        {
            text = Regex.Replace(text, "<!--.*?-->", m => new string('\n', m.Value.Count(c => c == '\n')), RegexOptions.Singleline);
            foreach (Match m in Regex.Matches(text, "\"([^\"]*)\"|>([^<]+)<")) Add(m.Index, m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value);
            return found;
        }
        // 依次认：注释、原始字符串、逐字字符串、普通字符串、字符
        foreach (Match m in Regex.Matches(text, "//[^\n]*|/\\*.*?\\*/|\\$*\"\"\"(?<s>.*?)\"\"\"|(?:\\$@|@\\$|@)\"(?<s>(?:[^\"]|\"\")*)\"|\\$?\"(?<s>(?:[^\"\\\\\n]|\\\\.)*)\"|'(?<s>(?:[^'\\\\\n]|\\\\.)+)'", RegexOptions.Singleline))
            if (m.Groups["s"].Success) Add(m.Index, Regex.Unescape(Regex.Replace(m.Groups["s"].Value, @"\\(?![nrtu\\""'])", @"\\")));
        return found;
    }

    /// <summary>允许留在代码里的中文只有四种：诊断日志和程序员看的异常、连接符、路径匹配、写进文件的固定文字（必须有英文写法）。</summary>
    private static bool Allowed(string s, string code)
    {
        if (Regex.IsMatch(code, @"DiagLog\.Write\(|log\?\.Invoke\(|throw new \w+Exception\(")) return true;
        if (s is "、" or "；" or @"\下载\") return true;
        if (s == "中文" && code.Contains("x:Name=\"LangZh\"")) return true; // 选语言的按钮，两种界面都写中文，方便找回
        return !Han(Stored.In(Regex.Replace(s, @"\{[^{}]*\}", "1"), false));
    }

    [Test("防漏翻：源码和界面文件里没有资源以外的中文；故意放进去的都能抓到")]
    public static void NoLeftovers()
    {
        // 先确认扫描真的有用
        foreach (var bad in new[] { "x = \"漏翻的提示\";", "x = $\"还有 {n} 个\";", "x = @\"C:\\漏翻\";", "x = \"\"\"漏翻\"\"\";", "a(); // 注释\nx = \"漏翻\"; // 说明", "c = '漏';", "x = \"（\" + y;" })
            Assert.Equal(1, Leftovers("a.cs", bad).Count, "应该抓到：" + bad);
        foreach (var bad in new[] { "<TextBlock Text=\"漏翻\" />", "<Run>漏翻</Run>", "<!-- 说明 --><Button ToolTip=\"漏翻\" />" }) Assert.Equal(1, Leftovers("a.xaml", bad).Count, "应该抓到：" + bad);
        foreach (var ok in new[] { "// 注释\n/* 注释 \"注释\" */ x = \"OK\";", "DiagLog.Write(\"日志\");", "const string A = \"程序文件和上次不同\";", "x = \"http://a\"; // \"注释\"" }) Assert.Equal(0, Leftovers("a.cs", ok).Count, "不该报：" + ok);

        var left = Sources("*.cs").Concat(Sources("*.xaml")).SelectMany(f => Leftovers(f, File.ReadAllText(f))).Select(x => $"{x.File}:{x.Line} {x.Text}").ToList();
        Assert.Equal("", string.Join("\n", left), "资源以外的中文");
    }

    // ---------- 用哪种语言 ----------

    [Test("跟随系统：任何中文系统都用中文，包括繁体地区；其他语言用英文；设置里选了就按设置")]
    public static void Rule()
    {
        foreach (var c in new[] { "zh", "zh-CN", "zh-Hans", "zh-Hans-CN", "zh-HK", "zh-TW", "zh-MO", "zh-Hant", "zh-Hant-TW", "zh-Hans-HK", "zh-SG", "ZH-cn", "zh_TW" })
        {
            Assert.True(LanguageRule.UseChinese(null, c), c);
            Assert.True(!LanguageRule.UseChinese("en", c), c + " 选了 English");
        }
        foreach (var c in new[] { "en", "en-US", "en-GB", "ja-JP", "ko-KR", "de-DE", "fr", "", null, "z", "zha", "zhx-CN", "yue-HK" })
        {
            Assert.True(!LanguageRule.UseChinese(null, c), c ?? "空");
            Assert.True(LanguageRule.UseChinese("zh", c), (c ?? "空") + " 选了中文");
        }
        foreach (var bad in new[] { "", "ZH", "zh-CN", "fr", "垃圾" }) Assert.Equal(null, LanguageRule.Normalize(bad), bad);
    }

    // ---------- 托盘文字 ----------

    private static bool Whole(string s) { for (int i = 0; i < s.Length; i++) if (char.IsSurrogate(s[i]) && !(char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[++i]))) return false; return true; }

    [Test("截断：长度不超，不把表情切成两半")]
    public static void CutWhole()
    {
        string s = "ab😀😀中文😀😀c😀😀.exe";
        for (int n = 1; n <= s.Length + 1; n++)
        {
            Assert.True(Toast.Cut(s, n).Length <= n && Whole(Toast.Cut(s, n)), $"Cut {n}：{Toast.Cut(s, n)}");
            if (n >= 3) Assert.True(Toast.Shorten(s, n).Length <= n && Whole(Toast.Shorten(s, n)), $"Shorten {n}：{Toast.Shorten(s, n)}");
        }
        Assert.Equal(s, Toast.Cut(s, s.Length), "放得下就不动");
    }

    [Test("通知和托盘提示：两种语言都不超过 63／127／255 个字符，端口号和风险等级始终保留")]
    public static void Limits()
    {
        var names = new[] { "a.exe", new string('n', 200) + ".exe", string.Concat(Enumerable.Repeat("😀", 120)) + ".exe", "" };
        var paths = new[] { @"C:\a\a.exe", @"C:\" + new string('长', 300) + @"\a.exe", @"C:\" + string.Concat(Enumerable.Repeat("😀", 150)) };
        var whys = new Msg?[] { null, new("NoteTrustUnreadable"), new("NoteWiderThanTrust", new Msg("ScopeAll")), Msg.Raw(new string('因', 400)) };
        foreach (bool zh in new[] { true, false }) In(zh, () =>
        {
            int n = 0;
            foreach (var name in names) foreach (var path in paths) foreach (var why in whys) foreach (var level in Enum.GetValues<RiskLevel>()) foreach (bool pending in new[] { false, true })
            {
                AlertInfo A(ushort port, BindScope scope) => new(
                    [.. Enum.GetValues<BindScope>().Prepend(scope).Distinct().Select(s => Row(port, s, name, path, level, pending))], DateTime.UtcNow, AlertDecision.Popup, [], why);
                var one = A(65535, BindScope.AllInterfaces);
                string label = one.Main.Risk.Label;
                foreach (var (title, body, _) in new[] { Toast.New(one), Toast.Corrected([one]), Toast.Merged([one]) }) { Check(title, body); Assert.True(title.Contains("65535") && title.Contains(label), $"标题丢了端口或等级：{title}"); }
                var many = Enumerable.Range(0, 7).Select(i => A((ushort)(65000 + i), BindScope.Loopback)).ToList();
                foreach (var (title, body, _) in new[] { Toast.Corrected(many), Toast.Merged(many) }) { Check(title, body); for (int i = 0; i < 4; i++) Assert.True(body.Contains($"{65000 + i}"), "正文丢了端口：" + body); }
                n++;
            }
            Assert.True(n == 4 * 3 * 4 * 8, "组合数");
            string tip = Toast.Tip(99999, 99999, 99999, 99999, 99999);
            Assert.True(tip.Length <= 127 && Regex.Matches(tip, "99,?999").Count == 5, "托盘提示：" + tip);
        });
        static void Check(string title, string body)
        {
            Assert.True(title.Length <= 63 && Whole(title), $"标题 {title.Length}：{title}");
            Assert.True(body.Length <= 255 && Whole(body), $"正文 {body.Length}：{body}");
        }
    }

    private static PortRow Row(ushort port, BindScope scope, string name, string path, RiskLevel level, bool pending)
    {
        var p = new ProcInfo { Id = new(7, 1), Name = name, Path = path, PathNote = "", ParentText = "无", Signature = new(SignatureState.Unsigned) };
        return new(new(new(Proto.Tcp, false, 0, 0, port, 0, 0, 0, 7), 1, true), TcpState.Listen, "0.0.0.0", "", scope, p, p.Signature, new string('服', 80), default, default,
            new(level, 90, [new(new Msg("NoteWider", AddressText.ScopeMsg(scope), AddressText.ScopeMsg(scope)), 90)], pending), true, false, false);
    }
}
