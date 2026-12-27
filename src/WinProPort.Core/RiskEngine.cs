namespace WinProPort.Core;

/// <summary>判断风险所需的全部事实。纯数据，便于单元测试。</summary>
public sealed record RiskFacts(
    Proto Proto, ushort Port, BindScope Scope, bool IsListener, string Name, string? Path,
    SignatureInfo Signature, bool IsKernel = false, bool IsExited = false, string? FileNote = null);

/// <summary>
/// 规则打分：每条规则给出一句人话原因。只说“可疑/留意”，从不断言是病毒。
/// 分数：≥50 可疑，≥25 留意，≥10 低，其余正常。
/// </summary>
public static class RiskEngine
{
    public const int HighScore = 50, MediumScore = 25, LowScore = 10;

    /// <summary>远控/木马工具常用的默认端口，值是说明文字的键名。只是线索，不能定性。</summary>
    public static readonly IReadOnlyDictionary<ushort, string> BackdoorPorts = new Dictionary<ushort, string>
    {
        [1337] = "Port1337", [4444] = "Port4444", [4445] = "Port4445",
        [5554] = "Port5554", [6666] = "PortBackdoor", [6667] = "Port6667", [9999] = "PortBackdoor",
        [12345] = "PortNetBus", [12346] = "PortNetBus", [20034] = "Port20034",
        [27374] = "Port27374", [31337] = "Port31337", [50050] = "Port50050",
        [54321] = "PortBackdoor",
    };

    /// <summary>对局域网开放时值得提醒的服务端口，值是说明文字的键名。</summary>
    public static readonly IReadOnlyDictionary<ushort, string> SensitivePorts = new Dictionary<ushort, string>
    {
        [21] = "Port21", [22] = "Port22", [23] = "Port23", [135] = "Port135", [139] = "Port139",
        [445] = "Port445", [1433] = "Port1433", [2375] = "Port2375", [3306] = "Port3306",
        [3389] = "Port3389", [5432] = "Port5432", [5555] = "Port5555", [5900] = "Port5900", [5985] = "Port5985",
        [6379] = "Port6379", [9200] = "Port9200", [11211] = "Port11211", [27017] = "Port27017",
    };

    private static readonly HashSet<string> System32Names = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "winlogon.exe", "wininit.exe", "smss.exe", "spoolsv.exe", "dwm.exe",
        "taskhostw.exe", "runtimebroker.exe", "conhost.exe", "dllhost.exe", "lsaiso.exe", "fontdrvhost.exe", "sihost.exe", "ctfmon.exe",
    };

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "powershell_ise.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
        "regsvr32.exe", "installutil.exe", "msbuild.exe", "certutil.exe",
    };

    private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";

    public static RiskResult Evaluate(RiskFacts f)
    {
        var r = new List<RiskReason>();
        if (f.IsExited)
        {
            r.Add(new(new(f.IsListener ? "WhyExitedListener" : "WhyExitedConnection"), f.IsListener ? 10 : 0));
            return Finish(r);
        }

        bool open = f.Scope != BindScope.Loopback;
        if (f.IsKernel)
            r.Add(new(new("WhyKernel"), 0));
        else
        {
            CheckIdentity(f, r);
            CheckLocation(f, r);
            CheckSignature(f, r);
            if (f.FileNote is { } note) r.Add(new(KnownEntry.NoteMsg(note), 10));
            if (f.IsListener && ScriptHosts.Contains(f.Name))
                r.Add(new(new("WhyScriptHost", f.Name), 30));
        }

        if (f.IsListener)
        {
            if (BackdoorPorts.TryGetValue(f.Port, out var why))
                r.Add(new(new("WhyBackdoorPort", f.Port, new Msg(why)), open ? 40 : 25));
            if (open && f.Proto == Proto.Tcp && SensitivePorts.TryGetValue(f.Port, out var svc))
                r.Add(new(new("WhySensitivePort", new Msg(svc), f.Port), 15));
            r.Add(f.Scope switch
            {
                BindScope.AllInterfaces => new(new("WhyAllInterfaces"), 10),
                BindScope.SpecificAddress => new(new("WhySpecific"), 8),
                _ => new(new("WhyLoopback"), 0),
            });
        }
        return Finish(r) with { Provisional = !f.IsKernel && f.Signature.State == SignatureState.Pending };
    }

    private static RiskResult Finish(List<RiskReason> r)
    {
        int score = r.Sum(x => x.Weight);
        var level = score >= HighScore ? RiskLevel.High : score >= MediumScore ? RiskLevel.Medium : score >= LowScore ? RiskLevel.Low : RiskLevel.Normal;
        return new(level, score, [.. r.OrderByDescending(x => x.Weight)]);
    }

    private static void CheckIdentity(RiskFacts f, List<RiskReason> r)
    {
        if (f.Path is null) return;
        if (IsSystemName(f.Name))
        {
            if (!IsInSystemLocation(f.Name, f.Path))
                r.Add(new(new("WhyFakeName", f.Name), 60));
        }
        else if (LooksLikeSystemName(f.Name) is { } real)
            r.Add(new(new("WhyLookalike", f.Name, real), 50));
    }

    public static bool IsSystemName(string name) =>
        System32Names.Contains(name) || name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);

    public static bool IsInSystemLocation(string name, string path)
    {
        string dir = System.IO.Path.GetDirectoryName(path) + "\\";
        if (name.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
            return dir.Equals(Windows, StringComparison.OrdinalIgnoreCase) || dir.Equals(Windows + "SysWOW64\\", StringComparison.OrdinalIgnoreCase);
        return dir.Equals(Windows + "System32\\", StringComparison.OrdinalIgnoreCase)
            || dir.Equals(Windows + "SysWOW64\\", StringComparison.OrdinalIgnoreCase);
    }

    private static string? LooksLikeSystemName(string name)
    {
        string n = name.ToLowerInvariant().Replace('0', 'o').Replace('1', 'l');
        if (n is "scvhost.exe" or "svhost.exe" or "svchosts.exe" or "svchst.exe") return "svchost.exe";
        if (n is "lsas.exe" or "lsasss.exe" or "isass.exe") return "lsass.exe";
        if (n is "exploer.exe" or "explore.exe" or "expiorer.exe") return "explorer.exe";
        return n != name.ToLowerInvariant() && IsSystemName(n) ? n : null;
    }

    private static void CheckLocation(RiskFacts f, List<RiskReason> r)
    {
        if (f.Path is null) return;
        string p = f.Path.Replace('/', '\\');
        bool Has(string s) => p.Contains(s, StringComparison.OrdinalIgnoreCase);
        if (Has(@"\$Recycle.Bin\")) r.Add(new(new("WhyRecycleBin"), 60));
        else if (Has(@"\AppData\Local\Temp\") || p.StartsWith(Windows + "Temp\\", StringComparison.OrdinalIgnoreCase) || IsUnderTemp(p))
            r.Add(new(new("WhyTemp"), 35));
        else if (Has(@"\Downloads\") || Has(@"\下载\")) r.Add(new(new("WhyDownloads"), 25));
        else if (Has(@"\Users\Public\")) r.Add(new(new("WhyPublic"), 30));
        else if (p.StartsWith(@"\\", StringComparison.Ordinal)) r.Add(new(new("WhyNetworkShare"), 25));
    }

    private static readonly string TempRoot = System.IO.Path.GetTempPath();
    private static bool IsUnderTemp(string p) => TempRoot.Length > 4 && p.StartsWith(TempRoot, StringComparison.OrdinalIgnoreCase);

    private static void CheckSignature(RiskFacts f, List<RiskReason> r)
    {
        var s = f.Signature;
        r.Add(s.State switch
        {
            SignatureState.Valid => new(new("WhySigValid", s.Publisher is null ? new Msg("UnknownPublisher") : s.Publisher), 0),
            SignatureState.Unsigned => new(new("WhySigUnsigned"), 25),
            SignatureState.Invalid => new(new("WhySigInvalid", s.Detail is null ? null : Stored.Parse(s.Detail) ?? Msg.Raw(s.Detail)), 45),
            SignatureState.AccessDenied => new(new("WhySigDenied"), 10),
            SignatureState.FileMissing => new(new("WhySigMissing"), 30),
            SignatureState.Pending => new(new("WhySigPending"), 0),
            _ => new(new(f.Path is null ? "WhyNoPath" : "WhySigUnknown"), 10),
        });
    }
}
