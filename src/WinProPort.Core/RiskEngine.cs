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

    /// <summary>远控/木马工具常用的默认端口。只是线索，不能定性。</summary>
    public static readonly IReadOnlyDictionary<ushort, string> BackdoorPorts = new Dictionary<ushort, string>
    {
        [1337] = "常见后门默认端口", [4444] = "Metasploit 等渗透工具的默认端口", [4445] = "Metasploit 等渗透工具常用端口",
        [5554] = "Sasser 蠕虫用过的端口", [6666] = "常见后门端口", [6667] = "IRC 端口，僵尸网络常用", [9999] = "常见后门端口",
        [12345] = "NetBus 木马默认端口", [12346] = "NetBus 木马默认端口", [20034] = "NetBus 2 木马默认端口",
        [27374] = "SubSeven 木马默认端口", [31337] = "Back Orifice 木马默认端口", [50050] = "Cobalt Strike 控制端默认端口",
        [54321] = "常见后门端口",
    };

    /// <summary>对局域网开放时值得提醒的服务端口。</summary>
    public static readonly IReadOnlyDictionary<ushort, string> SensitivePorts = new Dictionary<ushort, string>
    {
        [21] = "FTP 文件传输", [22] = "SSH 远程登录", [23] = "Telnet 明文远程登录", [135] = "Windows RPC", [139] = "NetBIOS 文件共享",
        [445] = "Windows 文件共享", [1433] = "SQL Server 数据库", [2375] = "Docker 无认证接口", [3306] = "MySQL 数据库",
        [3389] = "远程桌面", [5432] = "PostgreSQL 数据库", [5555] = "安卓调试 (ADB)", [5900] = "VNC 远程控制", [5985] = "WinRM 远程管理",
        [6379] = "Redis 数据库", [9200] = "Elasticsearch", [11211] = "Memcached", [27017] = "MongoDB 数据库",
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
            r.Add(new(f.IsListener ? "所属进程已退出，无法核实是哪个程序打开的" : "所属进程已退出，连接正由系统收尾", f.IsListener ? 10 : 0));
            return Finish(r);
        }

        bool open = f.Scope != BindScope.Loopback;
        if (f.IsKernel)
            r.Add(new("由 Windows 内核 (System) 持有，可能是文件共享或 HTTP.sys 代替其他服务监听", 0));
        else
        {
            CheckIdentity(f, r);
            CheckLocation(f, r);
            CheckSignature(f, r);
            if (f.FileNote is { } note) r.Add(new(note, 10));
            if (f.IsListener && ScriptHosts.Contains(f.Name))
                r.Add(new($"{f.Name} 是脚本/命令行工具，平时很少需要监听端口", 30));
        }

        if (f.IsListener)
        {
            if (BackdoorPorts.TryGetValue(f.Port, out var why))
                r.Add(new($"端口 {f.Port}：{why}（仅凭端口号不能定性）", open ? 40 : 25));
            if (open && f.Proto == Proto.Tcp && SensitivePorts.TryGetValue(f.Port, out var svc))
                r.Add(new($"{svc}（端口 {f.Port}）对局域网开放，不需要的话建议关闭", 15));
            r.Add(f.Scope switch
            {
                BindScope.AllInterfaces => new("监听所有网卡，同一局域网的设备可能访问到（取决于防火墙）", 10),
                BindScope.SpecificAddress => new("监听在网卡地址上，同一局域网的设备可能访问到", 8),
                _ => new("只监听本机地址，其他设备访问不到", 0),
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
                r.Add(new($"程序名 {f.Name} 和 Windows 系统进程相同，但路径不在系统目录，可能是冒充", 60));
        }
        else if (LooksLikeSystemName(f.Name) is { } real)
            r.Add(new($"程序名 {f.Name} 与系统进程 {real} 极其相似，可能是冒充", 50));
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
        if (Has(@"\$Recycle.Bin\")) r.Add(new("程序从回收站里运行，很不寻常", 60));
        else if (Has(@"\AppData\Local\Temp\") || p.StartsWith(Windows + "Temp\\", StringComparison.OrdinalIgnoreCase) || IsUnderTemp(p))
            r.Add(new("程序从临时文件夹 (Temp) 运行，正规软件很少长期这样", 35));
        else if (Has(@"\Downloads\") || Has(@"\下载\")) r.Add(new("程序直接从“下载”文件夹运行", 25));
        else if (Has(@"\Users\Public\")) r.Add(new("程序从公用文件夹 (Users\\Public) 运行", 30));
        else if (p.StartsWith(@"\\", StringComparison.Ordinal)) r.Add(new("程序从网络共享位置运行", 25));
    }

    private static readonly string TempRoot = System.IO.Path.GetTempPath();
    private static bool IsUnderTemp(string p) => TempRoot.Length > 4 && p.StartsWith(TempRoot, StringComparison.OrdinalIgnoreCase);

    private static void CheckSignature(RiskFacts f, List<RiskReason> r)
    {
        var s = f.Signature;
        r.Add(s.State switch
        {
            SignatureState.Valid => new($"数字签名有效：{s.Publisher ?? "未知发布者"}", 0),
            SignatureState.Unsigned => new("程序没有数字签名，无法确认发布者", 25),
            SignatureState.Invalid => new($"数字签名无效：{s.Detail}", 45),
            SignatureState.AccessDenied => new("读不到程序文件，签名未核实（需要管理员权限）", 10),
            SignatureState.FileMissing => new("程序文件已不在原位置，无法核实签名", 30),
            SignatureState.Pending => new("数字签名还在检查中", 0),
            _ => new(f.Path is null ? "程序路径读不到，来源未核实（需要管理员权限）" : "签名状态未知", 10),
        });
    }
}
