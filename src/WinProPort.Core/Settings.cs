namespace WinProPort.Core;

public sealed class AppSettings
{
    public int ScanSeconds { get; set; } = 1;
    public bool Notifications { get; set; } = true;
    public bool CloseToTray { get; set; } = true;
    public bool TrayHintShown { get; set; }
    public bool MiniVisible { get; set; }
    public bool MiniTopmost { get; set; } = true;
    public double? MiniLeft { get; set; }
    public double? MiniTop { get; set; }
    public double? WindowLeft { get; set; }
    public double? WindowTop { get; set; }
    public double WindowWidth { get; set; } = 1320;
    public double WindowHeight { get; set; } = 840;
    public bool WindowMaximized { get; set; }
    public List<TrustRule> Trust { get; set; } = [];

    /// <summary>文件能解析但数值离谱时（手工改坏等）拉回合理范围。</summary>
    public AppSettings Normalize()
    {
        if (ScanSeconds is not (1 or 2 or 5)) ScanSeconds = 1;
        static double Clamp(double v, double min, double max, double def) => double.IsFinite(v) ? Math.Clamp(v, min, max) : def;
        WindowWidth = Clamp(WindowWidth, 980, 10000, 1320);
        WindowHeight = Clamp(WindowHeight, 620, 10000, 840);
        Trust = [.. (Trust ?? []).Where(t => t is not null && !string.IsNullOrWhiteSpace(t.Program))];
        return this;
    }
}

/// <summary>
/// 信任规则绑定程序路径 + 发布者（有签名）或文件哈希（无签名）。
/// 同一路径的文件被换掉后规则自动失效，不会放行冒牌货。Port 为 0 表示该程序的所有端口。
/// </summary>
public sealed record TrustRule
{
    public Proto Proto { get; init; }
    public ushort Port { get; init; }
    public string Program { get; init; } = "";
    public string Name { get; init; } = "";
    public string? Publisher { get; init; }
    public string? Sha256 { get; init; }
    public DateTime CreatedUtc { get; init; }

    /// <summary>读不到路径或已退出的进程只剩一个名字，无法核实身份，不允许信任（内核除外）。</summary>
    public static bool CanTrust(ProcInfo p) => p.IsKernel || (p.Path is not null && !p.Exited);

    public static TrustRule For(PortRow row, bool allPorts) => new()
    {
        Proto = row.Proto, Port = allPorts ? (ushort)0 : row.Port, Program = row.Process.ProgramKey, Name = row.Process.Name,
        Publisher = row.Signature.State == SignatureState.Valid ? row.Signature.Publisher : null,
        Sha256 = row.Signature.Sha256, CreatedUtc = DateTime.UtcNow,
    };

    /// <summary>只比较程序和端口，不看签名；用于判断“值得等签名结果出来再决定”。</summary>
    public bool Targets(Proto proto, ushort port, string program) =>
        Program == program && (Port == 0 || (Port == port && Proto == proto));

    public bool Matches(Proto proto, ushort port, string program, SignatureInfo sig)
    {
        if (!Targets(proto, port, program) || sig.State == SignatureState.Pending) return false;
        if (Publisher is not null) return sig.State == SignatureState.Valid && sig.Publisher == Publisher;
        if (Sha256 is not null) return sig.Sha256 == Sha256;
        // 建规则时就无法核实文件（例如系统内核或权限不足）：仅当现在仍然无法核实才沿用
        return sig.State is SignatureState.AccessDenied or SignatureState.NotApplicable or SignatureState.FileMissing;
    }

    public string Describe => (Port == 0 ? "所有端口" : $"{(Proto == Proto.Tcp ? "TCP" : "UDP")} {Port}")
        + " · " + (Publisher ?? (Sha256 is null ? "未核实签名" : "未签名，按文件哈希核对"));
}
