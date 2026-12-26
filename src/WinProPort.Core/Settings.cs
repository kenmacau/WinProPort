namespace WinProPort.Core;

public sealed class AppSettings
{
    /// <summary>主窗口最小尺寸：要能放进 1600x1000 逻辑像素屏幕的四分之一（800x476）。</summary>
    public const double MinWidth = 760, MinHeight = 460;
    public int ScanSeconds { get; set; } = 1;
    public bool Notifications { get; set; } = true;
    /// <summary>通知门槛：false 只弹“留意”以上（默认，旧设置文件没有这个字段时也是如此），true 弹全部新端口。</summary>
    public bool NotifyAllPorts { get; set; }
    public bool CloseToTray { get; set; } = true;
    public bool TrayHintShown { get; set; }
    public bool MiniVisible { get; set; }
    public bool MiniTopmost { get; set; } = true;
    public double? MiniLeft { get; set; }
    public double? MiniTop { get; set; }
    /// <summary>保存悬浮窗位置时所在显示器的缩放。MiniLeft、MiniTop 乘以它就是物理像素。旧设置文件没有这个字段。</summary>
    public double? MiniScale { get; set; }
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
        WindowWidth = Clamp(WindowWidth, MinWidth, 10000, 1320);
        WindowHeight = Clamp(WindowHeight, MinHeight, 10000, 840);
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
    /// <summary>信任时的监听范围；之后范围扩大则不再匹配。旧版规则没有这个字段，按“仅本机”处理。对“所有端口”不起作用。</summary>
    public BindScope? Scope { get; init; }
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
        Scope = allPorts ? null : row.Scope,
        Publisher = row.Signature.State == SignatureState.Valid ? row.Signature.Publisher : null,
        Sha256 = row.Signature.Sha256, CreatedUtc = DateTime.UtcNow,
    };

    /// <summary>只比较程序和端口，不看范围和签名。</summary>
    public bool Targets(Proto proto, ushort port, string program) =>
        Program == program && (Port == 0 || (Port == port && Proto == proto));

    /// <summary>现在的监听范围是否超出了信任时的范围。</summary>
    public bool IsWider(BindScope scope) => Port != 0 && scope > (Scope ?? BindScope.Loopback);

    public bool Matches(Proto proto, ushort port, BindScope scope, string program, SignatureInfo sig) =>
        !IsWider(scope) && MatchesFile(proto, port, program, sig);

    /// <summary>程序、端口、文件身份都相符，但不看范围；用于说明信任为什么失效。</summary>
    public bool MatchesFile(Proto proto, ushort port, string program, SignatureInfo sig)
    {
        if (!Targets(proto, port, program) || sig.State == SignatureState.Pending) return false;
        if (Publisher is not null) return sig.State == SignatureState.Valid && sig.Publisher == Publisher;
        if (Sha256 is not null) return sig.Sha256 == Sha256;
        // 建规则时就无法核实文件（例如系统内核或权限不足）：仅当现在仍然无法核实才沿用
        return sig.State is SignatureState.AccessDenied or SignatureState.NotApplicable or SignatureState.FileMissing;
    }

    public string Describe => (Port == 0 ? "所有端口（不限监听范围）" : $"{(Proto == Proto.Tcp ? "TCP" : "UDP")} {Port}（{(IsWider(BindScope.SpecificAddress) ? "仅本机" : IsWider(BindScope.AllInterfaces) ? "指定网卡" : "所有网卡")}）")
        + " · " + (Publisher ?? (Sha256 is null ? "未核实签名" : "未签名，按文件哈希核对"));
}
