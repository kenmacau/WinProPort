namespace WinProPort.Core;

/// <summary>托盘图标的颜色。越靠后越严重。</summary>
public enum TrayLevel
{
    /// <summary>蓝：没有需要看的，包括只有低风险的新端口。</summary>
    Normal,
    /// <summary>黄：有还没标为已知的“留意”端口。</summary>
    Notice,
    /// <summary>红：有没被信任的“可疑”端口。</summary>
    Alert,
}

public static class TrayRule
{
    /// <summary>会让图标变黄的端口：“留意”、没被信任、还没标为已知。</summary>
    public static bool IsNotice(PortRow r) => r is { IsListener: true, IsNew: true, Trusted: false, Risk.Level: RiskLevel.Medium };

    /// <param name="high">没被信任的“可疑”监听端口数。标为已知也算在内。</param>
    /// <param name="notice">符合 <see cref="IsNotice"/> 的端口数。</param>
    public static TrayLevel Of(int high, int notice) => high > 0 ? TrayLevel.Alert : notice > 0 ? TrayLevel.Notice : TrayLevel.Normal;
}
