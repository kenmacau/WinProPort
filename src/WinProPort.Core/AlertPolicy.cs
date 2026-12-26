namespace WinProPort.Core;

public enum AlertDecision { Popup, SilentKnown, SilentTrusted, SilentCooldown, SilentUdpBurst }

/// <summary>决定新监听端口要不要弹通知。无论结果如何，事件都会写历史、界面都会高亮。</summary>
public sealed class AlertPolicy
{
    public const int DynamicPortStart = 49152;
    public static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(10);
    /// <summary>浏览器等程序会不断换 UDP 动态端口：同一程序 10 分钟内最多弹这么多次。</summary>
    public const int UdpBurstLimit = 3;
    private readonly Dictionary<string, List<DateTime>> _udp = [];

    public AlertDecision Decide(DateTime now, Proto proto, ushort port, string program, KnownEntry known, bool trusted, RiskLevel risk)
    {
        if (trusted) return AlertDecision.SilentTrusted;
        if (known.Acked) return AlertDecision.SilentKnown;
        if (known.LastAlertUtc is { } last && now - last < Cooldown && now >= last) return AlertDecision.SilentCooldown;
        if (proto == Proto.Udp && port >= DynamicPortStart && risk < RiskLevel.High)
        {
            if (_udp.Count > 500) _udp.Clear();
            if (!_udp.TryGetValue(program, out var times)) _udp[program] = times = [];
            times.RemoveAll(t => now - t >= Cooldown || t > now);
            if (times.Count >= UdpBurstLimit) return AlertDecision.SilentUdpBurst;
            times.Add(now);
        }
        known.LastAlertUtc = now;
        return AlertDecision.Popup;
    }
}

/// <summary>
/// 限制短时间内单独弹出的通知条数，其余合并成一条。低风险和需要留意的分开计数，
/// 浏览器之类的大量低风险端口不会挤掉真正值得看的提醒。
/// </summary>
public sealed class PopupBudget
{
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(5);
    public const int LowLimit = 2, NotableLimit = 5;
    private readonly Queue<DateTime> _low = [], _notable = [];

    public bool TryTake(DateTime now, RiskLevel risk)
    {
        var (q, limit) = risk >= RiskLevel.Medium ? (_notable, NotableLimit) : (_low, LowLimit);
        while (q.TryPeek(out var t) && (now - t >= Window || t > now)) q.Dequeue();
        if (q.Count >= limit) return false;
        q.Enqueue(now);
        return true;
    }
}
