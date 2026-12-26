namespace WinProPort.Core;

public enum AlertDecision { Popup, SilentKnown, SilentTrusted, SilentCooldown, SilentUdpBurst,
    /// <summary>已知端口，但签名没查完，还不能确认程序文件没变；查完后再决定。</summary>
    SilentVerifying,
    /// <summary>签名结果出来了，不需要再提醒。</summary>
    SilentSettled,
    /// <summary>低于用户选的通知门槛。签名没查完时只是暂时不弹，查完后再决定。</summary>
    SilentLow,
}

/// <summary>决定新监听端口要不要弹通知。无论结果如何，事件都会写历史、界面都会高亮。</summary>
public sealed class AlertPolicy
{
    public const int DynamicPortStart = 49152;
    public static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(10);
    /// <summary>浏览器等程序会不断换 UDP 动态端口：同一程序 10 分钟内最多弹这么多次。</summary>
    public const int UdpBurstLimit = 3;
    private readonly Dictionary<string, List<DateTime>> _udp = [];

    /// <summary>不看用户的通知门槛也值得提醒：“留意”以上，或有特别原因（文件被替换、信任失效、监听范围变大）。</summary>
    public static bool IsNotable(RiskLevel risk, bool special) => special || risk >= RiskLevel.Medium;

    /// <param name="notifyAll">用户选了“全部新端口”；否则只弹 <see cref="IsNotable"/> 的。</param>
    /// <param name="special">有特别原因，不论等级都要弹。</param>
    public AlertDecision Decide(DateTime now, Proto proto, ushort port, string program, KnownEntry known, bool trusted, RiskLevel risk, bool pending = false,
        bool notifyAll = true, bool special = false)
    {
        if (trusted) return AlertDecision.SilentTrusted;
        if (known.IsKnown) return pending ? AlertDecision.SilentVerifying : AlertDecision.SilentKnown;
        if (known.LastAlertUtc is { } last && now - last < Cooldown && now >= last) return AlertDecision.SilentCooldown;
        bool notable = IsNotable(risk, special), quiet = !notable && !notifyAll;
        if (proto == Proto.Udp && port >= DynamicPortStart && risk < RiskLevel.High)
        {
            // 三类分开计数：不弹的低风险事件（这里只用来避免界面一直闪）和弹出的低风险事件，都不占用重要告警的次数
            string quota = program + (notable ? "|notable" : quiet ? "|quiet" : "|low");
            if (_udp.Count > 500) _udp.Clear();
            if (!_udp.TryGetValue(quota, out var times)) _udp[quota] = times = [];
            times.RemoveAll(t => now - t >= Cooldown || t > now);
            if (times.Count >= UdpBurstLimit) return AlertDecision.SilentUdpBurst;
            times.Add(now);
        }
        if (quiet) return AlertDecision.SilentLow; // 没弹出，不开始冷却
        known.LastAlertUtc = now;
        return AlertDecision.Popup;
    }
}

/// <summary>
/// 限制短时间内单独弹出的通知条数，其余合并成一条。低风险和需要留意的分开计数，
/// 浏览器之类的大量低风险端口不会挤掉真正值得看的提醒。签名未查完的等级未知，按需要留意计；有特别原因的由调用方同样处理。
/// </summary>
public sealed class PopupBudget
{
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(5);
    public const int LowLimit = 2, NotableLimit = 5;
    private readonly Queue<DateTime> _low = [], _notable = [];

    /// <summary>合并通知最迟在“发现端口”后这么久发出。最坏情况：扫描间隔 1 秒 + 这个值 + 系统显示约 0.1 秒 &lt; 2 秒。</summary>
    public static readonly TimeSpan MergeDeadline = TimeSpan.FromSeconds(0.75);

    public bool TryTake(DateTime now, RiskLevel risk, bool provisional = false)
    {
        var (q, limit) = risk >= RiskLevel.Medium || provisional ? (_notable, NotableLimit) : (_low, LowLimit);
        while (q.TryPeek(out var t) && (now - t >= Window || t > now)) q.Dequeue();
        if (q.Count >= limit) return false;
        q.Enqueue(now);
        return true;
    }
}
