namespace WinProPort.Core;

/// <summary>悬浮窗里那条告警目前的处理状态。</summary>
public enum AlertState { Open, Closed, Trusted, Known }

/// <summary>
/// 决定悬浮窗显示哪条告警。只要还有“留意”以上的告警没处理，就显示其中等级最高、同级里最新的一条；
/// 都处理完了才显示最近的一个事件。端口关闭、标为已知、被信任都算已处理。只在界面线程使用。
/// </summary>
public sealed class AlertBoard
{
    private sealed class Item
    {
        public required EndpointKey Id;
        /// <summary>这组端口的全部行；已关闭的保留最后的样子。</summary>
        public required IReadOnlyList<PortRow> Rows;
        public required AlertInfo Alert;
        public AlertState State;
        public long Order;
        public RiskLevel Level => Alert.Main.Risk.Level;
        public bool Blocking => State == AlertState.Open && Level >= RiskLevel.Medium;
    }

    private readonly List<Item> _items = [];
    private Item? _last, _shown;
    private long _order;

    public AlertInfo? Current => _shown?.Alert;
    public AlertState State => _shown?.State ?? AlertState.Open;

    /// <param name="now">最新快照：用来判断端口是不是还开着。</param>
    public void Add(AlertInfo a, Snapshot now)
    {
        var old = _items.Find(i => i.Id == a.Main.Key) ?? (_last?.Id == a.Main.Key ? _last : null);
        bool popup = a.Decision == AlertDecision.Popup;
        if (a.Settled && old != null)
        {
            // 签名结果出来了：更新原来那条的结论。等级升高或需要提醒时算作新告警
            var level = old.Level;
            (old.Rows, old.Alert) = (a.Rows, a);
            Refresh(old, now);
            if (popup || old.Level > level) Promote(old);
        }
        else if (Eligible(a, popup))
        {
            var item = new Item { Id = a.Main.Key, Rows = a.Rows, Alert = a };
            Refresh(item, now);
            // 结果出来得晚、端口早已关闭又不需要提醒的，不必再显示
            if (popup || !a.Settled || item.State == AlertState.Open)
            {
                if (old != null) _items.Remove(old);
                Promote(item);
            }
        }
        Choose();
    }

    private static bool Eligible(AlertInfo a, bool popup)
    {
        if (popup) return true;
        if (a.Decision is AlertDecision.SilentKnown or AlertDecision.SilentTrusted or AlertDecision.SilentVerifying) return false;
        // 被限频、冷却，或只是补记签名结果的，低风险就不显示；“留意”以上仍要显示
        return a.Decision == AlertDecision.SilentLow || a.Rows.Any(r => r.IsNew && r.Risk.Level >= RiskLevel.Medium);
    }

    private void Promote(Item i)
    {
        i.Order = ++_order;
        _last = i;
        if (!_items.Contains(i)) _items.Add(i);
    }

    /// <summary>按最新快照更新等级和处理状态。</summary>
    public void Update(Snapshot now)
    {
        if (_last is null) return;
        var rows = Pick(now, _items.Append(_last));
        foreach (var i in _items) Refresh(i, now.Version, rows);
        if (!_items.Contains(_last)) Refresh(_last, now.Version, rows);
        Choose();
    }

    private void Choose()
    {
        _items.RemoveAll(i => i.State != AlertState.Open);
        _shown = _items.Where(i => i.Blocking).OrderByDescending(i => i.Level).ThenByDescending(i => i.Order).FirstOrDefault() ?? _last;
    }

    private static Dictionary<EndpointKey, PortRow> Pick(Snapshot s, IEnumerable<Item> items)
    {
        var want = items.SelectMany(i => i.Rows).Select(r => r.Key).ToHashSet();
        return s.Rows.Where(r => want.Contains(r.Key)).DistinctBy(r => r.Key).ToDictionary(r => r.Key);
    }

    private static void Refresh(Item i, Snapshot now) => Refresh(i, now.Version, Pick(now, [i]));

    private static void Refresh(Item i, long version, Dictionary<EndpointKey, PortRow> now)
    {
        // 判断告警时行可能比快照新，这时快照只用来看端口还在不在
        if (version > i.Alert.Version) i.Rows = [.. i.Rows.Select(r => now.GetValueOrDefault(r.Key) ?? r)];
        var alive = i.Rows.Where(r => now.ContainsKey(r.Key)).ToList();
        var open = alive.FindAll(r => r.IsNew);
        i.State = open.Count > 0 ? AlertState.Open : alive.Count == 0 ? AlertState.Closed : alive.Exists(r => r.Trusted) ? AlertState.Trusted : AlertState.Known;
        IReadOnlyList<PortRow> show = open.Count > 0 ? open : alive.Count > 0 ? alive : i.Rows;
        i.Alert = i.Alert with { Rows = [.. show.OrderByDescending(r => r.Risk.Level)] };
    }
}
