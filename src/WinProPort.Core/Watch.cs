namespace WinProPort.Core;

/// <summary>关注列表里的一项：某个端口（Program 为空），或某个程序的所有端口。</summary>
public sealed class WatchItem
{
    public Proto Proto { get; set; }
    public ushort Port { get; set; }
    /// <summary>程序标识，和信任规则用的一样。</summary>
    public string? Program { get; set; }
    /// <summary>关注程序时显示的名字。</summary>
    public string? Name { get; set; }
    public DateTime CreatedUtc { get; set; }
    /// <summary>最后一次看到的情况，下次启动时用来比较。</summary>
    public List<WatchSeen> Seen { get; set; } = [];

    public bool Is(WatchItem o) => Program is null ? o.Program is null && (Proto, Port) == (o.Proto, o.Port) : Program == o.Program;
}

public sealed class WatchSeen
{
    public Proto Proto { get; set; }
    public ushort Port { get; set; }
    public bool Open { get; set; }
    /// <summary>占用它的程序：标识 → 名字。</summary>
    public Dictionary<string, string> Programs { get; set; } = [];
}

/// <summary>watch.json 的内容。单独一个文件：旧版本不认识它，也就不会改动它。</summary>
public sealed class WatchData
{
    public const int Max = 200;
    public List<WatchItem> Items { get; set; } = [];

    /// <summary>去掉手工改坏的和重复的。</summary>
    public WatchData Normalize()
    {
        var ok = new List<WatchItem>();
        foreach (var i in Items ?? [])
        {
            if (i is null || ok.Count >= Max || (i.Program is null ? i.Port == 0 : i.Program.Length == 0) || ok.Exists(i.Is)) continue;
            i.Seen = [.. (i.Seen ?? []).Where(s => s is { Programs: not null, Port: > 0 })];
            ok.Add(i);
        }
        Items = ok;
        return this;
    }
}

/// <summary>Left：关注的程序不再使用这个端口，但端口还由别的程序开着。</summary>
public enum WatchKind { Opened, Closed, Changed, Added, Left }

/// <param name="Name">现在（或关闭前）占用端口的程序；Left 时读不到是谁就是空的。</param>
/// <param name="Old">之前的程序；没变或不知道时为空。Left 时是离开的那个程序。</param>
/// <param name="Tick">发生的时刻（Clock.Ms）。关闭的是刚关时，不是确认时。</param>
/// <param name="Quiet">WinProPort 没运行期间发生的：只更新状态、进离开摘要，不当成刚发生的事弹通知。</param>
/// <param name="AtStart">启动后第一次扫描时发现的。</param>
public sealed record WatchChange(WatchKind Kind, Proto Proto, ushort Port, string Name, string? Old, string ProgramKey, RiskLevel Level, EndpointKey? Key, long Tick, bool Quiet = false, bool AtStart = false)
{
    public string PortName => $"{(Proto == Proto.Tcp ? "TCP" : "UDP")} {Port}";
    public Msg Title => new("WatchTitle", Short);
    /// <summary>已经说明是关注的端口时用：“TCP 80 关闭了”。</summary>
    public Msg Short => Kind == WatchKind.Left ? new("WatchLeft", Shown(Old ?? "", 24), PortName) : new(Kind switch { WatchKind.Opened => "WatchOpened", WatchKind.Closed => "WatchClosed", WatchKind.Changed => "WatchChanged", _ => "WatchAdded" }, PortName);
    /// <summary>通知正文里的一句。</summary>
    public Msg Detail => Kind switch
    {
        WatchKind.Changed when Old == Name => new("WatchDetailMoved", Shown(Name)),
        WatchKind.Changed => new("WatchDetailChanged", Shown(Old ?? ""), Shown(Name)),
        WatchKind.Left => Name.Length == 0 ? new("WatchDetailLeftUnknown") : new("WatchDetailLeft", Shown(Name)),
        WatchKind.Added => new("WatchDetailAdded", Shown(Old ?? ""), Shown(Name)),
        WatchKind.Opened when Old != null => new("WatchDetailOpenedOther", Shown(Name), Shown(Old)),
        _ => new("ToastProgram", Shown(Name)),
    };
    /// <summary>端口换了主人，不是单纯的打开或关闭。</summary>
    public bool Handover => Kind is WatchKind.Changed or WatchKind.Added or WatchKind.Left;
    internal static string Shown(string name, int max = 48) => Toast.Shorten(L.List(Stored.Show(name)), max);
}

/// <summary>
/// 关注列表。只比较前后两份快照，不自己扫描；列表为空时什么都不做。端口不见了先等 5 秒，
/// 到期之后还要有一次成功的扫描仍看不到它，才确认是关闭：这样服务重启不会误报，扫描间隔长、扫描失败时也一样。
/// 等待期间才有 <see cref="NextDue"/>，调用方据此让 PortMonitor 到时再看一次，不需要计时器。
/// 端口换了程序时，不论是按端口还是按程序关注，都只算一次变化。只在界面线程使用。
/// </summary>
public sealed class WatchList(WatchData data)
{
    public const int ConfirmMs = 5000;
    /// <summary>到期后又晚了这么久才有一次成功的扫描，说明中间睡眠、被挂起或扫描一直失败：重新等一轮。</summary>
    private const int LateMs = 3000;
    /// <summary>同一端口反复开关时，10 分钟内最多单独提醒这么多次。换了程序的分开计数。</summary>
    public const int ToastLimit = 4;

    private sealed class Slot
    {
        public required WatchItem Item;
        public required Proto Proto;
        public required ushort Port;
        /// <summary>还没确认关闭的也算开着。</summary>
        public bool Open;
        public long? Due;
        public long ClosedAt;
        /// <summary>程序 → 名字，以及从什么时候起不在了（还在的为 null）。</summary>
        public Dictionary<string, (string Name, long? Gone)> Programs = [];
        public PortRow? Row;
        /// <summary>关注程序时：最后一次看到它时，同一端口上还有哪些别的程序。</summary>
        public HashSet<string> Others = [];
        public bool ForProgram => Item.Program != null;
    }

    private readonly List<Slot> _slots = [.. data.Items.SelectMany(i => (i.Program is null && i.Seen.Count == 0 ? [new WatchSeen { Proto = i.Proto, Port = i.Port }] : i.Seen)
        .Where(s => i.Program is null || s.Open)
        .Select(s => new Slot { Item = i, Proto = s.Proto, Port = s.Port, Open = s.Open, Programs = s.Programs.ToDictionary(p => p.Key, p => (p.Value, (long?)null)) }))];
    private readonly Dictionary<(Proto, ushort, bool), List<long>> _toasts = [];
    /// <summary>最近说过“多了一个程序”的端口和时刻。</summary>
    private readonly Dictionary<(Proto, ushort), long> _added = [];
    private bool _started;

    public IReadOnlyList<WatchItem> Items => data.Items;
    /// <summary>有内容要存盘。</summary>
    public bool Dirty { get; set; }
    /// <summary>最早要确认的关闭；没有就是 null，这时不需要任何计时。</summary>
    public long? NextDue { get; private set; }

    public bool Has(WatchItem i) => data.Items.Exists(i.Is);

    public static WatchItem ForPort(PortRow r) => new() { Proto = r.Proto, Port = r.Port, CreatedUtc = DateTime.UtcNow };
    public static WatchItem ForProgram(PortRow r) => new() { Program = r.Process.ProgramKey, Name = r.Process.Name, CreatedUtc = DateTime.UtcNow };

    /// <summary>从现在的状态开始关注，不产生提醒。</summary>
    /// <returns>已经有了或者太多时为 false。</returns>
    public bool Add(WatchItem item, Snapshot now)
    {
        if (Has(item) || data.Items.Count >= WatchData.Max) return false;
        data.Items.Add(item);
        if (item.Program is null) _slots.Add(new() { Item = item, Proto = item.Proto, Port = item.Port });
        Compare(now, item);
        Store();
        return true;
    }

    public void Remove(WatchItem item)
    {
        data.Items.RemoveAll(item.Is);
        _slots.RemoveAll(s => s.Item.Is(item));
        Store();
        Schedule();
    }

    /// <summary>新的快照。返回需要处理的变化，同一端口同时被“端口”和“程序”两种方式关注时只算一次。</summary>
    public IReadOnlyList<WatchChange> Update(Snapshot now)
    {
        if (now.Version == 0) return [];
        bool first = !_started;
        _started = true;
        if (data.Items.Count == 0) return [];
        var found = Compare(now, null, first);
        Schedule();
        return Merge(found);
    }

    /// <summary><see cref="NextDue"/> 之后的一次扫描完成了：仍看不到的确认关闭。</summary>
    /// <param name="now">最新的快照，不早于那次扫描；先按它更新，刚重开的就不会被当成关闭。</param>
    /// <param name="scanned">那次扫描开始的时刻。</param>
    public IReadOnlyList<WatchChange> Confirm(Snapshot now, long scanned)
    {
        if (data.Items.Count == 0) return [];
        var changes = Compare(now, null);
        bool closed = false;
        foreach (var s in _slots.Where(s => s.Due <= scanned).ToList())
        {
            if (scanned - s.Due > LateMs) { s.Due = scanned + ConfirmMs; continue; }
            closed = true;
            var others = s.ForProgram ? Holders(now, s) : [];
            changes.Add((s, others.Count > 0 ? Leave(s, others, s.ClosedAt, false) : Close(s, s.ClosedAt, false)));
        }
        if (closed) Store();
        Schedule();
        return Merge(changes);
    }

    private void Schedule() => NextDue = _slots.Min(s => s.Due);

    private List<(Slot, WatchChange)> Compare(Snapshot now, WatchItem? only, bool first = false)
    {
        long ms = now.AtMs;
        var changes = new List<(Slot, WatchChange)>();
        var items = only is null ? data.Items : [only];
        var ports = items.Where(i => i.Program is null).Select(i => (i.Proto, i.Port)).ToHashSet();
        var programs = items.Where(i => i.Program != null).ToDictionary(i => i.Program!);
        var found = new Dictionary<Slot, List<PortRow>>();
        foreach (var r in now.Rows)
        {
            if (!r.IsListener) continue;
            if (ports.Contains((r.Proto, r.Port))) Put(items.First(i => i.Program is null && (i.Proto, i.Port) == (r.Proto, r.Port)), r);
            // 浏览器等不停更换的临时 UDP 端口不算这个程序“开了新端口”
            if (programs.Count > 0 && !(r.Proto == Proto.Udp && r.Port >= AlertPolicy.DynamicPortStart) && Watched(r) is { } p) Put(p, r);
        }
        // 这次只读得到名字时，只认它原来就开着的那个端口
        WatchItem? Watched(PortRow r) => programs.GetValueOrDefault(r.Process.ProgramKey)
            ?? (Known(r.Process) && r.Process.Path is null ? _slots.Find(s => s.ForProgram && s.Open && (s.Proto, s.Port) == (r.Proto, r.Port) && Same(s.Item.Program!, r.Process.ProgramKey))?.Item : null);
        void Put(WatchItem item, PortRow r)
        {
            var slot = _slots.Find(s => ReferenceEquals(s.Item, item) && s.Proto == r.Proto && s.Port == r.Port);
            if (slot is null) _slots.Add(slot = new() { Item = item, Proto = r.Proto, Port = r.Port });
            if (!found.TryGetValue(slot, out var rows)) found[slot] = rows = [];
            rows.Add(r);
        }

        bool dirty = false;
        foreach (var s in _slots.Where(s => only is null || ReferenceEquals(s.Item, only)).ToList())
        {
            if (found.TryGetValue(s, out var rows))
            {
                dirty |= Opened(s, rows, now, first, only != null, changes);
                if (s.ForProgram) s.Others = [.. Holders(now, s).Select(r => r.Process.ProgramKey)];
            }
            else if (!s.Open) { }
            // 它走了，端口上来了新的程序：是换手，不用等。原来就一起用的不算，它可能只是在重启
            else if (s.ForProgram && Holders(now, s) is { Count: > 0 } others && (first || others.Exists(r => Known(r.Process) && !s.Others.Contains(r.Process.ProgramKey))))
            {
                changes.Add((s, Leave(s, others, s.Due is null ? ms : s.ClosedAt, first)));
                dirty = true;
            }
            else if (first) { changes.Add((s, Close(s, ms, true))); dirty = true; }
            else if (s.Due is null)
            {
                (s.Due, s.ClosedAt) = (ms + ConfirmMs, ms);
                foreach (var k in s.Programs.Keys.ToList()) s.Programs[k] = (s.Programs[k].Name, s.Programs[k].Gone ?? ms);
            }
        }
        if (dirty) Store();
        return changes;
    }

    /// <summary>同一端口上，除了这个槽关注的程序以外的监听。</summary>
    private static List<PortRow> Holders(Snapshot now, Slot s) =>
        [.. now.Rows.Where(r => r.IsListener && r.Port == s.Port && r.Proto == s.Proto && !Same(r.Process.ProgramKey, s.Item.Program!))];

    /// <returns>要存盘的内容有没有变。</returns>
    private static bool Opened(Slot s, List<PortRow> rows, Snapshot now, bool first, bool adding, List<(Slot, WatchChange)> changes)
    {
        long ms = now.AtMs;
        bool was = s.Open, pending = s.Due != null;
        (s.Open, s.Due) = (true, null);
        // 刚走掉的程序还算“原来的”，其中一个重启时不会当成又多了一个。和关闭一样，走了 5 秒以后还有一次扫描看不到才算走了
        var old = s.Programs.Where(p => !was || pending || p.Value.Gone is null || now.PrevMs < p.Value.Gone + ConfirmMs).ToDictionary();
        // 等级高的排前面，通知里说最值得看的那个
        var top = rows.OrderByDescending(r => r.Risk.Level).DistinctBy(r => r.Process.ProgramKey).ToList();
        var added = top.Where(r => Known(r.Process) && !old.Keys.Any(k => Same(k, r.Process.ProgramKey))).ToList();
        string? oldName = old.Count == 0 ? null : string.Join("、", old.Values.Select(v => v.Name).Distinct().Take(3));
        s.Row = added.FirstOrDefault() ?? top[0];

        WatchChange Make(WatchKind kind, string? before, bool quiet = false) =>
            new(kind, s.Proto, s.Port, s.Row.Process.Name, before, s.Row.Process.ProgramKey, s.Row.Risk.Level, s.Row.Key, ms, quiet, first);
        if (adding) { }
        else if (!was) changes.Add((s, Make(WatchKind.Opened, added.Count > 0 ? oldName : null, first)));
        else if (added.Count > 0 && old.Count > 0)
        {
            bool shared = old.Any(o => top.Exists(r => Same(o.Key, r.Process.ProgramKey)));
            changes.Add((s, Make(shared ? WatchKind.Added : WatchKind.Changed, oldName)));
            if (!shared) old = []; // 已经说过换了程序，马上又换回来也要说
        }

        var next = was ? old.ToDictionary(p => p.Key, p => (p.Value.Name, (long?)(p.Value.Gone ?? ms))) : [];
        foreach (var r in top.Where(r => Known(r.Process))) next[r.Process.ProgramKey] = (r.Process.Name, null);
        if (next.Count == 0) next = s.Programs; // 只看到“进程已退出”：沿用原来的
        bool changed = !was || !next.Keys.ToHashSet().SetEquals(s.Programs.Keys);
        s.Programs = next;
        return changed;
    }

    private WatchChange Close(Slot s, long at, bool quiet)
    {
        (s.Open, s.Due) = (false, null);
        if (s.ForProgram) _slots.Remove(s);
        string name = s.Row?.Process.Name ?? string.Join("、", s.Programs.Values.Select(p => p.Name).Distinct().Take(3));
        return new(WatchKind.Closed, s.Proto, s.Port, name, null, s.Programs.Keys.FirstOrDefault() ?? "", RiskLevel.Normal, s.Row?.Key, at, quiet, quiet);
    }

    /// <summary>关注的程序走了，端口还由别的程序开着。</summary>
    private WatchChange Leave(Slot s, List<PortRow> others, long at, bool quiet)
    {
        _slots.Remove(s);
        var by = others.Where(r => Known(r.Process)).OrderByDescending(r => !s.Others.Contains(r.Process.ProgramKey)).ThenByDescending(r => r.Risk.Level).FirstOrDefault();
        return new(WatchKind.Left, s.Proto, s.Port, by?.Process.Name ?? "", s.Item.Name ?? s.Row?.Process.Name ?? "", by?.Process.ProgramKey ?? "", by?.Risk.Level ?? RiskLevel.Normal, (by ?? others[0]).Key, at, quiet, quiet);
    }

    /// <summary>
    /// 同一端口的变化合成一条：按端口关注的说得最全，优先；只按程序关注时，一个走一个来就是换了程序。
    /// </summary>
    private List<WatchChange> Merge(List<(Slot Slot, WatchChange Change)> found)
    {
        if (found.Count == 0) return [];
        var result = new List<WatchChange>();
        foreach (var g in found.GroupBy(f => (f.Change.Proto, f.Change.Port)))
        {
            var (slot, c) = g.OrderBy(f => f.Change.Kind switch { WatchKind.Changed => 0, WatchKind.Added => 1, WatchKind.Opened => 2, WatchKind.Left => 3, _ => 4 }).ThenBy(f => f.Slot.ForProgram).First();
            string Names(Func<WatchChange, string?> of, WatchKind kind) => string.Join("、", g.Where(f => f.Change.Kind == kind).Select(f => of(f.Change)).Distinct().Take(3));
            if (c.Kind == WatchKind.Opened && slot.ForProgram)
            {
                var stay = _slots.Where(s => s.ForProgram && s.Open && s.Due is null && (s.Proto, s.Port) == g.Key && !g.Any(f => f.Slot == s)).Select(s => s.Item.Name).OfType<string>().Distinct().Take(3).ToList();
                if (Names(x => x.Old, WatchKind.Left) is { Length: > 0 } left) c = c with { Kind = WatchKind.Changed, Old = left, Quiet = false };
                else if (stay.Count > 0) c = c with { Kind = WatchKind.Added, Old = string.Join("、", stay), Quiet = false };
            }
            else if (c.Kind == WatchKind.Left)
            {
                // 新程序先来、旧程序几秒内才走（例如 IPv4 和 IPv6 先后换手）：来的时候已经说过了
                if (_added.TryGetValue(g.Key, out long told) && c.Tick - told <= ConfirmMs) continue;
                c = c with { Old = Names(x => x.Old, WatchKind.Left) };
            }
            else if (c.Kind == WatchKind.Closed && slot.ForProgram) c = c with { Name = Names(x => x.Name, WatchKind.Closed) };
            if (c.Kind == WatchKind.Added) _added[g.Key] = c.Tick;
            result.Add(c);
        }
        return result;
    }

    /// <summary>进程已退出、来不及读信息的，身份不明，不拿来比较。</summary>
    private static bool Known(ProcInfo p) => !p.Exited || p.Path != null;

    /// <summary>读不到完整路径的只有名字，这时只比名字。</summary>
    private static bool Same(string a, string b)
    {
        const string NameOnly = "name:";
        if (a == b) return true;
        bool na = a.StartsWith(NameOnly, StringComparison.Ordinal), nb = b.StartsWith(NameOnly, StringComparison.Ordinal);
        static string File(string k, bool n) => n ? k[NameOnly.Length..] : Path.GetFileName(k);
        return na != nb && File(a, na) == File(b, nb);
    }

    /// <summary>这次能不能单独弹。Last 表示这是 10 分钟内的最后一次，要在通知里说明。</summary>
    public (bool Allowed, bool Last) TryToast(WatchChange c, long ms)
    {
        var key = (c.Proto, c.Port, c.Handover);
        if (!_toasts.TryGetValue(key, out var times)) _toasts[key] = times = [];
        times.RemoveAll(t => ms - t >= (long)AlertPolicy.Cooldown.TotalMilliseconds);
        if (times.Count >= ToastLimit) return (false, false);
        times.Add(ms);
        return (true, times.Count == ToastLimit);
    }

    /// <summary>把现在的情况写进要保存的数据。还在等确认的关闭仍记为开着：这时退出，下次启动会显示“没开”。</summary>
    private void Store()
    {
        foreach (var i in data.Items)
            i.Seen = [.. _slots.Where(s => ReferenceEquals(s.Item, i)).Select(s => new WatchSeen { Proto = s.Proto, Port = s.Port, Open = s.Open, Programs = s.Programs.ToDictionary(p => p.Key, p => p.Value.Name) })];
        Dirty = true;
    }

    /// <summary>保存用的副本：列表和其中各项不会再被改动。</summary>
    public WatchData Copy() => new() { Items = [.. data.Items.Select(i => new WatchItem { Proto = i.Proto, Port = i.Port, Program = i.Program, Name = i.Name, CreatedUtc = i.CreatedUtc, Seen = i.Seen })] };

    /// <summary>设置页里的状态说明。</summary>
    public Msg Status(WatchItem item)
    {
        var slots = _slots.Where(s => ReferenceEquals(s.Item, item)).ToList();
        if (!_started) return new("WatchStatusWait");
        if (item.Program != null)
            return slots.Count == 0 ? new("WatchStatusNoPorts")
                : new("WatchStatusPorts", new Msg("", [.. slots.OrderBy(s => s.Proto).ThenBy(s => s.Port).Take(8).SelectMany((s, n) => new object[] { n == 0 ? "" : ", ", $"{(s.Proto == Proto.Tcp ? "TCP" : "UDP")} {s.Port}" })]), slots.Count);
        var one = slots[0];
        string names = WatchChange.Shown(string.Join("、", one.Programs.Values.Where(p => !one.Open || one.Due != null || p.Gone is null).Select(p => p.Name).Distinct().Take(3)));
        return one.Due != null ? new("WatchStatusPending", names) : one.Open ? new("WatchStatusOpen", names) : names.Length > 0 ? new("WatchStatusClosedWas", names) : new("WatchStatusClosed");
    }
}
