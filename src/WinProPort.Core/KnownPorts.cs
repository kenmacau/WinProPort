namespace WinProPort.Core;

public sealed record KnownKey(Proto Proto, ushort Port, BindScope Scope, string Program);

public sealed class KnownEntry
{
    public Proto Proto { get; set; }
    public ushort Port { get; set; }
    public BindScope Scope { get; set; }
    public string Program { get; set; } = "";
    public DateTime FirstSeenUtc { get; set; }
    public DateTime LastSeenUtc { get; set; }
    public DateTime? LastAlertUtc { get; set; }
    public bool Baseline { get; set; }
    /// <summary>用户已确认，或属于基线：不再算“新增”，也不再弹通知。</summary>
    public bool Acked { get; set; }
    public KnownKey Key => new(Proto, Port, Scope, Program);
}

public sealed class KnownData
{
    public DateTime? BaselineUtc { get; set; }
    public List<KnownEntry> Entries { get; set; } = [];
}

/// <summary>见过的监听端口。同一程序、同一端口，从“仅本机”变成“对外开放”算新的一项。</summary>
public sealed class KnownPorts
{
    public const int MaxEntries = 4000;
    private readonly Dictionary<KnownKey, KnownEntry> _map = [];
    public DateTime? BaselineUtc { get; private set; }
    public bool Dirty { get; set; }
    public int Count => _map.Count;

    public KnownPorts(KnownData data)
    {
        BaselineUtc = data.BaselineUtc;
        foreach (var e in data.Entries ?? [])
            if (e is { Program.Length: > 0 }) _map[e.Key] = e;
    }

    public KnownEntry? Find(KnownKey key) => _map.GetValueOrDefault(key);

    public KnownEntry Add(KnownKey k, DateTime now, bool baseline)
    {
        var e = new KnownEntry
        {
            Proto = k.Proto, Port = k.Port, Scope = k.Scope, Program = k.Program,
            FirstSeenUtc = now, LastSeenUtc = now, Baseline = baseline, Acked = baseline,
        };
        _map[k] = e;
        Dirty = true;
        return e;
    }

    public void Remove(KnownKey k) { if (_map.Remove(k)) Dirty = true; }

    public void SetBaseline(DateTime now) { BaselineUtc = now; Dirty = true; }

    public void Clear() { _map.Clear(); BaselineUtc = null; Dirty = true; }

    /// <summary>该程序在基线里是否本来就用动态端口（系统服务重启后端口号会变）。</summary>
    public bool HasBaselineDynamicPort(Proto proto, BindScope scope, string program) =>
        _map.Values.Any(e => e.Baseline && e.Port >= AlertPolicy.DynamicPortStart && e.Proto == proto && e.Scope == scope && e.Program == program);

    public KnownData ToData()
    {
        if (_map.Count > MaxEntries)
            foreach (var old in _map.Values.OrderBy(e => e.Baseline).ThenBy(e => e.LastSeenUtc).Take(_map.Count - MaxEntries * 3 / 4).ToList())
                _map.Remove(old.Key);
        return new() { BaselineUtc = BaselineUtc, Entries = [.. _map.Values] };
    }
}
