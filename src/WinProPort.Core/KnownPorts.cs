namespace WinProPort.Core;

public sealed record KnownKey(Proto Proto, ushort Port, BindScope Scope, string Program);

/// <summary>核对“这次打开端口的程序文件”和“上次记录的”是否同一个。</summary>
public enum FileCheck
{
    /// <summary>签名还没查完，不下结论。</summary>
    Pending,
    Same,
    /// <summary>以前没有记录（新端口、旧版数据），这次补记。</summary>
    Recorded,
    Changed,
    /// <summary>读不到文件，无法确认是否相同。</summary>
    Unverifiable,
}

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
    /// <summary>程序文件的身份：签名有效时记发布者，否则记 SHA256。都为空表示还没记录（旧版数据或签名未查完）。</summary>
    public string? Publisher { get; set; }
    public string? Sha256 { get; set; }
    /// <summary>记录时就读不到文件；以后仍读不到不算变化。</summary>
    public bool Unreadable { get; set; }
    /// <summary>文件身份有疑问的说明；用户确认后清除。</summary>
    public string? FileNote { get; set; }
    /// <summary>用户确认的次数，只在内存里。用来判断确认框或撤销期间有没有别的确认操作。</summary>
    internal int AckRevision;
    [System.Text.Json.Serialization.JsonIgnore] public KnownKey Key => new(Proto, Port, Scope, Program);
    /// <summary>用户认可且文件身份没有疑问，才算真正“已知”。</summary>
    [System.Text.Json.Serialization.JsonIgnore] public bool IsKnown => Acked && FileNote is null;

    // 下面三句会写进 known.json，并用来比对，是固定的存储内容：不翻译、不改字。显示时用 NoteMsg
    public const string ChangedNote = "程序文件和上次不同";
    public const string UnreadableNote = "读不到程序文件，无法确认是否和上次相同";
    public const string LateNote = "上次没能读到程序文件，无法确认是否和这次相同";
    public static Msg NoteMsg(string note) => note switch
    {
        ChangedNote => new("NoteFileChanged"), UnreadableNote => new("NoteFileUnreadable"), LateNote => new("NoteFileLate"), _ => Msg.Raw(note),
    };

    private static bool Readable(SignatureInfo s) => s.State == SignatureState.Valid || (s.State is SignatureState.Unsigned or SignatureState.Invalid && s.Sha256 != null);

    private void Record(SignatureInfo s)
    {
        Unreadable = !Readable(s);
        Publisher = s.State == SignatureState.Valid ? s.Publisher ?? "" : null;
        Sha256 = Unreadable || Publisher != null ? null : s.Sha256;
    }

    /// <summary>用这次的签名结果核对文件身份，并更新记录。同一发布者的升级算同一个程序。</summary>
    public FileCheck CheckFile(SignatureInfo s)
    {
        if (s.State == SignatureState.Pending) return FileCheck.Pending;
        if (s.State == SignatureState.NotApplicable) return FileCheck.Same; // 内核或已退出的进程，没有文件可比
        bool recorded = Publisher != null || Sha256 != null;
        if (!Readable(s))
        {
            if (!recorded) { Unreadable = true; return FileCheck.Recorded; }
            if (FileNote is null) (FileNote, LastAlertUtc) = (UnreadableNote, null);
            return FileCheck.Unverifiable;
        }
        if (!recorded)
        {
            bool doubt = Unreadable && Acked && s.State != SignatureState.Valid;
            Record(s);
            if (!doubt) return FileCheck.Recorded;
            (Acked, FileNote, LastAlertUtc) = (false, LateNote, null);
            return FileCheck.Unverifiable;
        }
        if (s.State == SignatureState.Valid ? Publisher == (s.Publisher ?? "") : Sha256 == s.Sha256)
        {
            if (FileNote == UnreadableNote) FileNote = null; // 又读到了，确实没变
            return FileCheck.Same;
        }
        Record(s);
        (Acked, Baseline, FileNote, LastAlertUtc) = (false, false, ChangedNote, null);
        return FileCheck.Changed;
    }

    /// <summary>用户确认：以当前文件为准。签名未查完时先不动身份，查完后照常核对。</summary>
    public void Acknowledge(SignatureInfo s)
    {
        (Acked, FileNote) = (true, null);
        AckRevision++;
        if (s.State is not (SignatureState.Pending or SignatureState.NotApplicable)) Record(s);
    }
}

/// <summary>“全部标为已知”对一条记录的改动，用来撤销。</summary>
internal sealed class AckUndo
{
    private readonly KnownEntry _entry;
    private readonly bool _acked;
    private readonly string? _note;
    private readonly (string?, string?, bool) _before, _after;
    private readonly int _revision;
    /// <summary>这条记录对应界面上的几个端口（例如 IPv4、IPv6 各一个）。</summary>
    public readonly int Rows;

    public AckUndo(KnownEntry e, SignatureInfo sig, int rows)
    {
        (_entry, Rows, _acked, _note, _before) = (e, rows, e.Acked, e.FileNote, Identity(e));
        e.Acknowledge(sig);
        (_revision, _after) = (e.AckRevision, Identity(e));
    }

    private static (string?, string?, bool) Identity(KnownEntry e) => (e.Publisher, e.Sha256, e.Unreadable);

    /// <summary>
    /// 还原到标记之前。记录已被删除或重建、或之后又被确认过，就不动，返回 false。
    /// 之后程序自己核对出的文件疑问要保留，不能被撤销抹掉。
    /// </summary>
    public bool Revert(KnownPorts known)
    {
        if (!ReferenceEquals(known.Find(_entry.Key), _entry) || _entry.AckRevision != _revision) return false;
        _entry.Acked &= _acked;
        if (_entry.FileNote is not null) return true;
        _entry.FileNote = _note;
        // 标记时签名没查完、之后才补记的文件身份保留；其余恢复原样
        if (Identity(_entry) == _after || _before != default) (_entry.Publisher, _entry.Sha256, _entry.Unreadable) = _before;
        return true;
    }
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

    /// <summary>同一程序、同一端口以前只在更小的范围监听过时，返回以前的最大范围；否则为 null。同一次扫描里一起出现的不算变大。</summary>
    public BindScope? WidenedFrom(KnownEntry e)
    {
        BindScope? widest = null;
        foreach (var s in Enum.GetValues<BindScope>())
            if (s != e.Scope && Find(e.Key with { Scope = s }) is { } old && old.FirstSeenUtc < e.FirstSeenUtc) widest = s;
        return widest < e.Scope ? widest : null;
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
