using System.Collections.Concurrent;
using System.Diagnostics;

namespace WinProPort.Core;

/// <summary>同一次扫描里，同一进程在同一端口上打开的一组监听（通常是 IPv4 + IPv6 各一条）。</summary>
/// <param name="Reason">比风险规则更值得先说的原因：程序文件变了、信任失效等。</param>
/// <param name="Settled">签名结果晚于首次告警，这是结果出来后的第二次事件。</param>
/// <param name="Correction">首次已弹过通知，这次需要弹更正。</param>
/// <param name="Version">判断时最新的快照编号；编号更大的快照才比 Rows 新。</param>
public sealed record AlertInfo(IReadOnlyList<PortRow> Rows, DateTime DetectedUtc, AlertDecision Decision, string? Note,
    string? Reason = null, bool Settled = false, bool Correction = false, long Version = 0)
{
    public PortRow Main => Rows[0];
}

/// <summary>“全部标为已知”要处理的端口，在弹确认框之前定下来。确认期间新出现的端口不在内。</summary>
public sealed class AckPlan
{
    internal sealed record Item(EndpointKey Key, KnownEntry Known, int Revision, string? FileNote, RiskLevel Level);
    internal readonly List<Item> Items = [];
    public int Count => Items.Count;
    public int High => Items.Count(i => i.Level == RiskLevel.High);
    /// <summary>“留意”以上的数量，包括“可疑”。</summary>
    public int Notable => Items.Count(i => i.Level >= RiskLevel.Medium);
    /// <summary>签名还没查完、等级可能还会升高的数量。</summary>
    public int Checking { get; internal set; }
}

/// <summary>
/// 监控核心。扫描在专用低开销线程上进行，签名校验在线程池，任何工作都不在界面线程执行。
/// 对外只发布不可变数据；事件在后台线程触发。
/// </summary>
public sealed class PortMonitor : IDisposable
{
    private sealed class Entry
    {
        public required EndpointKey Key;
        public required ProcInfo Proc;
        public required string Local, Remote;
        public required BindScope Scope;
        public required DateTime Opened;
        public TcpState State;
        public KnownEntry? Known;
        public PortRow? Row;
        public (SignatureInfo, IReadOnlyList<ServiceRef>, int, TcpState) Stamp;
    }

    private readonly PortTable _ports = new();
    private readonly ProcessTable _procs = new();
    private readonly Func<string, SignatureInfo> _checkSignature;
    private readonly Action<List<RawRow>> _readPorts;
    private readonly AlertPolicy _policy = new();
    private readonly HistoryStore _history;
    private readonly JsonStore<KnownData> _knownStore;
    private readonly KnownPorts _known;
    private readonly AppSettings _settings;
    private readonly Lock _gate = new();
    private readonly Dictionary<EndpointKey, Entry> _entries = [];
    private readonly Dictionary<uint, ProcInfo> _procCache = [];
    private readonly List<RawRow> _raw = new(1024);
    private readonly Dictionary<EndpointKey, TcpState> _current = new(1024);
    private readonly AutoResetEvent _wake = new(false);
    private readonly BlockingCollection<ProcInfo> _sigQueue = [];
    private readonly Thread _thread;
    private readonly Thread[] _sigThreads;
    private HashSet<EndpointKey> _prevKeys = [], _keys = [];
    private int _rulesVersion;
    private bool _firstScan = true, _creatingBaseline;
    private List<AckUndo>? _undo;
    /// <summary>告警判断时已更新过行，下次扫描要重新发布，否则界面会停在旧结论。</summary>
    private bool _republish;
    private volatile bool _stop;
    private long _version;
    private DateTime _nextSave, _nextServices;
    private volatile Snapshot _latest = new(0, DateTime.UtcNow, [], default);

    public event Action<Snapshot>? SnapshotChanged;
    public event Action<AlertInfo>? Alert;
    public event Action<IReadOnlyList<HistoryEvent>>? HistoryAdded;
    /// <summary>已知端口的保存由成功变失败、或由失败恢复时触发。</summary>
    public event Action? KnownSaveChanged { add => _knownStore.SaveStateChanged += value; remove => _knownStore.SaveStateChanged -= value; }
    /// <summary>已知端口没保存成功的原因；正常时为 null。</summary>
    public string? KnownSaveError => _knownStore.SaveError;

    public Snapshot Latest => _latest;
    public DateTime? BaselineUtc { get { lock (_gate) return _known.BaselineUtc; } }
    /// <summary>最近一次扫描出错的说明；正常时为 null。</summary>
    public string? LastError { get; private set; }

    /// <param name="readPorts">仅测试用：代替系统端口表。</param>
    /// <param name="checkSignature">仅测试用：代替真实签名校验。</param>
    public PortMonitor(string dataDir, AppSettings settings, HistoryStore history, Action<List<RawRow>>? readPorts = null, Func<string, SignatureInfo>? checkSignature = null)
    {
        _readPorts = readPorts ?? _ports.Read;
        _checkSignature = checkSignature ?? new SignatureChecker().Check;
        _settings = settings;
        _history = history;
        _knownStore = new(Path.Combine(dataDir, "known.json"));
        var (data, outcome) = _knownStore.Load();
        _known = new(data);
        _creatingBaseline = _known.BaselineUtc is null;
        if (outcome is LoadOutcome.ResetToDefault or LoadOutcome.RecoveredFromBackup)
            Log(new HistoryEvent
            {
                TimeUtc = DateTime.UtcNow, Kind = EventKind.Notice,
                Note = outcome == LoadOutcome.ResetToDefault ? "基线文件损坏且无备份，已用当前端口重建基线，请留意现有端口" : "基线文件损坏，已从备份恢复",
            });
        _thread = new(Loop) { IsBackground = true, Name = "PortScan" };
        _sigThreads = [.. Enumerable.Range(0, 2).Select(i => new Thread(SignatureLoop) { IsBackground = true, Name = "Signature" + i, Priority = ThreadPriority.BelowNormal })];
    }

    public void Start()
    {
        Log(new HistoryEvent { TimeUtc = DateTime.UtcNow, Kind = EventKind.MonitorStarted, Note = "WinProPort 开始监控" });
        _thread.Start();
        foreach (var t in _sigThreads) t.Start();
    }

    // ---------- 扫描 ----------

    private void Loop()
    {
        var clock = Stopwatch.StartNew();
        while (!_stop)
        {
            long started = clock.ElapsedMilliseconds;
            try { Scan(); LastError = null; }
            catch (Exception e)
            {
                if (LastError != e.Message) DiagLog.Write("扫描失败：" + e);
                LastError = e.Message;
            }
            long wait = _settings.ScanSeconds * 1000L - (clock.ElapsedMilliseconds - started);
            _wake.WaitOne((int)Math.Clamp(wait, 50, 10000));
        }
    }

    private void Scan()
    {
        long t0 = Stopwatch.GetTimestamp();
        var now = DateTime.UtcNow;
        var events = new List<HistoryEvent>();
        List<Entry> opened = [], quiet = [];
        Snapshot? publish = null;
        lock (_gate)
        {
            // 顺序很重要：先端口表后进程表。若 PID 在两者之间被复用，新进程的启动时间会晚于 now。
            _readPorts(_raw);
            _procs.Refresh();
            bool newService = false;
            _current.Clear();
            _keys.Clear();
            foreach (var row in _raw)
            {
                var proc = Resolve(row.Key.Pid, now, ref newService);
                var key = new EndpointKey(row.Key, proc.Id.StartTime, row.IsListener);
                _current[key] = row.State;
                _keys.Add(key);
            }

            var (added, removed) = DiffEngine.Compare(_prevKeys, _keys);
            (_prevKeys, _keys) = (_keys, _prevKeys);
            foreach (var k in removed)
            {
                if (!_entries.Remove(k, out var e) || !k.Listener) continue;
                if (e.Known is { } known) known.LastSeenUtc = now;
                if (IsSystemUdpNoise(e))
                {
                    if (e.Known is { Baseline: false } k2) _known.Remove(k2.Key);
                    continue;
                }
                events.Add(ToEvent(e.Row!, EventKind.Closed, now, "持续 " + Duration(now - e.Opened)));
            }
            foreach (var k in added)
            {
                var e = Create(k, now);
                _entries[k] = e;
                if (k.Listener)
                {
                    opened.Add(e);
                    newService |= e.Proc.Services.Count > 0;
                }
            }
            if (newService || now >= _nextServices)
            {
                RefreshServices();
                _nextServices = now.AddMinutes(1);
            }

            bool changed = _firstScan || _republish || added.Count > 0 || removed.Count > 0;
            _republish = false;
            foreach (var (k, state) in _current)
            {
                var e = _entries[k];
                e.State = state;
                changed |= Evaluate(e);
            }
            foreach (var dead in _procCache.Keys.Where(p => !_procs.TryGetStart(p, out _) && p != 0 && !_raw.Exists(r => r.Key.Pid == p)).ToList())
                _procCache.Remove(dead);

            if (_creatingBaseline)
            {
                _known.SetBaseline(now);
                events.Add(new() { TimeUtc = now, Kind = EventKind.Notice, Note = $"已把当前 {opened.Count} 个监听端口记为基线；其中的高风险项仍会标出" });
                _creatingBaseline = false;
                (quiet, opened) = (opened, []); // 不告警，但要等签名结果记下程序文件的身份
            }
            // 启动时已在基线/已确认的端口不算事件，只核对程序文件有没有在未监控期间被换掉
            else if (_firstScan)
            {
                quiet = opened.FindAll(e => e.Known!.IsKnown);
                opened.RemoveAll(quiet.Contains);
            }
            if (changed)
                publish = _latest = new(++_version, now, [.. _entries.Values.Select(e => e.Row!)], Stopwatch.GetElapsedTime(t0));
        }

        Log(events);
        if (publish != null) SnapshotChanged?.Invoke(publish);
        bool startup = _firstScan;
        _firstScan = false;
        foreach (var (entries, isQuiet) in new[] { (opened, false), (quiet, true) })
            foreach (var group in entries.GroupBy(e => (e.Key.Raw.Proto, e.Key.Raw.LocalPort, e.Proc.Id)))
            {
                var list = group.OrderByDescending(e => e.Scope).ThenBy(e => e.Key.Raw.V6).ToList();
                _ = Task.Run(() => RaiseAsync(list, now, startup, isQuiet));
            }
        if (now >= _nextSave) SaveKnown(now);
    }

    private ProcInfo Resolve(uint pid, DateTime tableTime, ref bool newService)
    {
        bool alive = _procs.TryGetStart(pid, out long start);
        _procCache.TryGetValue(pid, out var cached);
        // 进程已退出但端口还在（句柄被子进程继承）：保留原来的归属
        if (!alive && cached != null) return cached;
        if (alive && pid is not (0 or 4) && start - tableTime.ToFileTimeUtc() is > 0 and < 50_000_000)
        {
            alive = false;
            start = 0;
        }
        if (cached != null && cached.Id.StartTime == start) return cached;

        ProcInfo p;
        if (pid == 0)
            p = new() { Id = new(0, 0), Name = "无归属进程", PathNote = "连接已断开，由系统收尾，不属于任何程序", ParentText = "不适用", Exited = true, Signature = new(SignatureState.NotApplicable) };
        else if (pid == 4)
            p = new() { Id = new(4, start), Name = "System", PathNote = "Windows 内核，没有对应的程序文件", ParentText = "无", Signature = new(SignatureState.NotApplicable, Detail: "Windows 内核") };
        else if (!alive)
            p = new() { Id = new(pid, 0), Name = "进程已退出", PathNote = "进程在读取信息前已退出", ParentText = "未知", Exited = true, Signature = new(SignatureState.NotApplicable) };
        else
        {
            string name = _procs.NameOf(pid);
            string? path = ProcessTable.PathOf(pid);
            // 映像名对不上说明 PID 刚被复用，宁可写读不到也不张冠李戴
            if (path != null && !Path.GetFileName(path).Equals(name, StringComparison.OrdinalIgnoreCase)) path = null;
            string parent = _procs.ParentText(pid);
            p = new() { Id = new(pid, start), Name = name.Length > 0 ? name : "需要管理员权限", Path = path, PathNote = path is null ? "需要管理员权限" : "", ParentText = parent };
            if (path is null) p.Signature = new(SignatureState.AccessDenied);
            else _sigQueue.Add(p);
            newService |= name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) || parent.StartsWith("services.exe", StringComparison.OrdinalIgnoreCase);
        }
        return _procCache[pid] = p;
    }

    private void RefreshServices()
    {
        var map = ServiceTable.Read();
        foreach (var p in _procCache.Values)
        {
            IReadOnlyList<ServiceRef> next = map.TryGetValue(p.Id.Pid, out var s) ? s : [];
            if (!next.SequenceEqual(p.Services)) p.Services = next;
        }
    }

    private Entry Create(EndpointKey k, DateTime now)
    {
        var r = k.Raw;
        string local = AddressText.ToAddress(r.V6, r.Local, r.LocalScope).ToString();
        string remote = k.Listener ? "—" : r.V6
            ? $"[{AddressText.ToAddress(true, r.Remote, r.RemoteScope)}]:{r.RemotePort}"
            : $"{AddressText.ToAddress(false, r.Remote, 0)}:{r.RemotePort}";
        var e = new Entry
        {
            Key = k, Proc = _procCache[r.Pid], Local = local, Remote = remote, Opened = now,
            Scope = AddressText.ScopeOf(r.V6, r.Local),
        };
        if (k.Listener)
        {
            var kk = new KnownKey(r.Proto, r.LocalPort, e.Scope, e.Proc.ProgramKey);
            e.Known = _known.Find(kk) ?? _known.Add(kk, now, _creatingBaseline);
        }
        return e;
    }

    /// <summary>仅在签名、服务、规则或状态变化时重算；返回是否产生了新行。</summary>
    private bool Evaluate(Entry e, SignatureInfo? known = null)
    {
        var sig = known ?? e.Proc.Signature;
        var stamp = (sig, e.Proc.Services, _rulesVersion, e.State);
        if (e.Row != null && ReferenceEquals(e.Stamp.Item1, sig) && ReferenceEquals(e.Stamp.Item2, stamp.Services)
            && e.Stamp.Item3 == _rulesVersion && e.Stamp.Item4 == e.State) return false;
        e.Stamp = stamp;
        var raw = e.Key.Raw;
        var risk = RiskEngine.Evaluate(new(raw.Proto, raw.LocalPort, e.Scope, e.Key.Listener, e.Proc.Name, e.Proc.Path, sig, e.Proc.IsKernel, e.Proc.Exited, e.Known?.FileNote));
        bool trusted = _settings.Trust.Exists(t => t.Matches(raw.Proto, raw.LocalPort, e.Scope, e.Proc.ProgramKey, sig));
        e.Row = new(e.Key, e.State, e.Local, e.Remote, e.Scope, e.Proc, sig, string.Join("、", e.Proc.Services),
            e.Known?.FirstSeenUtc ?? e.Opened, e.Opened, risk, e.Known is { IsKnown: false } && !trusted, e.Known?.Baseline == true, trusted);
        return true;
    }

    // ---------- 告警 ----------

    /// <summary>新端口最多等这么久的签名结果就先告警；有匹配的信任规则时多等一会儿以免误弹。</summary>
    private const int SignatureWaitMs = 400, TrustedWaitMs = 600, StartupWaitMs = 5000;

    /// <param name="quiet">启动时就在的已知端口：只核对程序文件，没变就不产生任何事件。</param>
    private async Task RaiseAsync(List<Entry> group, DateTime detected, bool startup, bool quiet)
    {
        try
        {
            var proc = group[0].Proc;
            if (!quiet && proc.Signature.State == SignatureState.Pending)
            {
                // 不等排队：新端口立即单独校验
                _ = Task.Run(() => CheckSignature(proc));
                bool maybeTrusted;
                lock (_gate) maybeTrusted = group.Exists(e => _settings.Trust.Exists(t => t.Targets(e.Key.Raw.Proto, e.Key.Raw.LocalPort, proc.ProgramKey) && !t.IsWider(e.Scope)));
                await Task.WhenAny(proc.SignatureReady, Task.Delay(startup ? StartupWaitMs : maybeTrusted ? TrustedWaitMs : SignatureWaitMs)).ConfigureAwait(false);
            }
            else if (quiet) await proc.SignatureReady.ConfigureAwait(false);

            var first = Judge(group, detected, startup, quiet, null);
            if (first?.Pending != true) return;
            // 签名还没出结果：已先告警，等结果出来再补记历史，必要时更正。端口此时可能已经关闭，照样处理
            await proc.SignatureReady.ConfigureAwait(false);
            Judge(group, detected, startup, quiet, first);
        }
        catch (Exception e) { DiagLog.Write("告警处理失败：" + e); }
    }

    /// <param name="Decision">整组的结论。</param>
    /// <param name="Each">每一行各自的结论。</param>
    private sealed record Verdict(bool Pending, AlertDecision Decision, IReadOnlyList<AlertDecision> Each, string? Reason, IReadOnlyList<PortRow> Rows);

    /// <summary>不论风险等级都要提醒的原因：文件身份有疑问、信任失效、监听范围变大。没有则为 null。</summary>
    private string? SpecialReason(Entry e, SignatureInfo sig)
    {
        var known = e.Known!;
        if (known.FileNote is { } fileNote) return fileNote;
        if (e.Row!.Trusted) return null;
        var raw = e.Key.Raw;
        if (_settings.Trust.Exists(t => t.IsWider(e.Scope) && t.MatchesFile(raw.Proto, raw.LocalPort, e.Proc.ProgramKey, sig)))
            return $"监听范围比信任时更大（现在是{AddressText.ScopeLabel(e.Scope)}），原来的信任不再适用";
        if (known.IsKnown) return null;
        if (sig.State != SignatureState.Pending && _settings.Trust.Exists(t => t.Targets(raw.Proto, raw.LocalPort, e.Proc.ProgramKey) && !t.MatchesFile(raw.Proto, raw.LocalPort, e.Proc.ProgramKey, sig)))
            return (sig.State is SignatureState.AccessDenied or SignatureState.FileMissing ? "读不到程序文件，无法确认是否和信任时相同" : "程序文件和信任时不同") + "，原来的信任不再适用";
        return _known.WidenedFrom(known) is { } from ? $"监听范围比以前更大（以前是{AddressText.ScopeLabel(from)}，现在是{AddressText.ScopeLabel(e.Scope)}）" : null;
    }

    /// <param name="first">null 表示首次判断；否则是签名出结果之后的第二次判断。</param>
    private Verdict? Judge(List<Entry> group, DateTime detected, bool startup, bool quiet, Verdict? first)
    {
        var rows = new List<PortRow>();
        var events = new List<HistoryEvent>();
        var notes = new List<string>();
        var each = new List<AlertDecision>();
        long version;
        var decision = AlertDecision.SilentKnown;
        string? reason = null;
        bool noise, pending;
        lock (_gate)
        {
            var now = DateTime.UtcNow;
            var sig = group[0].Proc.Signature; // 只取一次，保证整组用同一个结果判断
            pending = sig.State == SignatureState.Pending;
            version = _version;
            if (startup) notes.Add("WinProPort 启动时发现，可能在未监控期间打开");
            // 同组可能共用一条已知记录，因此先全部核对，再逐个判断
            var notesBefore = group.ConvertAll(e => (e.Known!.FileNote, e.Known.Acked));
            var doubtful = group.Select(e => e.Known!).Distinct().Where(k => k.CheckFile(sig) is FileCheck.Changed or FileCheck.Unverifiable && k.LastAlertUtc is null).ToHashSet();
            _known.Dirty = true;
            if (!group.ConvertAll(e => (e.Known!.FileNote, e.Known.Acked)).SequenceEqual(notesBefore)) _rulesVersion++; // 说明变了才让其他行重算
            if (_stop || (quiet && doubtful.Count == 0)) return null;

            for (int i = 0; i < group.Count; i++)
            {
                var e = group[i];
                var known = e.Known!;
                var raw = e.Key.Raw;
                _republish |= Evaluate(e, sig);
                if (!known.Acked && known.FileNote is null && IsServiceDynamicPort(e))
                {
                    known.Acknowledge(sig);
                    _rulesVersion++;
                    notes.Add("系统服务的动态端口变化，自动视为已知");
                    _republish |= Evaluate(e, sig);
                }
                string? special = SpecialReason(e, sig);
                reason ??= special;

                AlertDecision Ask() => _policy.Decide(now, raw.Proto, raw.LocalPort, e.Proc.ProgramKey, known, e.Row!.Trusted, e.Row.Risk.Level, pending, _settings.NotifyAllPorts, special != null);
                AlertDecision d;
                if (first is null)
                    // 上次运行时已经提醒过、至今仍开着的端口，重启本程序不再弹一遍
                    d = startup && known.LastAlertUtc != null ? AlertDecision.SilentCooldown : Ask();
                else if (e.Row!.Trusted) d = AlertDecision.SilentTrusted;
                else if (doubtful.Contains(known)) d = Ask();
                else if (first.Decision == AlertDecision.Popup)
                    d = (e.Row.Risk.Level >= RiskLevel.Medium && e.Row.Risk.Level > first.Rows[i].Risk.Level) || (special != null && first.Reason is null) ? AlertDecision.Popup : AlertDecision.SilentSettled;
                else
                    // 首次因为等级（当时还是临时的）没弹：现在达到“留意”或发现特别原因，就补上首次通知
                    d = first.Each[i] is AlertDecision.SilentLow or AlertDecision.SilentUdpBurst && AlertPolicy.IsNotable(e.Row.Risk.Level, special != null) ? Ask() : AlertDecision.SilentSettled;
                each.Add(d);
                if (i == 0 || d == AlertDecision.Popup || (d == AlertDecision.SilentLow && decision != AlertDecision.Popup)) decision = d;
                rows.Add(e.Row!);
            }
            noise = group.TrueForAll(IsSystemUdpNoise);
            if (reason != null) notes.Add(reason);
            bool correction = first?.Decision == AlertDecision.Popup && decision == AlertDecision.Popup;
            if (pending) notes.Add("签名检查中，结果出来后会补记");
            foreach (var row in rows)
            {
                string? note = notes.Count == 0 ? null : string.Join("；", notes);
                if (first != null)
                    note = $"签名检查完成：{row.Signature.Label}，风险 {row.Risk.Label}" + (note is null ? "" : "；" + note)
                        + (correction ? "；已补发更正通知" : "") + (_entries.ContainsKey(row.Key) ? "" : "；端口此时已关闭");
                events.Add(ToEvent(row, first is null ? EventKind.Opened : EventKind.Verified, first is null ? detected : now, note) with { Alerted = decision == AlertDecision.Popup });
            }
        }
        _wake.Set(); // 立刻重扫一次，把签名/风险结果推给界面
        if (!noise) Log(events);
        Alert?.Invoke(new(rows, detected, decision, notes.Count == 0 ? null : string.Join("；", notes), reason, first != null, first?.Decision == AlertDecision.Popup && decision == AlertDecision.Popup, version));
        return new(pending, decision, each, reason, rows);
    }

    private void CheckSignature(ProcInfo p)
    {
        try { p.Signature = _checkSignature(p.Path!); }
        catch (Exception e)
        {
            p.Signature = new(SignatureState.AccessDenied, Detail: e.Message);
            DiagLog.Write("签名校验异常：" + e.Message);
        }
    }

    /// <summary>
    /// lsass、svchost 等系统服务每次重启都会换动态端口。仅当程序在系统目录、签名有效、
    /// 基线里本来就使用动态端口时才自动视为已知，否则照常告警。
    /// </summary>
    private bool IsServiceDynamicPort(Entry e) =>
        e.Key.Raw.LocalPort >= AlertPolicy.DynamicPortStart && e.Proc.Path is { } p
        && (e.Proc.Services.Count > 0 || RiskEngine.IsSystemName(e.Proc.Name)) && RiskEngine.IsInSystemLocation(e.Proc.Name, p)
        && e.Row!.Signature.State == SignatureState.Valid && e.Row.Risk.Level <= RiskLevel.Low
        && _known.HasBaselineDynamicPort(e.Key.Raw.Proto, e.Scope, e.Proc.ProgramKey);

    /// <summary>
    /// DNS 客户端等系统服务每小时会换上千个临时 UDP 端口。身份已核实的这类端口不写历史，
    /// 否则几小时就会把真正有用的记录挤掉。界面里仍然能看到它们。
    /// </summary>
    private bool IsSystemUdpNoise(Entry e) => e.Key.Raw.Proto == Proto.Udp && e.Row != null && IsServiceDynamicPort(e);

    private void SignatureLoop()
    {
        foreach (var p in _sigQueue.GetConsumingEnumerable())
        {
            if (_stop) return;
            if (p.Signature.State != SignatureState.Pending) continue;
            CheckSignature(p);
            if (_sigQueue.Count % 8 == 0) _wake.Set();
        }
    }

    // ---------- 用户操作 ----------

    public void Acknowledge(IEnumerable<PortRow> rows)
    {
        lock (_gate)
        {
            foreach (var r in rows)
                if (_known.Find(new(r.Proto, r.Port, r.Scope, r.Process.ProgramKey)) is { } k) k.Acknowledge(r.Signature);
            Touch();
        }
    }

    /// <summary>列出现在所有“新增”端口，供确认框显示数量。只读，不改任何东西。</summary>
    public AckPlan PlanAcknowledgeAll()
    {
        var plan = new AckPlan();
        lock (_gate)
            foreach (var e in _entries.Values)
            {
                if (e.Known is not { } k) continue;
                Reevaluate(e);
                if (!e.Row!.IsNew) continue;
                plan.Items.Add(new(e.Key, k, k.AckRevision, k.FileNote, e.Row.Risk.Level));
                if (e.Row.Risk.Provisional) plan.Checking++;
            }
        return plan;
    }

    /// <summary>
    /// 按确认过的清单标为已知，并记下撤销信息。确认期间已关闭、风险升高、文件出现疑问或被单独处理过的端口跳过，
    /// 因为用户确认的不是现在这个状态。
    /// </summary>
    /// <returns>标记的和跳过的端口数。</returns>
    public (int Done, int Skipped) AcknowledgeAll(AckPlan plan)
    {
        lock (_gate)
        {
            var undo = new List<AckUndo>();
            int skipped = 0;
            foreach (var group in plan.Items.GroupBy(i => i.Known)) // IPv4、IPv6 等多行可能共用一条已知记录
            {
                var items = group.ToList();
                var k = group.Key;
                var sigs = new List<SignatureInfo>();
                foreach (var i in items)
                    if (_entries.TryGetValue(i.Key, out var e))
                    {
                        Reevaluate(e);
                        if (e.Row!.Risk.Level <= i.Level) sigs.Add(e.Row.Signature);
                    }
                if (sigs.Count < items.Count || k.AckRevision != items[0].Revision || k.FileNote != items[0].FileNote) { skipped += items.Count; continue; }
                undo.Add(new(k, sigs.Find(s => s.State != SignatureState.Pending) ?? sigs[0], items.Count));
            }
            if (undo.Count > 0)
            {
                _undo = undo;
                Touch();
            }
            return (undo.Sum(u => u.Rows), skipped);
        }
    }

    /// <summary>有没有可以撤销的“全部标为已知”。</summary>
    public bool CanUndoAcknowledgeAll { get { lock (_gate) return _undo != null; } }

    /// <summary>撤销最近一次“全部标为已知”，只还原那一次改动的记录。</summary>
    /// <returns>还原的端口数，以及因为之后又有别的操作而保持现状的端口数。</returns>
    public (int Restored, int Kept) UndoAcknowledgeAll()
    {
        lock (_gate)
        {
            if (_undo is not { } undo) return default;
            _undo = null;
            int restored = undo.Where(u => u.Revert(_known)).Sum(u => u.Rows);
            Touch();
            return (restored, undo.Sum(u => u.Rows) - restored);
        }
    }

    /// <summary>用最新的签名结果更新这一行，并保证下次扫描把它推给界面。</summary>
    private void Reevaluate(Entry e) => _republish |= Evaluate(e);

    public void AddTrust(TrustRule rule)
    {
        lock (_gate)
        {
            _settings.Trust.RemoveAll(t => t.Proto == rule.Proto && t.Port == rule.Port && t.Program == rule.Program);
            _settings.Trust.Add(rule);
            Touch();
        }
    }

    /// <summary>取消信任：移除所有覆盖该行的规则。</summary>
    public void RemoveTrust(PortRow row)
    {
        lock (_gate)
        {
            _settings.Trust.RemoveAll(t => t.Targets(row.Proto, row.Port, row.Process.ProgramKey) && !t.IsWider(row.Scope));
            Touch();
        }
    }

    public void RemoveTrust(TrustRule rule)
    {
        lock (_gate) { _settings.Trust.Remove(rule); Touch(); }
    }

    public List<TrustRule> TrustRules() { lock (_gate) return [.. _settings.Trust]; }

    /// <summary>在锁内保存设置，避免与信任列表修改并发。</summary>
    /// <returns>是否真的写进了磁盘。失败时内存里的设置不变，继续生效。</returns>
    public bool SaveSettings(JsonStore<AppSettings> store) { lock (_gate) return store.Save(_settings); }

    /// <summary>把当前所有监听端口重新记为基线。</summary>
    public void ResetBaseline()
    {
        var now = DateTime.UtcNow;
        lock (_gate)
        {
            _known.Clear();
            _undo = null; // 记录已全部重建，没有可还原的了
            foreach (var e in _entries.Values.Where(e => e.Key.Listener))
            {
                var kk = new KnownKey(e.Key.Raw.Proto, e.Key.Raw.LocalPort, e.Scope, e.Proc.ProgramKey);
                e.Known = _known.Find(kk) ?? _known.Add(kk, now, true);
                e.Known.Acknowledge(e.Proc.Signature);
            }
            _known.SetBaseline(now);
            Touch();
        }
        Log(new HistoryEvent { TimeUtc = now, Kind = EventKind.Action, Note = "已重新记录基线" });
    }

    private void Touch()
    {
        _rulesVersion++;
        _known.Dirty = true;
        _nextSave = default;
        _wake.Set();
    }

    /// <summary>记录一次和具体进程无关的操作，例如解封没有程序在用的端口。</summary>
    public void LogAction(Proto proto, ushort port, string note) =>
        Log(new HistoryEvent { TimeUtc = DateTime.UtcNow, Kind = EventKind.Action, Proto = proto, Port = port, Note = note });

    public void LogAction(PortRow row, string note) =>
        Log(ToEvent(row, EventKind.Action, DateTime.UtcNow, note));

    // ---------- 杂项 ----------

    private static HistoryEvent ToEvent(PortRow r, EventKind kind, DateTime time, string? note) => new()
    {
        TimeUtc = time, Kind = kind, Proto = r.Proto, Address = r.LocalAddress, Port = r.Port, Name = r.Process.Name, Pid = r.Process.Id.Pid,
        Path = r.Process.PathOrNote, Publisher = r.Signature.Label, Services = r.ServicesText.Length > 0 ? r.ServicesText : null,
        Risk = r.Risk.Provisional && r.Risk.Level < RiskLevel.Medium ? null : r.Risk.Level, Checking = r.Risk.Provisional ? true : null, Note = note,
    };

    private static string Duration(TimeSpan t) =>
        t.TotalSeconds < 60 ? $"{Math.Max(0, t.TotalSeconds):0} 秒" : t.TotalMinutes < 60 ? $"{t.TotalMinutes:0} 分钟" : $"{t.TotalHours:0.#} 小时";

    private void Log(HistoryEvent e) => Log([e]);

    private void Log(IReadOnlyList<HistoryEvent> events)
    {
        if (events.Count == 0) return;
        _history.Append(events);
        HistoryAdded?.Invoke(events);
    }

    private void SaveKnown(DateTime now)
    {
        _nextSave = now.AddSeconds(10);
        lock (_gate)
        {
            if (!_known.Dirty) return;
            _known.Dirty = !_knownStore.Save(_known.ToData());
        }
    }

    public void Dispose()
    {
        if (_stop) return;
        _stop = true;
        _wake.Set();
        _sigQueue.CompleteAdding();
        if (_thread.IsAlive && !_thread.Join(3000)) return;
        var now = DateTime.UtcNow;
        lock (_gate)
        {
            foreach (var e in _entries.Values) if (e.Known is { } k) k.LastSeenUtc = now;
            _known.Dirty = true;
        }
        SaveKnown(now);
        Log(new HistoryEvent { TimeUtc = now, Kind = EventKind.MonitorStopped, Note = "WinProPort 已退出，之后到下次启动前的端口变化没有记录" });
        _ports.Dispose();
        _procs.Dispose();
    }
}
