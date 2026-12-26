using System.Collections.Concurrent;
using System.Diagnostics;

namespace WinProPort.Core;

/// <summary>同一次扫描里，同一进程在同一端口上打开的一组监听（通常是 IPv4 + IPv6 各一条）。</summary>
public sealed record AlertInfo(IReadOnlyList<PortRow> Rows, DateTime DetectedUtc, AlertDecision Decision, string? Note)
{
    public PortRow Main => Rows[0];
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
    private readonly SignatureChecker _signatures = new();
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
    private volatile bool _stop;
    private long _version;
    private DateTime _nextSave, _nextServices;
    private volatile Snapshot _latest = new(0, DateTime.UtcNow, [], default);

    public event Action<Snapshot>? SnapshotChanged;
    public event Action<AlertInfo>? Alert;
    public event Action<IReadOnlyList<HistoryEvent>>? HistoryAdded;

    public Snapshot Latest => _latest;
    public DateTime? BaselineUtc { get { lock (_gate) return _known.BaselineUtc; } }
    /// <summary>最近一次扫描出错的说明；正常时为 null。</summary>
    public string? LastError { get; private set; }

    public PortMonitor(string dataDir, AppSettings settings, HistoryStore history)
    {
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
        var opened = new List<Entry>();
        Snapshot? publish = null;
        lock (_gate)
        {
            // 顺序很重要：先端口表后进程表。若 PID 在两者之间被复用，新进程的启动时间会晚于 now。
            _ports.Read(_raw);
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

            bool changed = added.Count > 0 || removed.Count > 0;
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
                opened.Clear();
            }
            // 启动时已在基线/已确认的端口不算事件，只处理没见过的
            if (_firstScan) opened.RemoveAll(e => e.Known!.Acked);
            if (changed)
                publish = _latest = new(++_version, now, [.. _entries.Values.Select(e => e.Row!)], Stopwatch.GetElapsedTime(t0));
        }

        Log(events);
        if (publish != null) SnapshotChanged?.Invoke(publish);
        bool startup = _firstScan;
        _firstScan = false;
        foreach (var group in opened.GroupBy(e => (e.Key.Raw.Proto, e.Key.Raw.LocalPort, e.Proc.Id)))
        {
            var list = group.OrderByDescending(e => e.Scope).ThenBy(e => e.Key.Raw.V6).ToList();
            _ = Task.Run(() => RaiseAsync(list, now, startup));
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
    private bool Evaluate(Entry e)
    {
        var sig = e.Proc.Signature;
        var stamp = (sig, e.Proc.Services, _rulesVersion, e.State);
        if (e.Row != null && ReferenceEquals(e.Stamp.Item1, sig) && ReferenceEquals(e.Stamp.Item2, stamp.Services)
            && e.Stamp.Item3 == _rulesVersion && e.Stamp.Item4 == e.State) return false;
        e.Stamp = stamp;
        var raw = e.Key.Raw;
        var risk = RiskEngine.Evaluate(new(raw.Proto, raw.LocalPort, e.Scope, e.Key.Listener, e.Proc.Name, e.Proc.Path, sig, e.Proc.IsKernel, e.Proc.Exited));
        bool trusted = _settings.Trust.Exists(t => t.Matches(raw.Proto, raw.LocalPort, e.Proc.ProgramKey, sig));
        e.Row = new(e.Key, e.State, e.Local, e.Remote, e.Scope, e.Proc, sig, string.Join("、", e.Proc.Services),
            e.Known?.FirstSeenUtc ?? e.Opened, e.Opened, risk, e.Known is { Acked: false } && !trusted, e.Known?.Baseline == true, trusted);
        return true;
    }

    // ---------- 告警 ----------

    private async Task RaiseAsync(List<Entry> group, DateTime detected, bool startup)
    {
        try
        {
            var proc = group[0].Proc;
            var raw = group[0].Key.Raw;
            if (proc.Signature.State == SignatureState.Pending && proc.Path is { } path)
            {
                // 不等排队：新端口立即单独校验。最多等 0.6 秒，保证 2 秒内能告警；有匹配的信任规则时多等一会儿以免误弹
                var check = Task.Run(() => proc.Signature = _signatures.Check(path));
                bool maybeTrusted;
                lock (_gate) maybeTrusted = _settings.Trust.Exists(t => t.Targets(raw.Proto, raw.LocalPort, proc.ProgramKey));
                await Task.WhenAny(check, Task.Delay(startup ? 5000 : maybeTrusted ? 1200 : 600)).ConfigureAwait(false);
            }

            var rows = new List<PortRow>();
            var events = new List<HistoryEvent>();
            var decision = AlertDecision.SilentKnown;
            bool noise;
            string? note = startup ? "WinProPort 启动时发现，可能在未监控期间打开" : null;
            lock (_gate)
            {
                foreach (var e in group)
                {
                    Evaluate(e);
                    var known = e.Known!;
                    if (!known.Acked && IsServiceDynamicPort(e))
                    {
                        known.Acked = true;
                        _rulesVersion++;
                        note = "系统服务的动态端口变化，自动视为已知";
                        Evaluate(e);
                    }
                    // 上次运行时已经提醒过、至今仍开着的端口，重启本程序不再弹一遍
                    var d = startup && known.LastAlertUtc != null ? AlertDecision.SilentCooldown : _policy.Decide(DateTime.UtcNow, raw.Proto, raw.LocalPort, proc.ProgramKey, known, e.Row!.Trusted, e.Row.Risk.Level);
                    if (d == AlertDecision.Popup || rows.Count == 0) decision = d;
                    rows.Add(e.Row!);
                }
                _known.Dirty = true;
                noise = group.TrueForAll(IsSystemUdpNoise);
                foreach (var row in rows) events.Add(ToEvent(row, EventKind.Opened, detected, note) with { Alerted = decision == AlertDecision.Popup });
            }
            _wake.Set(); // 立刻重扫一次，把签名/风险结果推给界面
            if (!noise) Log(events);
            Alert?.Invoke(new(rows, detected, decision, note));
        }
        catch (Exception e) { DiagLog.Write("告警处理失败：" + e); }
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
            try { p.Signature = _signatures.Check(p.Path!); }
            catch (Exception e)
            {
                p.Signature = new(SignatureState.AccessDenied, Detail: e.Message);
                DiagLog.Write("签名校验异常：" + e.Message);
            }
            if (_sigQueue.Count % 8 == 0) _wake.Set();
        }
    }

    // ---------- 用户操作 ----------

    public void Acknowledge(IEnumerable<PortRow> rows)
    {
        lock (_gate)
        {
            foreach (var r in rows)
                if (_known.Find(new(r.Proto, r.Port, r.Scope, r.Process.ProgramKey)) is { } k) k.Acked = true;
            Touch();
        }
    }

    public void AcknowledgeAll()
    {
        lock (_gate)
        {
            foreach (var e in _entries.Values) if (e.Known is { } k) k.Acked = true;
            Touch();
        }
    }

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
            _settings.Trust.RemoveAll(t => t.Targets(row.Proto, row.Port, row.Process.ProgramKey));
            Touch();
        }
    }

    public void RemoveTrust(TrustRule rule)
    {
        lock (_gate) { _settings.Trust.Remove(rule); Touch(); }
    }

    public List<TrustRule> TrustRules() { lock (_gate) return [.. _settings.Trust]; }

    /// <summary>在锁内保存设置，避免与信任列表修改并发。</summary>
    public void SaveSettings(JsonStore<AppSettings> store) { lock (_gate) store.Save(_settings); }

    /// <summary>把当前所有监听端口重新记为基线。</summary>
    public void ResetBaseline()
    {
        var now = DateTime.UtcNow;
        lock (_gate)
        {
            _known.Clear();
            foreach (var e in _entries.Values.Where(e => e.Key.Listener))
            {
                var kk = new KnownKey(e.Key.Raw.Proto, e.Key.Raw.LocalPort, e.Scope, e.Proc.ProgramKey);
                e.Known = _known.Find(kk) ?? _known.Add(kk, now, true);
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

    public void LogAction(PortRow row, string note) =>
        Log(ToEvent(row, EventKind.Action, DateTime.UtcNow, note));

    // ---------- 杂项 ----------

    private static HistoryEvent ToEvent(PortRow r, EventKind kind, DateTime time, string? note) => new()
    {
        TimeUtc = time, Kind = kind, Proto = r.Proto, Address = r.LocalAddress, Port = r.Port, Name = r.Process.Name, Pid = r.Process.Id.Pid,
        Path = r.Process.PathOrNote, Publisher = r.Signature.Label, Services = r.ServicesText.Length > 0 ? r.ServicesText : null, Risk = r.Risk.Level, Note = note,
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
