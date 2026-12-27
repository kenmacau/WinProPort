using System.Diagnostics;
using System.Globalization;
using System.Windows.Controls.Primitives;
using System.Windows.Threading;

namespace WinProPort;

public readonly record struct Stats(int Listen, int Tcp, int Udp, int Connections, int Tracked, int New, int High, int Medium, int Lan, int Notice)
{
    /// <summary>托盘图标的颜色。Notice 和 Medium 不同：标为已知的不算。</summary>
    public TrayLevel Tray => TrayRule.Of(High, Notice);

    public static Stats From(IReadOnlyList<PortRow> rows)
    {
        int listen = 0, tcp = 0, conn = 0, isNew = 0, high = 0, med = 0, lan = 0, notice = 0;
        foreach (var r in rows)
        {
            if (!r.IsListener) { if (r.State == TcpState.Established) conn++; continue; }
            listen++;
            if (r.Proto == Proto.Tcp) tcp++;
            if (r.IsNew) isNew++;
            if (TrayRule.IsNotice(r)) notice++;
            if (r.Scope != BindScope.Loopback) lan++;
            if (r.Trusted) continue;
            if (r.Risk.Level == RiskLevel.High) high++;
            else if (r.Risk.Level == RiskLevel.Medium) med++;
        }
        return new(listen, tcp, listen - tcp, conn, rows.Count - listen, isNew, high, med, lan, notice);
    }
}

public partial class App : Application
{
    private readonly EventWaitHandle _wake;
    private readonly bool _startInTray;
    private readonly JsonStore<AppSettings> _store;
    private RegisteredWaitHandle? _wakeReg;
    private TrayIcon _tray = null!;
    private MainWindow? _main;
    private WeakReference? _lastMain;
    private MiniWindow? _mini;
    private ContextMenu? _trayMenu;
    private int _uiPending;
    private bool _wasError;
    private Stats _stats;
    private readonly PopupBudget _budget = new();
    private readonly AlertBoard _board = new();
    private readonly List<AlertInfo> _merged = [], _corrected = [];
    private DispatcherTimer? _mergeTimer, _correctTimer, _saveRetry;
    private bool _settingsBad, _knownBad, _watchBad;
    private DateTime _nextKnownNotice;
    private SessionWatch? _session;
    private readonly AwayTracker _away = new();
    private readonly JsonStore<AwayState> _awayStore;
    private readonly DateTime? _lastRecord;
    private Task _awaySave = Task.CompletedTask;
    private readonly JsonStore<WatchData> _watchStore;
    private readonly LoadOutcome _watchOutcome;
    private Task _watchSave = Task.CompletedTask;
    /// <summary>等同一端口的新端口告警一起弹的关注变化，和最晚等到什么时候。</summary>
    private readonly List<(WatchChange Change, long Until)> _held = [];
    private readonly List<WatchChange> _mergedWatch = [];
    /// <summary>只在有等着合并的变化时才走。</summary>
    private DispatcherTimer? _heldTimer;
    private bool _confirming;
    private EndpointKey? _lastKey;
    private HotkeyManager? _hotkeys;
    private QuickWindow? _quick;
    private bool _quickWarm;
    /// <summary>Windows 的显示语言。启动时记下，之后换语言会改掉线程上的值。</summary>
    private static readonly CultureInfo SystemUi = CultureInfo.CurrentUICulture;

    public string DataDir { get; }
    public AppSettings Settings { get; }
    public HistoryStore History { get; }
    public PortMonitor Monitor { get; }
    public LoadOutcome SettingsOutcome { get; }
    public bool Exiting { get; private set; }
    public WatchList Watch { get; }
    /// <summary>真正登记成功的快捷键；没开启或登记失败都是 null。</summary>
    public HotkeyCombo? Hotkey => _hotkeys?.Current;
    /// <summary>快捷键没能开启或更换的原因；正常时为 null。</summary>
    public Msg? HotkeyProblem { get; private set; }
    /// <summary>还没关掉的离开摘要；没有就是 null。主窗口关掉重开后仍在。</summary>
    public AwaySummary? Summary { get; private set; }
    private bool _summaryClosed;
    /// <summary>主窗口用显卡还是软件绘图。</summary>
    public DrawingPolicy Drawing { get; }
    private readonly RenderRecovery _recovery;
    /// <summary>因为显卡出错重启过，还没告诉用户。重启后可能留在托盘，要等主窗口打开时才说。</summary>
    private bool _tellDrawing;
    public static new App Current => (App)Application.Current;

    /// <param name="software">上次因为显卡绘图出错而重新启动：这次运行只用软件绘图。</param>
    public App(string dataDir, bool startInTray, EventWaitHandle wake, bool software = false)
    {
        DataDir = dataDir;
        _startInTray = startInTray;
        _wake = wake;
        DiagLog.Init(Path.Combine(dataDir, "logs"));
        _store = new(Path.Combine(dataDir, "settings.json"));
        (var s, SettingsOutcome) = _store.Load();
        Settings = s.Normalize();
        PickLanguage();
        Drawing = new(new WpfDrawing(), Settings.SmoothDrawing, software);
        _tellDrawing = software;
        _recovery = new(Drawing, software, StartAgain, QuitBroken, NotifyBroken);
        History = new(Path.Combine(dataDir, "history.jsonl"));
        // 上次运行最后一条记录的时间，要在这次写任何历史之前读
        _lastRecord = History.ReadLatest(5) is [.., { } last] ? last.TimeUtc : null;
        _awayStore = new(Path.Combine(dataDir, "away.json"));
        _watchStore = new(Path.Combine(dataDir, "watch.json"));
        (var watch, _watchOutcome) = _watchStore.Load();
        Watch = new(watch.Normalize());
        Monitor = new(dataDir, Settings, History);
        DispatcherUnhandledException += (_, e) =>
        {
            e.Handled = true;
            bool drawing = Restart.IsRenderFailure(e.Exception);
            if (drawing && _recovery.Broken) return; // 绘图线程坏了会接连报同一个错
            DiagLog.Write("界面异常：" + e.Exception);
            if (drawing && !Exiting) _recovery.OnError();
        };
        AppDomain.CurrentDomain.UnhandledException += (_, e) => DiagLog.Write("未处理异常：" + e.ExceptionObject);
        TaskScheduler.UnobservedTaskException += (_, e) => { DiagLog.Write("后台任务异常：" + e.Exception); e.SetObserved(); };
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        Resources["Ui"] = Live.Font;
        // 默认软件绘图；主窗口显示时才换成显卡，见 DrawingPolicy。显卡绘图要载入驱动，常驻会多占 100 MB 以上
        RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;
        DiagLog.Write($"启动 PID={Environment.ProcessId} 数据目录={DataDir}");
        RenderCapability.TierChanged += (_, _) => Drawing.Update();
        Drawing.Changed += () => { DiagLog.Write($"绘图方式：{Drawing.State}"); _main?.ShowDrawing(); };
        _tray = new();
        _tray.Open += ShowMain;
        _tray.Menu += ShowTrayMenu;
        _tray.BalloonShown += () => DiagLog.Write("TOAST_SHOWN");
        _tray.BalloonClicked += () =>
        {
            ShowMain();
            if (_lastKey is { } k) _main?.Locate(k);
        };
        _wakeReg = ThreadPool.RegisterWaitForSingleObject(_wake, (_, _) => Dispatcher.BeginInvoke(ShowMain), null, -1, false);
        Monitor.SnapshotChanged += OnSnapshot;
        Monitor.Alert += OnAlert;
        Monitor.Checked += at => Dispatcher.BeginInvoke(() => { if (!Exiting) { OnWatched(Watch.Confirm(Monitor.Latest, at)); _main?.ShowWatch(); } });
        _store.SaveStateChanged += () => Dispatcher.BeginInvoke(OnSaveState);
        _watchStore.SaveStateChanged += () => Dispatcher.BeginInvoke(OnSaveState);
        Monitor.KnownSaveChanged += () => Dispatcher.BeginInvoke(OnSaveState);
        Monitor.HistoryAdded += ev => Dispatcher.BeginInvoke(() =>
        {
            _main?.AddEvents(ev);
            Amend(_away.Add(ev, Clock.Ms, DateTime.UtcNow));
        });
        Monitor.Gapped += (from, to) => Dispatcher.BeginInvoke(() => Offer(_away.Gap(from, to, Clock.Ms, DateTime.UtcNow)));
        _away.Start(Clock.Ms, DateTime.UtcNow, _awayStore.Load().Value.SinceUtc, _lastRecord);
        SaveAway(_away.Since(Clock.Ms, DateTime.UtcNow));
        _session = new(_tray.Handle);
        _session.Changed += OnPresence;
        _session.Notified += Drawing.Update; // 远程桌面连上或断开
        if (_away.Prior is { } prior)
            Task.Run(() => History.Read(prior.FromUtc, prior.ToUtc)).ContinueWith(t => Dispatcher.BeginInvoke(() => Amend(_away.AddPrior(t.Result, Clock.Ms, DateTime.UtcNow))), TaskContinuationOptions.OnlyOnRanToCompletion);
        if (!_startInTray) ShowMain();
        Monitor.Start();
        if (Settings.MiniVisible) SetMini(true);
        StartHotkey();
        if (SettingsOutcome is LoadOutcome.ResetToDefault or LoadOutcome.RecoveredFromBackup)
        {
            var msg = new Msg(SettingsOutcome == LoadOutcome.ResetToDefault ? "SettingsReset" : "SettingsRestored");
            DiagLog.Write(msg.Zh);
            _tray.Notify(L.T("ToastSettings"), msg.Text, true);
            _main?.Say(msg);
        }
        if (_watchOutcome is LoadOutcome.ResetToDefault or LoadOutcome.RecoveredFromBackup)
        {
            var msg = new Msg(_watchOutcome == LoadOutcome.ResetToDefault ? "WatchReset" : "WatchRestored");
            DiagLog.Write(msg.Zh);
            _tray.Notify(L.T("ToastWatch"), msg.Text, true);
            _main?.Say(msg);
        }
    }

    protected override void OnSessionEnding(SessionEndingCancelEventArgs e)
    {
        Quit();
        base.OnSessionEnding(e);
    }

    // ---------- 语言 ----------

    private void PickLanguage()
    {
        L.Use(LanguageRule.UseChinese(Settings.Language, SystemUi.Name));
        // .NET 自带的错误说明也跟着换
        CultureInfo.CurrentUICulture = CultureInfo.DefaultThreadCurrentUICulture = LanguageRule.IsChinese(SystemUi.Name) == L.Chinese ? SystemUi : CultureInfo.GetCultureInfo(L.Chinese ? "zh-CN" : "en-US");
        Live.PickFont();
    }

    /// <summary>
    /// 换语言，不用重启，也不重建窗口。已经弹出去的系统通知改不了，其余的（主窗口、悬浮窗、托盘、开着的确认框）马上变。
    /// 只影响显示：已知端口、信任规则、历史文件都不动。
    /// </summary>
    public void SetLanguage(string? setting)
    {
        Settings.Language = LanguageRule.Normalize(setting);
        SaveSettings();
        bool was = L.Chinese;
        PickLanguage();
        if (was == L.Chinese) return;
        long t = Stopwatch.GetTimestamp();
        Resources["Ui"] = Live.Font;
        Live.Instance.Refresh();
        _main?.Relabel();
        _mini?.Relabel();
        _quick?.Refresh(true);
        foreach (var d in Windows.OfType<ConfirmDialog>()) d.Relabel();
        if (_trayMenu is { IsOpen: true }) FillTrayMenu();
        UpdateSmall(true);
        DiagLog.Write($"界面语言改为 {(L.Chinese ? "中文" : "英文")}，用时 {Stopwatch.GetElapsedTime(t).TotalMilliseconds:0} ms");
    }

    /// <returns>是否真的保存成功。失败时界面会持续显示说明，并每 10 秒重试。</returns>
    public bool SaveSettings() => Monitor.SaveSettings(_store);

    /// <summary>保存失败的说明；都正常时为 null。Detail 是具体文件和原因。</summary>
    public (string Text, string Detail)? SaveProblem =>
        SaveNotice.Text(_store.SaveError != null, Monitor.KnownSaveError != null, _watchStore.SaveError != null) is not { } text ? null
        : (text, string.Join("\n", new[] { (_store.FilePath, _store.SaveError), (Path.Combine(DataDir, "known.json"), Monitor.KnownSaveError), (_watchStore.FilePath, _watchStore.SaveError) }.Where(x => x.Item2 != null).Select(x => $"{x.Item1}\n{x.Item2}")));

    /// <summary>保存由成功变失败或恢复时各调用一次。主窗口里有常驻说明；窗口没显示时才弹一条系统通知。</summary>
    private void OnSaveState()
    {
        if (Exiting) return;
        bool settings = _store.SaveError != null, known = Monitor.KnownSaveError != null, watch = _watchStore.SaveError != null;
        // 已知端口每隔十几秒就在后台保存，时好时坏时最多每小时弹一次
        bool tell = (settings && !_settingsBad) || (watch && !_watchBad) || (known && !_knownBad && DateTime.UtcNow >= _nextKnownNotice);
        bool recovered = (_settingsBad || _knownBad || _watchBad) && !settings && !known && !watch;
        (_settingsBad, _knownBad, _watchBad) = (settings, known, watch);
        // 已知端口由扫描线程自己重试，设置和关注列表在这里重试
        _saveRetry ??= new(TimeSpan.FromSeconds(10), DispatcherPriority.Background, (_, _) => { if (_settingsBad) SaveSettings(); if (_watchBad) SaveWatch(); }, Dispatcher) { IsEnabled = false };
        _saveRetry.IsEnabled = settings || watch;
        _main?.ShowSaveProblem();
        if (recovered) _main?.Say(new("SaySavedNow"));
        if (!tell || _main is { IsVisible: true } && _main.WindowState != WindowState.Minimized) return;
        if (known) _nextKnownNotice = DateTime.UtcNow.AddHours(1);
        _tray.Notify(L.T("ToastNotSaved"), SaveNotice.Text(settings, known, watch)!, true);
    }

    // ---------- 后台 → 界面 ----------

    private void OnSnapshot(Snapshot s)
    {
        // 合并积压：界面还没处理完上一份时不重复排队，总是取最新
        if (Interlocked.Exchange(ref _uiPending, 1) == 1) return;
        Dispatcher.BeginInvoke(DispatcherPriority.DataBind, () =>
        {
            Volatile.Write(ref _uiPending, 0);
            Refresh();
        });
    }

    private void Refresh()
    {
        var snap = Monitor.Latest;
        _stats = Stats.From(snap.Rows);
        _board.Update(snap);
        OnWatched(Watch.Update(snap));
        _quick?.Refresh();
        if (_main is { IsVisible: true } && _main.WindowState != WindowState.Minimized) _main.Sync(snap, _stats);
        UpdateSmall();
    }

    private void UpdateSmall(bool now = false)
    {
        _wasError = Monitor.LastError != null;
        _tray.Update(Toast.Tip(_stats.Listen, _stats.Connections, _stats.New, _stats.Notice, _stats.High), _stats.Tray, now);
        if (_mini is { IsVisible: true }) _mini.Show(_stats, _board.Current, _board.State, _wasError);
    }

    private void OnAlert(AlertInfo a) => Dispatcher.BeginInvoke(DispatcherPriority.Normal, () =>
    {
        var row = a.Main;
        Refresh(); // 先让界面出现这一行，再高亮
        _board.Add(a, Monitor.Latest);
        // 只是签名结果出来了的不再高亮；被限频的 UDP 动态端口只保留“新”标记，不闪动，避免浏览器让界面一直闪
        if (a.Decision is AlertDecision.Popup or AlertDecision.SilentLow or AlertDecision.SilentCooldown && (!a.Settled || a.Decision == AlertDecision.Popup))
            _main?.MarkFresh(a.Rows);
        UpdateSmall();
        // 关注的变化一直等到这里：该弹的合成一条；这边不弹（已知、低于门槛、冷却等）就单独提醒
        var watched = Release(a);
        if (watched != null && a.Decision == AlertDecision.Popup && Settings.Notifications && !a.Correction) a = a with { Watch = watched };
        else if (watched != null) PopupWatch(watched with { Level = row.Risk.Level });
        string proto = row.Proto == Proto.Tcp ? "TCP" : "UDP";
        bool sent = a.Decision == AlertDecision.Popup && Settings.Notifications && (a.Correction ? Correct(a) : Popup(a));
        DiagLog.Write($"ALERT {proto} {row.Port} v6={row.Key.Raw.V6} pid={row.Process.Id.Pid} detected={a.DetectedUtc:HH:mm:ss.fff} decision={a.Decision} toastQueued={sent} risk={(row.Risk.Provisional ? $"Checking(>={row.Risk.Level})" : row.Risk.Level)} sig={row.Signature.State}{(a.Settled ? " settled" : "")}{(a.Correction ? " correction" : "")}");
    });

    private bool Popup(AlertInfo a)
    {
        if (!_budget.TryTake(DateTime.UtcNow, a.Main.Risk.Level, a.Main.Risk.Provisional || a.Why != null))
        {
            // 从发现第一条被合并的端口算起（等签名的时间也算在内），到截止时间就发出，不因后续端口而顺延
            _merged.Add(a);
            StartMerge(a.DetectedUtc);
            return false;
        }
        _lastKey = a.Main.Key;
        return Send(Toast.New(a));
    }

    private void StartMerge(DateTime since)
    {
        if (_mergeTimer is { IsEnabled: true }) return;
        var left = since + PopupBudget.MergeDeadline - DateTime.UtcNow;
        if (_mergeTimer is null)
        {
            _mergeTimer = new(DispatcherPriority.Normal, Dispatcher);
            _mergeTimer.Tick += (_, _) => FlushMerged();
        }
        _mergeTimer.Interval = left > TimeSpan.FromMilliseconds(20) && left <= PopupBudget.MergeDeadline ? left : TimeSpan.FromMilliseconds(20);
        _mergeTimer.Start();
    }

    private bool Send((string Title, string Body, bool Warning) t) => _tray.Notify(t.Title, t.Body, t.Warning);

    /// <summary>
    /// 首次通知时签名还没查完、现在升到“留意”以上：补发更正。0.4 秒内的更正合成一条，避免同一程序的多个端口连续弹。
    /// </summary>
    private bool Correct(AlertInfo a)
    {
        if (_merged.Exists(m => m.Main.Key == a.Main.Key)) FlushMerged(); // 首次通知还在等合并，先发出去，保证先后顺序
        _corrected.Add(a);
        _correctTimer ??= new(TimeSpan.FromSeconds(0.4), DispatcherPriority.Normal, (_, _) => FlushCorrected(), Dispatcher) { IsEnabled = false };
        _correctTimer.IsEnabled = true;
        return false;
    }

    private void FlushCorrected()
    {
        _correctTimer!.Stop();
        if (_corrected.Count == 0) return;
        var list = _corrected.OrderByDescending(a => a.Main.Risk.Level).ToList();
        _corrected.Clear();
        _lastKey = list[0].Main.Key;
        bool sent = Send(Toast.Corrected(list));
        DiagLog.Write($"ALERT_CORRECTED ports={string.Join(',', list.Select(a => a.Main.Port))} risk={list[0].Main.Risk.Level} toastQueued={sent}");
    }

    private void FlushMerged()
    {
        _mergeTimer!.Stop();
        if (_merged.Count == 0 && _mergedWatch.Count == 0) return;
        var list = _merged.OrderByDescending(a => a.Main.Risk.Level).ToList();
        List<WatchChange> watch = [.. _mergedWatch, .. list.Select(a => a.Watch).OfType<WatchChange>()];
        _merged.Clear();
        _mergedWatch.Clear();
        _lastKey = list.Count > 0 ? list[0].Main.Key : watch.MaxBy(w => w.Level)!.Key;
        bool sent = Send(Toast.Merged(list, watch));
        DiagLog.Write($"ALERT_MERGED ports={string.Join(',', list.Select(a => a.Main.Port))} watch={string.Join(',', watch.Select(w => w.Port))} toastQueued={sent}");
    }

    // ---------- 关注列表 ----------

    /// <summary>新端口告警最多等签名 0.6 秒，启动时最多 5 秒；等到这个时候还没来就单独提醒。</summary>
    private const int HoldMs = 1500, HoldAtStartMs = 6500;

    private void OnWatched(IReadOnlyList<WatchChange> changes)
    {
        ScheduleConfirm();
        if (Watch.Dirty) SaveWatchLater();
        if (changes.Count == 0) return;
        Amend(_away.AddWatch(changes, Clock.Ms, DateTime.UtcNow));
        foreach (var c in changes)
        {
            DiagLog.Write($"WATCH {c.PortName} {c.Kind} quiet={c.Quiet}");
            if (c.Quiet) continue;
            if (c.Kind == WatchKind.Closed) PopupWatch(c); // 其余的先等一下，可能和新端口告警合成一条
            else _held.Add((c, Clock.Ms + (c.AtStart ? HoldAtStartMs : HoldMs)));
        }
        ScheduleHeld();
        _main?.ShowWatch();
    }

    /// <summary>有端口不见了才让监控到时再看一次；没有待确认的就取消。</summary>
    private void ScheduleConfirm()
    {
        Monitor.CheckAt(Watch.NextDue);
        bool now = Watch.NextDue != null;
        if (now == _confirming) return;
        _confirming = now;
        _main?.ShowWatch();
    }

    private void ScheduleHeld()
    {
        if (_held.Count == 0) { _heldTimer?.Stop(); return; }
        _heldTimer ??= OneShot(() =>
        {
            foreach (var (c, _) in _held.FindAll(h => h.Until <= Clock.Ms)) PopupWatch(c);
            _held.RemoveAll(h => h.Until <= Clock.Ms);
            ScheduleHeld();
        });
        _heldTimer.Interval = TimeSpan.FromMilliseconds(Math.Clamp(_held.Min(h => h.Until) - Clock.Ms, 20, HoldAtStartMs));
        _heldTimer.Start();
    }

    private DispatcherTimer OneShot(Action act)
    {
        var t = new DispatcherTimer(DispatcherPriority.Normal, Dispatcher);
        t.Tick += (_, _) => { t.Stop(); if (!Exiting) act(); };
        return t;
    }

    /// <summary>取出和这个告警同一端口、同一程序的关注变化。</summary>
    private WatchChange? Release(AlertInfo a)
    {
        int i = _held.FindIndex(h => (h.Change.Proto, h.Change.Port) == (a.Main.Proto, a.Main.Port) && h.Change.ProgramKey == a.Main.Process.ProgramKey);
        if (i < 0) return null;
        var c = _held[i].Change;
        _held.RemoveAt(i);
        ScheduleHeld();
        return c;
    }

    /// <summary>单独提醒。和新端口共用同一个限频，放不下就进同一条合并通知；不看“通知哪些端口”的门槛，因为是用户点名要看的。</summary>
    private void PopupWatch(WatchChange c)
    {
        if (!Settings.Notifications) return;
        var (allowed, last) = Watch.TryToast(c, Clock.Ms);
        bool sent = false;
        if (allowed)
        {
            if (_budget.TryTake(DateTime.UtcNow, c.Level, c.Handover))
            {
                _lastKey = c.Key;
                sent = Send(Toast.Watch(c, last));
            }
            else
            {
                _mergedWatch.Add(c);
                StartMerge(DateTime.UtcNow);
            }
        }
        DiagLog.Write($"WATCH_TOAST {c.PortName} {c.Kind} allowed={allowed} toastQueued={sent}");
    }

    /// <returns>是否真的存进了磁盘；失败时界面会持续显示说明并自动重试。</returns>
    public bool SaveWatch()
    {
        _watchSave.Wait(); // 先等后台那次写完，保证最后写进去的是最新的
        Watch.Dirty = false;
        return _watchStore.Save(Watch.Copy());
    }

    private void SaveWatchLater()
    {
        Watch.Dirty = false;
        var copy = Watch.Copy();
        _watchSave = _watchSave.ContinueWith(_ => { _watchStore.Save(copy); }, TaskScheduler.Default);
    }

    // ---------- 快捷键查端口 ----------

    private void StartHotkey()
    {
        _hotkeys = new(new SystemHotkeys(_tray.Handle));
        System.Windows.Interop.HwndSource.FromHwnd(_tray.Handle)!.AddHook(OnHotkeyMessage);
        if (!Settings.HotkeyOn || SetHotkey(true, HotkeyCombo.Parse(Settings.Hotkey)!.Value, true)) return;
        _tray.Notify(L.T("ToastHotkey"), HotkeyProblem!.Text, true);
        _main?.LoadSettings();
    }

    /// <summary>开关或更换快捷键。没成功时原来能用的继续用，设置里也不改。</summary>
    /// <param name="startup">启动时登记失败：保留用户的选择，下次启动再试。</param>
    /// <returns>是否成功。</returns>
    public bool SetHotkey(bool on, HotkeyCombo combo, bool startup = false)
    {
        int error = on ? _hotkeys!.Set(combo) : combo == HotkeyCombo.Parse(Settings.Hotkey) ? 0 : _hotkeys!.Probe(combo);
        if (error == 0 && !on) _hotkeys!.Clear();
        HotkeyProblem = error == 0 ? null
            : Msg.Join(error == HotkeyManager.Taken ? new("HotkeyTaken", combo.ToString()) : new("HotkeyFailed", combo.ToString(), error),
                startup ? new("HotkeyRetry") : Hotkey is { } old ? new("HotkeyKept", old.ToString()) : null);
        DiagLog.Write($"快捷键 {combo} 开启={on} 错误={error} 现在={Hotkey?.ToString() ?? "无"}");
        if (error != 0) return false;
        if (on && !_quickWarm) Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, WarmQuick);
        if (startup) return true;
        (Settings.HotkeyOn, Settings.Hotkey) = (on, combo.ToString());
        SaveSettings();
        return true;
    }

    private nint OnHotkeyMessage(nint h, int msg, nint w, nint l, ref bool handled)
    {
        if (msg != 0x312 || !_hotkeys!.IsMine((int)w)) return 0; // WM_HOTKEY
        handled = true;
        ToggleQuick();
        return 0;
    }

    /// <summary>开启快捷键后，趁空闲把小窗口在后台建一次再丢掉（不显示），这样第一次按下时也能马上弹出。没开启就不做。</summary>
    private void WarmQuick()
    {
        if (Exiting || _quickWarm || _quick != null) return;
        _quickWarm = true;
        QuickWindow.Warm();
        if (_main is null) ReleaseUiMemory();
    }

    private void ToggleQuick()
    {
        if (Exiting || _recovery.Broken || _main is { CapturingHotkey: true }) return;
        if (_quick != null) { _quick.Dismiss(); return; }
        // 独占全屏的游戏被别的窗口抢走焦点会最小化，这时不弹；普通全屏（视频、浏览器、演示）照常弹
        if (Win32.SHQueryUserNotificationState(out int state) == 0 && state == 3) { DiagLog.Write("正在独占全屏，没有弹出查端口窗口"); return; }
        long t = Stopwatch.GetTimestamp();
        _quick = new(() => Monitor.Latest.Rows, key => { ShowMain(); _main?.Locate(key); });
        _quick.Closed += (_, _) =>
        {
            _quick = null;
            if (_main is null && !Exiting) ReleaseUiMemory();
        };
        _quick.ContentRendered += (_, _) => DiagLog.Write($"QUICK 弹出用时 {Stopwatch.GetElapsedTime(t).TotalMilliseconds:0} ms");
        _quick.Ready += () => DiagLog.Write($"QUICK 可以输入 {Stopwatch.GetElapsedTime(t).TotalMilliseconds:0} ms");
        _quick.Open();
    }

    // ---------- 离开期间摘要 ----------

    /// <summary>锁屏、远程断开，或主窗口显示、隐藏、最小化时调用。</summary>
    public void OnPresence()
    {
        if (Exiting || _session is null) return;
        bool present = !_session.Gone && _main is { IsVisible: true } && _main.WindowState != WindowState.Minimized, was = _away.IsAway;
        var (now, utc) = (Clock.Ms, DateTime.UtcNow);
        var s = _away.Update(present, now, utc);
        if (was == present) SaveAway(present ? null : utc);
        if (s != null) Offer(s);
    }

    /// <summary>一次新的摘要；没有变化就不显示。</summary>
    private void Offer(AwaySummary? s)
    {
        if (s is null || Exiting) return;
        _summaryClosed = false;
        Amend(s);
        DiagLog.Write($"AWAY {s.Length.TotalMinutes:0} 分钟 新开={s.Opened} 可疑={s.High} 留意={s.Medium} 没有记录={s.Gaps.Count} 段 显示={s.Worth}");
    }

    /// <summary>补上后来才知道的内容（启动时发现的端口、签名结果）。用户已经关掉的不再冒出来。</summary>
    private void Amend(AwaySummary? s)
    {
        if (s is not { Worth: true } || _summaryClosed || Exiting) return;
        Summary = s;
        _main?.ShowAway();
    }

    public void CloseSummary()
    {
        (Summary, _summaryClosed) = (null, true);
        _main?.ShowAway();
    }

    /// <summary>离开时记下时刻，回来后清空；程序在离开期间退出或重启也能接着算。在后台按顺序写。</summary>
    private void SaveAway(DateTime? sinceUtc) => _awaySave = _awaySave.ContinueWith(_ => _awayStore.Save(new() { SinceUtc = sinceUtc }), TaskScheduler.Default);

    // ---------- 窗口与托盘 ----------

    public void ShowMain()
    {
        if (Exiting) return;
        if (_recovery.Broken) { ShowTrayMenu(); return; } // 窗口画不出来，给一个能退出的菜单
        Drawing.SetShown(true); // 先选好绘图方式再显示，不会显示到一半才切换
        if (_main is null)
        {
            _main = new(this);
            _lastMain = new(_main);
            _main.Closed += (_, _) => _main = null;
        }
        _main.Show();
        if (_main.WindowState == WindowState.Minimized) _main.WindowState = _main.RestoreState;
        _main.Activate();
        // 从通知/第二实例唤起时，系统可能不给前台权限；临时置顶可确保窗口真的露出来
        _main.Topmost = true;
        _main.Topmost = false;
        Refresh();
        TellDrawing();
    }

    private void TellDrawing()
    {
        if (!_tellDrawing) return;
        _tellDrawing = false;
        _main?.Say(new("SayDrawingFailed"));
    }

    public void SetMini(bool on)
    {
        Settings.MiniVisible = on;
        if (on)
        {
            _mini ??= new(Settings, () => { SaveSettings(); _main?.LoadSettings(); }, ShowMain);
            _mini.Show();
            _mini.Show(_stats, _board.Current, _board.State, _wasError);
        }
        else _mini?.Hide();
        SaveSettings();
    }

    // 绘图线程出错之后，见 RenderRecovery

    private bool StartAgain(bool tray)
    {
        DiagLog.Write($"显卡绘图出错，改用软件绘图重新启动{(tray ? "，留在托盘" : "")}");
        try
        {
            var psi = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false };
            foreach (var a in Restart.Args(Environment.GetCommandLineArgs()[1..], tray, Environment.ProcessId)) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            return p != null;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            DiagLog.Write("没能重新启动：" + e.Message);
            return false;
        }
    }

    /// <summary>不看“通知”开关：不处理的话窗口一直用不了。系统通知不靠 WPF 绘图，所以能发出来。</summary>
    private void NotifyBroken()
    {
        DiagLog.Write("窗口画不出来，已提醒用户退出后重新打开；监控继续");
        var t = Toast.DrawingBroken();
        _tray.Notify(t.Title, t.Body, t.Warning);
    }

    /// <summary>绘图线程已坏，不等窗口正常关闭。</summary>
    private void QuitBroken()
    {
        try { Quit(); }
        finally { Environment.Exit(0); }
    }

    private void ShowTrayMenu()
    {
        // 菜单所属窗口必须在前台，否则点别处菜单不会消失
        if (_recovery.Broken)
        {
            // 平时的菜单是 WPF 画的，这时打不开，换成系统菜单
            Win32.SetForegroundWindow(_tray.Handle);
            if (_tray.PopupMenu(L.T("TrayQuit"))) Dispatcher.BeginInvoke(QuitBroken);
            return;
        }
        FillTrayMenu();
        Win32.SetForegroundWindow(_tray.Handle);
        _trayMenu!.IsOpen = true;
    }

    private void FillTrayMenu()
    {
        _trayMenu ??= new() { Placement = PlacementMode.MousePoint, StaysOpen = false };
        _trayMenu.Items.Clear();
        void Add(string key, Action act)
        {
            var i = new MenuItem { Header = L.T(key) };
            i.Click += (_, _) => act();
            _trayMenu.Items.Add(i);
        }
        Add("TrayOpen", ShowMain);
        Add(Settings.MiniVisible ? "TrayMiniHide" : "TrayMiniShow", () => { SetMini(!Settings.MiniVisible); _main?.LoadSettings(); });
        Add(Settings.Notifications ? "TrayMute" : "TrayUnmute", () => { Settings.Notifications = !Settings.Notifications; SaveSettings(); _main?.LoadSettings(); });
        _trayMenu.Items.Add(new Separator());
        Add("TrayQuit", Quit);
    }

    /// <summary>主窗口销毁后回收它占用的内存。</summary>
    public void ReleaseUiMemory() => Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, () =>
    {
        IconCache.Clear();
        GC.Collect(2, GCCollectionMode.Aggressive, true, true);
        GC.WaitForPendingFinalizers();
        GC.Collect(2, GCCollectionMode.Aggressive, true, true);
        // 界面已销毁，把不再访问的冷页面一次性交还系统；仍需要的页面会自动换回
        Win32.SetProcessWorkingSetSize(-1, -1, -1);
        DiagLog.Write($"界面已释放 托管堆={GC.GetTotalMemory(false) >> 20}MB 提交={GC.GetGCMemoryInfo().TotalCommittedBytes >> 20}MB 主窗口残留={_lastMain?.IsAlive == true}");
    });

    public void HintTray() => _tray.Notify(L.T("ToastHintTitle"), L.T("ToastHint"), false);

    public void Quit()
    {
        if (Exiting) return;
        Exiting = true;
        _main?.SavePlacement();
        SaveSettings();
        SaveAway(_away.Since(Clock.Ms, DateTime.UtcNow)); // 退出之后就没有记录了：窗口开着时从现在算起
        _hotkeys?.Clear();
        _quick?.Dismiss();
        _heldTimer?.Stop();
        if (Watch.Dirty || _watchBad) SaveWatch();
        _session?.Dispose();
        _wakeReg?.Unregister(null);
        Monitor.SnapshotChanged -= OnSnapshot;
        Monitor.Dispose();
        _tray.Dispose();
        Task.WaitAll([_awaySave, _watchSave], 2000);
        DiagLog.Write("正常退出");
        Shutdown();
    }

    public static void OpenFolder(string path)
    {
        try
        {
            // /select 参数必须整体给出；路径来自系统查询，文件名不可能包含引号
            if (File.Exists(path)) Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = false })?.Dispose();
            else if (Directory.Exists(path)) Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = false })?.Dispose();
            else Current._main?.Say(new("SayFileGone", path));
        }
        catch (System.ComponentModel.Win32Exception e) { Current._main?.Say(new("SayOpenFailed", e.Message)); }
    }
}
