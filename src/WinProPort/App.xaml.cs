using System.Diagnostics;
using System.Windows.Controls.Primitives;
using System.Windows.Threading;

namespace WinProPort;

public readonly record struct Stats(int Listen, int Tcp, int Udp, int Connections, int Tracked, int New, int High, int Medium, int Lan)
{
    public static Stats From(IReadOnlyList<PortRow> rows)
    {
        int listen = 0, tcp = 0, conn = 0, isNew = 0, high = 0, med = 0, lan = 0;
        foreach (var r in rows)
        {
            if (!r.IsListener) { if (r.State == TcpState.Established) conn++; continue; }
            listen++;
            if (r.Proto == Proto.Tcp) tcp++;
            if (r.IsNew) isNew++;
            if (r.Scope != BindScope.Loopback) lan++;
            if (r.Trusted) continue;
            if (r.Risk.Level == RiskLevel.High) high++;
            else if (r.Risk.Level == RiskLevel.Medium) med++;
        }
        return new(listen, tcp, listen - tcp, conn, rows.Count - listen, isNew, high, med, lan);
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
    private AlertInfo? _lastPopup;
    private readonly PopupBudget _budget = new();
    private readonly AlertBoard _board = new();
    private readonly List<AlertInfo> _merged = [], _corrected = [];
    private DispatcherTimer? _mergeTimer, _correctTimer, _saveRetry;
    private bool _settingsBad, _knownBad;
    private DateTime _nextKnownNotice;

    public string DataDir { get; }
    public AppSettings Settings { get; }
    public HistoryStore History { get; }
    public PortMonitor Monitor { get; }
    public LoadOutcome SettingsOutcome { get; }
    public bool Exiting { get; private set; }
    public static new App Current => (App)Application.Current;

    public App(string dataDir, bool startInTray, EventWaitHandle wake)
    {
        DataDir = dataDir;
        _startInTray = startInTray;
        _wake = wake;
        DiagLog.Init(Path.Combine(dataDir, "logs"));
        _store = new(Path.Combine(dataDir, "settings.json"));
        (var s, SettingsOutcome) = _store.Load();
        Settings = s.Normalize();
        History = new(Path.Combine(dataDir, "history.jsonl"));
        Monitor = new(dataDir, Settings, History);
        DispatcherUnhandledException += (_, e) =>
        {
            DiagLog.Write("界面异常：" + e.Exception);
            e.Handled = true;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, e) => DiagLog.Write("未处理异常：" + e.ExceptionObject);
        TaskScheduler.UnobservedTaskException += (_, e) => { DiagLog.Write("后台任务异常：" + e.Exception); e.SetObserved(); };
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // 界面基本静止，用软件渲染即可；硬件渲染会把显卡驱动载入进程，常驻多占 100 MB 以上
        RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;
        DiagLog.Write($"启动 PID={Environment.ProcessId} 数据目录={DataDir}");
        _tray = new();
        _tray.Open += ShowMain;
        _tray.Menu += ShowTrayMenu;
        _tray.BalloonShown += () => DiagLog.Write("TOAST_SHOWN");
        _tray.BalloonClicked += () =>
        {
            ShowMain();
            if (_lastPopup is { } a) _main!.Locate(a.Main.Key);
        };
        _wakeReg = ThreadPool.RegisterWaitForSingleObject(_wake, (_, _) => Dispatcher.BeginInvoke(ShowMain), null, -1, false);
        Monitor.SnapshotChanged += OnSnapshot;
        Monitor.Alert += OnAlert;
        _store.SaveStateChanged += () => Dispatcher.BeginInvoke(OnSaveState);
        Monitor.KnownSaveChanged += () => Dispatcher.BeginInvoke(OnSaveState);
        Monitor.HistoryAdded += ev => Dispatcher.BeginInvoke(() => _main?.AddEvents(ev));
        if (!_startInTray) ShowMain();
        Monitor.Start();
        if (Settings.MiniVisible) SetMini(true);
        if (SettingsOutcome is LoadOutcome.ResetToDefault or LoadOutcome.RecoveredFromBackup)
        {
            string msg = SettingsOutcome == LoadOutcome.ResetToDefault ? "设置文件已损坏，已恢复默认设置（原文件保留为 settings.json.corrupt）" : "设置文件已损坏，已从备份恢复";
            DiagLog.Write(msg);
            _tray.Notify("WinProPort 设置已恢复", msg, true);
            _main?.Say(msg);
        }
    }

    protected override void OnSessionEnding(SessionEndingCancelEventArgs e)
    {
        Quit();
        base.OnSessionEnding(e);
    }

    /// <returns>是否真的保存成功。失败时界面会持续显示说明，并每 10 秒重试。</returns>
    public bool SaveSettings() => Monitor.SaveSettings(_store);

    /// <summary>保存失败的说明；都正常时为 null。Detail 是具体文件和原因。</summary>
    public (string Text, string Detail)? SaveProblem =>
        SaveNotice.Text(_store.SaveError != null, Monitor.KnownSaveError != null) is not { } text ? null
        : (text, string.Join("\n", new[] { (_store.FilePath, _store.SaveError), (Path.Combine(DataDir, "known.json"), Monitor.KnownSaveError) }.Where(x => x.Item2 != null).Select(x => $"{x.Item1}\n{x.Item2}")));

    /// <summary>保存由成功变失败或恢复时各调用一次。主窗口里有常驻说明；窗口没显示时才弹一条系统通知。</summary>
    private void OnSaveState()
    {
        if (Exiting) return;
        bool settings = _store.SaveError != null, known = Monitor.KnownSaveError != null;
        // 已知端口每隔十几秒就在后台保存，时好时坏时最多每小时弹一次
        bool tell = (settings && !_settingsBad) || (known && !_knownBad && DateTime.UtcNow >= _nextKnownNotice);
        bool recovered = (_settingsBad || _knownBad) && !settings && !known;
        (_settingsBad, _knownBad) = (settings, known);
        // 已知端口由扫描线程自己重试，设置在这里重试
        _saveRetry ??= new(TimeSpan.FromSeconds(10), DispatcherPriority.Background, (_, _) => SaveSettings(), Dispatcher) { IsEnabled = false };
        _saveRetry.IsEnabled = settings;
        _main?.ShowSaveProblem();
        if (recovered) _main?.Say("刚才没保存成功的内容，现在已经保存");
        if (!tell || _main is { IsVisible: true } && _main.WindowState != WindowState.Minimized) return;
        if (known) _nextKnownNotice = DateTime.UtcNow.AddHours(1);
        _tray.Notify("WinProPort 没有保存成功", SaveNotice.Text(settings, known)!, true);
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
        if (_main is { IsVisible: true } && _main.WindowState != WindowState.Minimized) _main.Sync(snap, _stats);
        UpdateSmall();
    }

    private void UpdateSmall()
    {
        _wasError = Monitor.LastError != null;
        _tray.Update($"WinProPort 端口监控\n监听 {_stats.Listen} · 连接 {_stats.Connections}\n新增 {_stats.New} · 可疑 {_stats.High}", _stats.High > 0 || _stats.New > 0);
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
        string proto = row.Proto == Proto.Tcp ? "TCP" : "UDP";
        bool sent = a.Decision == AlertDecision.Popup && Settings.Notifications && (a.Correction ? Correct(a) : Popup(a, proto));
        DiagLog.Write($"ALERT {proto} {row.Port} v6={row.Key.Raw.V6} pid={row.Process.Id.Pid} detected={a.DetectedUtc:HH:mm:ss.fff} decision={a.Decision} toastSent={sent} risk={(row.Risk.Provisional ? $"Checking(>={row.Risk.Level})" : row.Risk.Level)} sig={row.Signature.State}{(a.Settled ? " settled" : "")}{(a.Correction ? " correction" : "")}");
    });

    private bool Popup(AlertInfo a, string proto)
    {
        if (!_budget.TryTake(DateTime.UtcNow, a.Main.Risk.Level, a.Main.Risk.Provisional || a.Reason != null))
        {
            // 从发现第一条被合并的端口算起（等签名的时间也算在内），到截止时间就发出，不因后续端口而顺延
            _merged.Add(a);
            if (_mergeTimer is { IsEnabled: true }) return false;
            var left = a.DetectedUtc + PopupBudget.MergeDeadline - DateTime.UtcNow;
            if (_mergeTimer is null)
            {
                _mergeTimer = new(DispatcherPriority.Normal, Dispatcher);
                _mergeTimer.Tick += (_, _) => FlushMerged();
            }
            _mergeTimer.Interval = left > TimeSpan.FromMilliseconds(20) && left <= PopupBudget.MergeDeadline ? left : TimeSpan.FromMilliseconds(20);
            _mergeTimer.Start();
            return false;
        }
        _lastPopup = a;
        var r = a.Main;
        string scope = string.Join("、", a.Rows.Select(x => AddressText.ScopeLabel(x.Scope)).Distinct());
        string reason = a.Reason ?? r.Risk.Reasons.FirstOrDefault(x => x.Weight >= RiskEngine.LowScore)?.Text ?? "";
        string svc = r.ServicesText.Length > 0 ? $"（{Shorten(r.ServicesText, 40)}）" : "";
        string text = $"程序：{Shorten(r.Process.Name, 48)}{svc}\n路径：{Shorten(r.Process.PathOrNote, 110)}";
        // 文件变了、信任失效这类原因最重要，放在最前面，保证不会因为路径太长被省略
        if (a.Reason != null) text = a.Reason + "\n" + text;
        else if (reason.Length > 0 && text.Length + reason.Length < 250) text += "\n" + reason;
        return _tray.Notify($"新端口 {proto} {r.Port} · {scope} · {r.Risk.Label}", text, r.Risk.Level >= RiskLevel.Medium);
    }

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
        _lastPopup = list[0];
        var top = list[0].Main;
        string why = list[0].Reason ?? top.Risk.Reasons.FirstOrDefault(x => x.Weight >= RiskEngine.LowScore)?.Text ?? "";
        string title = list.Count == 1 ? $"更正：{PortName(top)} · {top.Risk.Label}" : $"更正：{list.Count} 个新端口需要留意";
        bool sent = _tray.Notify(title, $"签名检查完成。{Shorten(why, 70)}\n{Names(list)}\n路径：{Shorten(top.Process.PathOrNote, 80)}", true);
        DiagLog.Write($"ALERT_CORRECTED ports={string.Join(',', list.Select(a => a.Main.Port))} risk={top.Risk.Level} toastSent={sent}");
    }

    private static string PortName(PortRow r) => $"{(r.Proto == Proto.Tcp ? "TCP" : "UDP")} {r.Port}";
    private static string Names(List<AlertInfo> list) =>
        string.Join("、", list.Take(4).Select(a => $"{PortName(a.Main)} {Shorten(a.Main.Process.Name, 18)}")) + (list.Count > 4 ? $" 等 {list.Count} 个" : "");

    private void FlushMerged()
    {
        _mergeTimer!.Stop();
        if (_merged.Count == 0) return;
        var list = _merged.OrderByDescending(a => a.Main.Risk.Level).ToList();
        _merged.Clear();
        _lastPopup = list[0];
        var top = list[0].Main;
        bool sent = _tray.Notify(list.Count == 1 ? $"新端口 {top.Port} · {top.Risk.Label}" : $"又有 {list.Count} 个新监听端口",
            (list.Find(a => a.Reason != null)?.Reason is { } why ? why + "\n" : "") + $"{Names(list)}\n路径：{Shorten(top.Process.PathOrNote, 80)}", top.Risk.Level >= RiskLevel.Medium);
        DiagLog.Write($"ALERT_MERGED ports={string.Join(',', list.Select(a => a.Main.Port))} toastSent={sent}");
    }

    /// <summary>通知长度有限：过长时省略中间，保留盘符和文件名。</summary>
    public static string Shorten(string s, int max)
    {
        if (s.Length <= max) return s;
        int tail = max * 2 / 3;
        return s[..(max - tail - 1)] + "…" + s[^tail..];
    }

    // ---------- 窗口与托盘 ----------

    public void ShowMain()
    {
        if (Exiting) return;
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

    private void ShowTrayMenu()
    {
        _trayMenu ??= new() { Placement = PlacementMode.MousePoint, StaysOpen = false };
        _trayMenu.Items.Clear();
        void Add(string text, Action act)
        {
            var i = new MenuItem { Header = text };
            i.Click += (_, _) => act();
            _trayMenu.Items.Add(i);
        }
        Add("打开主窗口", ShowMain);
        Add(Settings.MiniVisible ? "隐藏悬浮窗" : "显示悬浮窗", () => { SetMini(!Settings.MiniVisible); _main?.LoadSettings(); });
        Add(Settings.Notifications ? "关闭通知" : "开启通知", () => { Settings.Notifications = !Settings.Notifications; SaveSettings(); _main?.LoadSettings(); });
        _trayMenu.Items.Add(new Separator());
        Add("退出（停止监控）", Quit);
        // 菜单所属窗口必须在前台，否则点别处菜单不会消失
        Win32.SetForegroundWindow(_tray.Handle);
        _trayMenu.IsOpen = true;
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

    public void HintTray() => _tray.Notify("WinProPort 仍在监控", "点托盘图标可重新打开；右键托盘图标可真正退出。", false);

    public void Quit()
    {
        if (Exiting) return;
        Exiting = true;
        _main?.SavePlacement();
        SaveSettings();
        _wakeReg?.Unregister(null);
        Monitor.SnapshotChanged -= OnSnapshot;
        Monitor.Dispose();
        _tray.Dispose();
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
            else Current._main?.Say("文件已不在原位置：" + path);
        }
        catch (System.ComponentModel.Win32Exception e) { Current._main?.Say("打开失败：" + e.Message); }
    }
}
