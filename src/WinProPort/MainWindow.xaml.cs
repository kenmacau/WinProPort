using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Text;
using System.Windows.Data;
using System.Windows.Threading;

namespace WinProPort;

/// <summary>设置页“已封锁的端口”里的一项。</summary>
public sealed record BlockedVm(FirewallRule Rule, string Users, bool Chinese)
{
    public string Title => $"{(Rule.Proto == Proto.Tcp ? "TCP" : "UDP")} {Rule.Port}";
    public string UnblockName => L.T("UnblockName", Title);
}

/// <summary>设置页“关注列表”里的一项。</summary>
public sealed record WatchVm(WatchItem Item, string Title, string Status)
{
    public string ButtonName => L.T("UnwatchName", Title);
}

/// <summary>历史事件的展示包装。</summary>
public sealed class EventVm(HistoryEvent e) : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    /// <summary>换了语言：所有文字重新取一遍。</summary>
    public void Relabel() => PropertyChanged?.Invoke(this, new(""));

    private static Brush Res(string k) => (Brush)Application.Current.FindResource(k);
    public HistoryEvent Event => e;
    private DateTime Local => e.TimeUtc.ToLocalTime();
    public string Time => Local.Date == DateTime.Today ? Local.ToString("HH:mm:ss") : Local.ToString("MM-dd HH:mm");
    public string FullTime => Local.ToString("MM-dd HH:mm:ss");
    public string PortText => e.Port is null ? "" : $"{e.Proto?.ToString().ToUpperInvariant()} {e.Port}";
    public string RiskText => e.RiskLabel ?? "";
    public string KindText => e.KindLabel;
    public string? Name => e.NameText;
    public string? Note => e.NoteText;
    public string? Publisher => e.PublisherText;
    public string? Path => e.PathText;
    public string Glyph => e.Kind switch { EventKind.Opened => "▲", EventKind.Verified => "●", EventKind.Closed => "▽", EventKind.Action => "◆", _ => "■" };
    public Brush Brush => e.Kind == EventKind.Closed ? Res("Muted") : e.Kind is not (EventKind.Opened or EventKind.Verified) ? Res("Info")
        : e.Risk switch { RiskLevel.High => Res("Bad"), RiskLevel.Medium => Res("Warn"), _ => Res("Accent") };
    public string Text => e.Port is null ? Note ?? "" : e.Kind == EventKind.Action ? L.T("EventAction", Note, PortText) : e.Kind == EventKind.Verified ? L.T("EventVerified", PortText, RiskText, Name) : L.T("EventPlain", PortText, KindText, Name);
    public string Tip => e.Port is null ? Note ?? "" : L.T("EventTip", PortText, KindText, Name, e.Pid, Path, RiskText) + (Note is null ? "" : "\n" + Note);
    public bool Match(string q) => q.Length == 0 || $"{PortText}\n{e.SearchText}".Contains(q, StringComparison.OrdinalIgnoreCase);
}

public partial class MainWindow : Window
{
    private const int MaxRecent = 60, MaxRangeHours = 7 * 24;
    private readonly App _app;
    private readonly WindowFrame _frame;
    private readonly ObservableCollection<RowVm> _rows = [];
    private readonly Dictionary<EndpointKey, RowVm> _byKey = [];
    private readonly ListCollectionView _view;
    private readonly ObservableCollection<EventVm> _events = [];
    private readonly Dictionary<RowVm, DateTime> _fresh = [];
    private readonly DispatcherTimer _tick;
    private HashSet<(Proto, ushort)> _blocked = [];
    private string _filter = "Listen", _search = "";
    private DateTime _rangeStart = DateTime.Today, _sayUntil, _nextFirewall;
    private int _rangeHours = 24, _loadSeq;
    private List<EventVm> _range = [];
    private bool _loading = true, _askingClose, _quitOnClose;
    private Msg? _say;
    private List<FirewallRule>? _rules;
    private bool _rulesRead;
    private (bool Narrow, bool Low)? _layout;
    private bool _tight;
    private RowVm? Selected => Grid1.SelectedItem as RowVm;
    public WindowState RestoreState { get; private set; } = WindowState.Normal;

    public MainWindow(App app)
    {
        _app = app;
        InitializeComponent();
        _frame = new(this, MaxBtn);
        var s = app.Settings;
        (Width, Height) = (Math.Min(s.WindowWidth, SystemParameters.VirtualScreenWidth), Math.Min(s.WindowHeight, SystemParameters.WorkArea.Height));
        if (s.WindowLeft is { } l && s.WindowTop is { } t && MiniWindow.OnScreen(l, t, Width, Height)) (Left, Top) = (l, t);
        else WindowStartupLocation = WindowStartupLocation.CenterScreen;
        if (s.WindowMaximized) WindowState = WindowState.Maximized;
        RestoreState = WindowState;

        _view = new(_rows) { Filter = Accept };
        foreach (var p in new[] { nameof(RowVm.RiskScore), nameof(RowVm.IsNew), nameof(RowVm.Trusted), nameof(RowVm.State), nameof(RowVm.IsIncoming) }) _view.LiveFilteringProperties.Add(p);
        _view.LiveSortingProperties.Add(nameof(RowVm.RiskScore));
        _view.LiveSortingProperties.Add(nameof(RowVm.SortRank));
        _view.IsLiveFiltering = true;
        _view.IsLiveSorting = true;
        _view.SortDescriptions.Add(new(nameof(RowVm.SortRank), ListSortDirection.Descending));
        _view.SortDescriptions.Add(new(nameof(RowVm.Port), ListSortDirection.Ascending));
        Grid1.ItemsSource = _view;
        EventList.ItemsSource = _events;
        RadarView.Picked += v => Locate(v.Row.Key);

        _tick = new(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => Tick(), Dispatcher) { IsEnabled = false };
        IsVisibleChanged += (_, _) => OnShownChanged();
        StateChanged += (_, _) => OnState();
        Root.SizeChanged += (_, _) => Arrange();
        _frame.MoveSize += on => RadarView.Paused = on;
        Deactivated += (_, _) => RadarView.Paused = false;
        Closing += OnClosing;
        Closed += (_, _) => { if (!_app.Exiting) _app.Drawing.SetShown(false); _app.OnPresence(); };
        SourceInitialized += (_, _) => ShowIcon(VisualTreeHelper.GetDpi(this).DpiScaleX);
        DpiChanged += (_, e) => ShowIcon(e.NewDpi.DpiScaleX);
        LoadSettings();
        LoadRecent();
        ShowSaveProblem();
        ShowUndo();
        ShowAway();
        _loading = false;
    }

    // ---------- 数据同步 ----------

    /// <summary>把快照增量合并到表格：未变化的行按引用跳过，不重建、不闪动、不丢选中。</summary>
    public void Sync(Snapshot snap, Stats s)
    {
        bool listeners = false;
        var alive = new HashSet<EndpointKey>(snap.Rows.Count);
        foreach (var row in snap.Rows)
        {
            alive.Add(row.Key);
            if (_byKey.TryGetValue(row.Key, out var vm))
            {
                if (ReferenceEquals(vm.Row, row)) continue;
                vm.Update(row);
                listeners |= row.IsListener;
            }
            else
            {
                vm = new(row) { Blocked = _blocked.Contains((row.Proto, row.Port)) };
                _byKey[row.Key] = vm;
                _rows.Add(vm);
                listeners |= row.IsListener;
            }
        }
        if (_byKey.Count != alive.Count)
            foreach (var dead in _byKey.Keys.Where(k => !alive.Contains(k)).ToList())
            {
                listeners |= dead.Listener;
                _fresh.Remove(_byKey[dead]);
                _rows.Remove(_byKey[dead]);
                _byKey.Remove(dead);
            }

        NListen.Text = s.Listen.ToString();
        SListen.Text = $"TCP {s.Tcp} · UDP {s.Udp}";
        NConn.Text = s.Connections.ToString();
        SConn.Text = L.T("CardConnSub", s.Tracked - s.Connections);
        NNew.Text = s.New.ToString();
        NNew.Foreground = (Brush)FindResource(s.New > 0 ? "Accent" : "Text");
        NRisk.Text = s.High.ToString();
        NRisk.Foreground = (Brush)FindResource(s.High > 0 ? "Bad" : "Text");
        SRisk.Text = L.T("CardRiskSub", s.Medium);
        AckAllBtn.IsEnabled = s.New > 0;
        RadarSum.Text = L.T("RadarSum", s.Listen - s.Lan, s.Lan);
        if (listeners) RadarView.SetRows(_rows);
        if (LookupPopup.IsOpen) RunLookup();
        ShowIncoming();
        ShowCount();
        ShowStatus();
    }

    private void ShowCount()
    {
        CountText.Text = L.T("Count", _view.Count);
        EmptyText.Visibility = _view.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyText.Text = L.T(_app.Monitor.Latest.Version == 0 ? "EmptyLoading" : _search.Length > 0 ? "EmptySearch"
            : _filter switch { "New" => "EmptyNew", "Risk" => "EmptyRisk", "Trust" => "EmptyTrust", "In" => "EmptyIn", _ => "EmptyAll" });
    }

    private void ShowStatus()
    {
        if (DateTime.UtcNow < _sayUntil)
        {
            StatusText.Text = _say!.Text;
            return;
        }
        string? err = _app.Monitor.LastError;
        StatusDot.Fill = (Brush)FindResource(err is null ? "Good" : "Bad");
        StatusText.Foreground = (Brush)FindResource("Muted");
        var b = _app.Monitor.BaselineUtc;
        StatusText.Text = err is null
            ? L.T("StatusOk", _app.Settings.ScanSeconds, $"{b?.ToLocalTime():yyyy-MM-dd HH:mm}")
            : L.T("StatusBad", err);
    }

    /// <summary>在状态栏显示一条操作结果。</summary>
    public void Say(Msg text)
    {
        (_say, _sayUntil) = (text, DateTime.UtcNow.AddSeconds(8));
        StatusText.Text = text.Text;
        StatusText.Foreground = (Brush)FindResource("Text");
        StatusDot.Fill = (Brush)FindResource("Accent");
    }

    /// <summary>保存失败的常驻说明；正常时隐藏。</summary>
    public void ShowSaveProblem()
    {
        var p = _app.SaveProblem;
        SaveBar.Visibility = p is null ? Visibility.Collapsed : Visibility.Visible;
        (SaveText.Text, SaveBar.ToolTip) = (p?.Text ?? "", p?.Detail);
    }

    /// <summary>离开期间摘要；没有就隐藏。</summary>
    public void ShowAway()
    {
        var s = _app.Summary;
        AwayBar.Visibility = s is null ? Visibility.Collapsed : Visibility.Visible;
        if (s is null) return;
        AwayText.Text = s.Text.Text;
        AwayGo.ToolTip = L.T("AwayTip", $"{s.FromUtc.ToLocalTime():MM-dd HH:mm}", $"{s.ToUtc.ToLocalTime():MM-dd HH:mm}");
        System.Windows.Automation.AutomationProperties.SetName(AwayGo, AwayText.Text + L.T("AwayView"));
    }

    private void AwayClose_Click(object sender, RoutedEventArgs e) => _app.CloseSummary();

    /// <summary>时间线按整点显示，所以前后各放宽到整点；太长时只看最近七天。</summary>
    private void AwayGo_Click(object sender, RoutedEventArgs e)
    {
        if (_app.Summary is not { } s) return;
        DateTime from = s.ViewFromUtc.ToLocalTime(), to = s.ViewToUtc.ToLocalTime();
        from = from.Date.AddHours(from.Hour);
        int hours = Math.Max(1, (int)Math.Ceiling((to - from).TotalHours));
        if (hours > MaxRangeHours) (from, hours) = (from.AddHours(hours - MaxRangeHours), MaxRangeHours);
        TimeSearch.Text = "";
        SetRange(from, hours);
        NavTime.IsChecked = true;
        _app.CloseSummary();
    }

    private void ShowUndo() => UndoAckBtn.Visibility = _app.Monitor.CanUndoAcknowledgeAll ? Visibility.Visible : Visibility.Collapsed;

    public void MarkFresh(IReadOnlyList<PortRow> rows)
    {
        if (!IsVisible) return;
        foreach (var r in rows)
            if (_byKey.TryGetValue(r.Key, out var vm))
            {
                vm.Fresh = true;
                _fresh[vm] = DateTime.UtcNow.AddSeconds(12);
            }
        RadarView.SetRows(_rows);
    }

    private void Tick()
    {
        var now = DateTime.UtcNow;
        var old = _fresh.Where(f => f.Value <= now).Select(f => f.Key).ToList();
        foreach (var vm in old) { vm.Fresh = false; _fresh.Remove(vm); }
        if (old.Count > 0) RadarView.SetRows(_rows);
        if (RadarView.Paused && !Win32.InMoveSize()) RadarView.Paused = false; // 万一没收到“结束”消息，最多一秒后也会恢复
        ShowStatus();
        ShowIncoming(); // 时长
        if (now >= _nextFirewall) RefreshFirewall();
    }

    private async void RefreshFirewall()
    {
        _nextFirewall = DateTime.UtcNow.AddSeconds(30);
        var rules = await Task.Run(Firewall.ReadOwnRules);
        if (rules != null)
        {
            _blocked = [.. rules.Select(r => (r.Proto, r.Port))];
            foreach (var vm in _rows) vm.Blocked = _blocked.Contains((vm.Row.Proto, vm.Row.Port));
        }
        ShowBlocked(rules);
    }

    /// <summary>列出本程序的全部封锁规则。规则和端口有没有程序在用无关，程序关掉后也能在这里解封。</summary>
    private void ShowBlocked(List<FirewallRule>? rules)
    {
        (_rules, _rulesRead) = (rules, true);
        List<BlockedVm> items = [.. (rules ?? []).Select(rule =>
        {
            var users = _rows.Where(v => v.IsListener && v.Row.Proto == rule.Proto && v.Row.Port == rule.Port).Select(v => v.Name).Distinct().ToList();
            return new BlockedVm(rule, users.Count == 0 ? L.T("BlockedUnused") : L.T("BlockedUsed", L.List(users)), L.Chinese);
        })];
        // 内容没变就不重建，避免定时刷新时按钮在鼠标下闪动
        if (BlockedList.ItemsSource is not List<BlockedVm> cur || !cur.SequenceEqual(items)) BlockedList.ItemsSource = items;
        NoBlocked.Text = L.T(rules is null ? "SetBlockedFail" : "SetBlockedNone");
        NoBlocked.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    // ---------- 筛选、排序、定位 ----------

    private bool Accept(object o)
    {
        var v = (RowVm)o;
        bool ok = _filter switch
        {
            "Listen" => v.IsListener,
            "New" => v.IsListener && v.IsNew,
            "Risk" => v.IsListener && !v.Trusted && v.Level >= RiskLevel.Medium,
            "Lan" => v.IsListener && v.Row.Scope != BindScope.Loopback,
            "Trust" => v.IsListener && v.Trusted,
            "Conn" => !v.IsListener,
            "In" => v.IsIncoming,
            _ => true,
        };
        return ok && (_search.Length == 0 || v.SearchText.Contains(_search, StringComparison.OrdinalIgnoreCase));
    }

    private void Chip_Checked(object sender, RoutedEventArgs e)
    {
        _filter = (string)((RadioButton)sender).Tag;
        if (_view is null) return;
        bool incoming = _filter == "In";
        foreach (var c in new[] { ColPeer, ColFrom, ColAge }) c.Visibility = incoming ? Visibility.Visible : Visibility.Collapsed;
        foreach (var c in new[] { ColProtocol, ColScope, ColPid, ColPublisher, ColRemote }) c.Visibility = incoming ? Visibility.Collapsed : Visibility.Visible;
        FitIncoming();
        _view.Refresh();
        ShowIncoming();
        ShowCount();
    }

    /// <summary>窄窗口看“正在连进来”时收窄程序和对方两列，让来自哪里、连了多久不用横向滚动就能看到。</summary>
    private void FitIncoming()
    {
        bool tight = _filter == "In" && _layout is { Narrow: true };
        if (tight == _tight) return; // 不动用户自己拖过的列宽
        _tight = tight;
        // 宽度是按语言绑定的：用 SetCurrentValue 临时盖住，离开时让绑定重新取值
        if (tight) { ColProgram.SetCurrentValue(DataGridColumn.WidthProperty, new DataGridLength(118)); ColPeer.SetCurrentValue(DataGridColumn.WidthProperty, new DataGridLength(158)); }
        else { BindingOperations.GetBindingExpression(ColProgram, DataGridColumn.WidthProperty)?.UpdateTarget(); ColPeer.Width = new(190); }
    }

    private void Card_Click(object sender, RoutedEventArgs e)
    {
        string tag = (string)((Button)sender).Tag;
        Chips.Children.OfType<RadioButton>().First(c => (string)c.Tag == tag).IsChecked = true;
    }

    private void Search_Changed(object sender, TextChangedEventArgs e)
    {
        _search = SearchBox.Text.Trim();
        _view.Refresh();
        ShowCount();
    }

    private void Grid_Sorting(object sender, DataGridSortingEventArgs e)
    {
        e.Handled = true;
        var dir = e.Column.SortDirection == ListSortDirection.Ascending ? ListSortDirection.Descending : ListSortDirection.Ascending;
        if (e.Column.SortDirection is null && e.Column.SortMemberPath == nameof(RowVm.RiskScore)) dir = ListSortDirection.Descending;
        foreach (var c in Grid1.Columns) c.SortDirection = null;
        using (_view.DeferRefresh())
        {
            _view.SortDescriptions.Clear();
            _view.SortDescriptions.Add(new(e.Column.SortMemberPath, dir));
            if (e.Column.SortMemberPath != nameof(RowVm.Port)) _view.SortDescriptions.Add(new(nameof(RowVm.Port), ListSortDirection.Ascending));
        }
        e.Column.SortDirection = dir;
    }

    /// <summary>跳到仪表盘并选中某个端口；被筛选挡住时自动放宽筛选。</summary>
    public void Locate(EndpointKey key)
    {
        NavDash.IsChecked = true;
        LookupPopup.IsOpen = false;
        if (!_byKey.TryGetValue(key, out var vm)) { Say(new("SayClosedPort")); return; }
        if (!_view.Contains(vm))
        {
            SearchBox.Text = "";
            (vm.IsListener ? ChipListen : ChipConn).IsChecked = true;
        }
        Grid1.SelectedItem = vm;
        Grid1.UpdateLayout();
        Grid1.ScrollIntoView(vm);
    }

    private void Grid_Selection(object sender, SelectionChangedEventArgs e)
    {
        Detail.DataContext = Selected;
        Detail.Visibility = Selected is null ? Visibility.Collapsed : Visibility.Visible;
        DetailScroll.ScrollToTop(); // 换一行后先看到风险，不停在上一行滚到的位置
        ShowIncoming();
    }

    // ---------- 谁正在连进来 ----------

    private const int MaxPeers = 5;
    private DateTime _nextNets;

    /// <summary>更新详情里“连进来”的说明和表格里的时长。只在窗口显示时由已有的刷新带动。</summary>
    private void ShowIncoming()
    {
        if (_app.Monitor.Latest.Rows.Any(r => r.IsIncoming) && DateTime.UtcNow >= _nextNets) ReadNets();
        if (_filter == "In") foreach (var vm in _rows) if (vm.IsIncoming) vm.RefreshPeer();
        if (Selected is not { } s) return;
        string? text = InDetail(s);
        InBlock.Visibility = text is null ? Visibility.Collapsed : Visibility.Visible;
        if (InText.Text != text) InText.Text = text ?? "";
    }

    private string? InDetail(RowVm s)
    {
        if (!s.IsListener)
        {
            if (!s.IsIncoming) return null;
            bool open = s.Row.Via is { } via && _byKey.ContainsKey(via);
            if (s.Row.Dir == Direction.Uncertain) return L.T(s.Row.Via is null ? "InUnsureNoListener" : "InUnsureOther", s.AgeText);
            return L.T("InOne", s.PeerText, s.AgeText) + (open ? "" : L.T("InListenerClosed"));
        }
        if (s.Row.Proto == Proto.Udp) return L.T("InUdp");
        var peers = _rows.Where(v => v.IsIncoming && v.Row.Via == s.Row.Key).OrderBy(v => v.SeenMs).ToList();
        if (peers.Count == 0) return L.T("InNone");
        var lines = peers.Take(MaxPeers).Select(v => L.T("InPeer", v.Remote, v.PeerText, v.AgeText));
        return L.T("InCount", peers.Count) + "\n" + string.Join("\n", lines) + (peers.Count > MaxPeers ? "\n" + L.T("InMore", peers.Count - MaxPeers) : "");
    }

    /// <summary>网卡地址很少变，一分钟内不重读。</summary>
    private async void ReadNets()
    {
        _nextNets = DateTime.UtcNow.AddMinutes(1);
        RowVm.Nets = await Task.Run(LocalNet.Read);
        ShowIncoming();
    }

    private void Grid_RightDown(object sender, MouseButtonEventArgs e)
    {
        var d = e.OriginalSource as DependencyObject;
        while (d is not (null or DataGridRow)) d = d is Visual ? VisualTreeHelper.GetParent(d) : LogicalTreeHelper.GetParent(d);
        if (d is not DataGridRow { Item: RowVm vm } gridRow) { Grid1.ContextMenu = null; return; }
        gridRow.IsSelected = true;
        var menu = new ContextMenu();
        void Add(string text, string act, bool enabled = true, string? tip = null)
        {
            var i = new MenuItem { Header = text, IsEnabled = enabled, ToolTip = tip };
            i.Click += (_, _) => Act(act, vm);
            menu.Items.Add(i);
        }
        Add(vm.TrustText, "trust", vm.CanTrust);
        if (!vm.Trusted) Add(L.T("MenuTrustAll"), "trustall", vm.CanTrust, L.T("MenuTrustAllTip"));
        Add(L.T("BtnAck"), "ack", vm.IsNew);
        menu.Items.Add(new Separator());
        string port = $"{vm.Proto} {vm.Port}";
        if (vm.IsListener) Add(L.T(_app.Watch.Has(WatchList.ForPort(vm.Row)) ? "MenuUnwatchPort" : "MenuWatchPort", port), "watchport", true, L.T("MenuWatchTip"));
        Add(L.T(_app.Watch.Has(WatchList.ForProgram(vm.Row)) ? "MenuUnwatchProgram" : "MenuWatchProgram", vm.Name), "watchprogram", TrustRule.CanTrust(vm.Row.Process), L.T("MenuWatchTip"));
        menu.Items.Add(new Separator());
        Add(L.T("MenuFolder"), "folder", vm.CanOpenFolder);
        Add(L.T("BtnCopy"), "copy");
        menu.Items.Add(new Separator());
        Add(L.T("MenuMore", vm.BlockText), "block");
        Add(L.T("MenuMore", L.T("BtnKill")), "kill", vm.CanKill, vm.KillBlock);
        Grid1.ContextMenu = menu;
    }

    // ---------- 端口占用速查 ----------

    private void Lookup_Changed(object sender, TextChangedEventArgs e) => RunLookup();
    private void Lookup_Focus(object sender, KeyboardFocusChangedEventArgs e) => RunLookup();
    private void Lookup_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape) { LookupPopup.IsOpen = false; e.Handled = true; }
        else if (e.Key == Key.Enter) { RunLookup(); e.Handled = true; }
    }

    private void RunLookup()
    {
        if (PortLookup.Find(LookupBox.Text, _rows.Select(r => r.Row)) is not { } found) { LookupPopup.IsOpen = false; return; }
        (LookupTitle.Text, LookupSub.Text) = (found.Title.Text, found.Sub?.Text ?? "");
        List<RowVm> hits = [.. found.Hits.Select(r => _byKey[r.Key])];
        // 内容没变就不重建列表，避免每秒刷新时按钮在鼠标下闪动
        if (LookupList.ItemsSource is not List<RowVm> cur || !cur.SequenceEqual(hits)) LookupList.ItemsSource = hits;
        LookupPopup.HorizontalOffset = LookupBox.ActualWidth - 462; // 右边对齐输入框，窄屏时不会伸到窗口外
        LookupPopup.IsOpen = true;
    }

    // ---------- 管理动作 ----------

    private void Act_Click(object sender, RoutedEventArgs e)
    {
        var b = (Button)sender;
        if (b.DataContext is RowVm vm) Act((string)b.Tag, vm);
    }

    private async void Act(string act, RowVm vm)
    {
        var row = vm.Row;
        switch (act)
        {
            case "locate": Locate(row.Key); break;
            case "folder": App.OpenFolder(row.Process.Path!); break;
            case "copy":
                try { Clipboard.SetDataObject(vm.Details(), true); Say(new("SayCopied")); }
                catch (System.Runtime.InteropServices.COMException) { Say(new("SayClipboard")); }
                break;
            case "ack": _app.Monitor.Acknowledge([row]); Say(new("SayAcked", $"{row.Port}")); break;
            case "trust" when row.Trusted:
                _app.Monitor.RemoveTrust(row);
                _app.Monitor.LogAction(row, new("NoteUntrust"));
                AfterTrust(new("SayUntrusted", vm.Name));
                break;
            case "trust" or "trustall":
                if (!TrustRule.CanTrust(row.Process)) { Say(new("SayCantTrust")); break; }
                if (row.Signature.State == SignatureState.Pending) { Say(new("SayTrustPending")); break; }
                bool all = act == "trustall";
                if (row.Risk.Level == RiskLevel.High && !ConfirmDialog.Ask(this, new("AskTrust", vm.Name), new("AskTrustBody", vm.ReasonsMsg),
                    new("AskTrustImpact"), new("AskTrustYes"), true)) break;
                if (all && !ConfirmDialog.Ask(this, new("AskTrustAll", vm.Name), new("CopyPath", vm.PathText),
                    new("AskTrustAllImpact"), new("AskTrustAllYes"), false)) break;
                _app.Monitor.AddTrust(TrustRule.For(row, all));
                _app.Monitor.LogAction(row, new(all ? "NoteTrustAll" : "NoteTrust"));
                AfterTrust(all ? new("SayTrustedAll", vm.Name) : new("SayTrusted", vm.Name, $"{row.Port}", AddressText.ScopeMsg(row.Scope)));
                break;
            case "watchport": ToggleWatch(WatchList.ForPort(row)); break;
            case "watchprogram": ToggleWatch(WatchList.ForProgram(row)); break;
            case "kill": await Kill(vm, row); break;
            case "block": await Block(vm, row); break;
        }
    }

    private static string WatchTitle(WatchItem i) => i.Program is null ? $"{(i.Proto == Proto.Tcp ? "TCP" : "UDP")} {i.Port}" : Stored.Show(i.Name ?? i.Program);

    private void ToggleWatch(WatchItem item)
    {
        string title = WatchTitle(item);
        bool had = _app.Watch.Has(item);
        if (had) _app.Watch.Remove(item);
        else if (!_app.Watch.Add(item, _app.Monitor.Latest)) { Say(new("SayWatchFull", WatchData.Max)); return; }
        var msg = new Msg(had ? "SayUnwatched" : "SayWatched", title);
        Say(_app.SaveWatch() ? msg : new("SayNotSaved", msg));
        ShowWatch();
    }

    private void Unwatch_Click(object sender, RoutedEventArgs e)
    {
        if (((Button)sender).DataContext is WatchVm v) ToggleWatch(v.Item);
    }

    /// <summary>设置页里的关注列表；没停在设置页时不更新。</summary>
    public void ShowWatch()
    {
        if (NavSet.IsChecked != true) return;
        List<WatchVm> items = [.. _app.Watch.Items.Select(i => new WatchVm(i, WatchTitle(i), _app.Watch.Status(i).Text))];
        if (WatchItems.ItemsSource is not List<WatchVm> cur || !cur.SequenceEqual(items)) WatchItems.ItemsSource = items;
    }

    private void AfterTrust(Msg msg)
    {
        bool saved = _app.SaveSettings();
        Say(saved ? msg : new("SayNotSaved", msg));
        LoadSettings();
    }

    private async Task Kill(RowVm vm, PortRow row)
    {
        if (vm.KillBlock is { } why) { Say(Msg.Raw(why)); return; }
        var id = row.Process.Id;
        LookupPopup.IsOpen = false;
        int ports = _rows.Count(r => r.IsListener && r.Row.Process.Id == id);
        var svc = vm.HasServices ? new Msg("AskKillServices", vm.Services) : null;
        if (!ConfirmDialog.Ask(this, new("AskKill", vm.Name, id.Pid), new("AskKillBody", vm.PathText, Stored.Msg(row.Process.ParentText)),
            new("AskKillImpact", ports, svc), new("BtnKill"), true)) return;
        var r = await Task.Run(() => ProcessKiller.Kill(id));
        if (r == KillResult.AccessDenied)
        {
            if (!ConfirmDialog.Ask(this, new("AskElevate"), new("AskElevateBody", vm.Name),
                new("AskElevateImpact"), new("AskElevateYes"), false)) return;
            int? code = await Elevation.RunAsync(Environment.ProcessPath!, ProcessKiller.ElevatedArgs(id));
            r = code is null ? KillResult.Cancelled : Enum.IsDefined((KillResult)code.Value) ? (KillResult)code.Value : KillResult.Failed;
        }
        _app.Monitor.LogAction(row, r == KillResult.Success ? new("NoteKilled") : new("NoteKillFailed", ProcessKiller.DescribeMsg(r)));
        Say(new("SayKill", vm.Name, ProcessKiller.DescribeMsg(r)));
    }

    private async Task Block(RowVm vm, PortRow row)
    {
        LookupPopup.IsOpen = false;
        await SetBlocked(new(Firewall.RuleName(row.Proto, row.Port), row.Proto, row.Port), vm.Blocked, note => _app.Monitor.LogAction(row, note));
    }

    private async void Unblock_Click(object sender, RoutedEventArgs e)
    {
        if (((Button)sender).DataContext is not BlockedVm { Rule: var r }) return;
        await SetBlocked(r, true, note => _app.Monitor.LogAction(r.Proto, r.Port, note));
    }

    private async Task SetBlocked(FirewallRule target, bool unblock, Action<Msg> log)
    {
        string port = $"{(target.Proto == Proto.Tcp ? "TCP" : "UDP")} {target.Port}", rule = target.Name;
        bool go = unblock
            ? ConfirmDialog.Ask(this, new("AskUnblock", port), new("AskUnblockBody", rule), new("AskUnblockImpact"), new("AskUnblockYes"), false)
            : ConfirmDialog.Ask(this, new("AskBlock", port), new("AskBlockBody", rule), new("AskBlockImpact"), new("AskBlockYes"), true);
        if (!go) return;
        int? code = await Elevation.RunAsync(Firewall.NetshPath, unblock ? Firewall.UnblockArgs(rule) : Firewall.BlockArgs(target.Proto, target.Port));
        // 以实际规则为准，而不是只看退出码
        bool? exists = await Task.Run(() => Firewall.ReadOwnRules()?.Any(r => r.Name == rule));
        bool ok = code == 0 && exists == !unblock;
        log(new((ok, unblock) switch { (true, true) => "NoteUnblocked", (true, false) => "NoteBlocked", (false, true) => "NoteUnblockFailed", _ => "NoteBlockFailed" }));
        Say(ok ? new(unblock ? "SayUnblocked" : "SayBlocked", port) : code is null ? new("SayCancelled") : exists is null ? new(unblock ? "SayUnblockUnknown" : "SayBlockUnknown")
            : new(unblock ? "SayUnblockFailed" : "SayBlockFailed", code));
        RefreshFirewall();
    }

    private void AckAll_Click(object sender, RoutedEventArgs e)
    {
        var plan = _app.Monitor.PlanAcknowledgeAll();
        if (plan.Count == 0) { Say(new("SayNoNew")); return; }
        var risk = Msg.Join(plan.Notable == 0 ? new("AskAckAllNone") : new("AskAckAllSome", plan.Notable, plan.High, plan.Notable - plan.High),
            plan.Checking > 0 ? new("AskAckAllChecking", plan.Checking) : null);
        if (!ConfirmDialog.Ask(this, new("AskAckAll", plan.Count), risk, new("AskAckAllImpact"), new("AskAckAllYes"), true) || _app.Exiting) return;
        var (done, skipped) = _app.Monitor.AcknowledgeAll(plan);
        ShowUndo();
        Say(Msg.Join(done > 0 ? new("SayAckedAll", done) : new("SayAckedNone"), skipped > 0 ? new("SaySkipped", skipped) : null));
    }

    private void UndoAck_Click(object sender, RoutedEventArgs e)
    {
        var (restored, kept) = _app.Monitor.UndoAcknowledgeAll();
        ShowUndo();
        Say(Msg.Join(new("SayUndone", restored), kept > 0 ? new("SayUndoKept", kept) : null));
    }

    // ---------- 事件与时间线 ----------

    private async void LoadRecent()
    {
        var recent = await Task.Run(() => _app.History.ReadLatest(MaxRecent));
        _events.Clear();
        for (int i = recent.Count - 1; i >= 0; i--) _events.Add(new(recent[i]));
        NoEvents.Visibility = _events.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    public void AddEvents(IReadOnlyList<HistoryEvent> events)
    {
        foreach (var e in events.TakeLast(MaxRecent)) _events.Insert(0, new(e));
        while (_events.Count > MaxRecent) _events.RemoveAt(_events.Count - 1);
        NoEvents.Visibility = Visibility.Collapsed;
        if (!TimePage.IsVisible || _rangeStart.AddHours(_rangeHours) <= DateTime.Now) return;
        foreach (var e in events) _range.Insert(0, new(e)); // 增量追加，不重读文件
        ShowRange();
    }

    private void SetRange(DateTime start, int hours)
    {
        (_rangeStart, _rangeHours) = (start, hours);
        Bars.ClearSelection();
        LoadRange();
    }

    private async void LoadRange()
    {
        int seq = ++_loadSeq;
        DateTime from = _rangeStart, to = from.AddHours(_rangeHours);
        ShowDay();
        NextDay.IsEnabled = from.Date < DateTime.Today;
        var list = await Task.Run(() => _app.History.Read(from.ToUniversalTime(), to.ToUniversalTime()));
        if (seq != _loadSeq) return;
        list.Reverse();
        _range = [.. list.Select(e => new EventVm(e))];
        ShowRange();
    }

    private void ShowDay()
    {
        string Hour(DateTime t) => t.ToString(L.T("HourFormat"), L.Culture);
        DayText.Text = _rangeHours == 24 && _rangeStart.Hour == 0 ? _rangeStart.ToString(L.T("DayFormat"), L.Culture) : L.T("HourRange", Hour(_rangeStart), Hour(_rangeStart.AddHours(_rangeHours)));
    }

    private List<EventVm> Shown()
    {
        string q = TimeSearch.Text.Trim();
        var from = _rangeStart.AddHours(Math.Max(0, Bars.Selected)).ToUniversalTime();
        return [.. _range.Where(v => v.Match(q) && (Bars.Selected < 0 || (v.Event.TimeUtc >= from && v.Event.TimeUtc < from.AddHours(1))))];
    }

    private void ShowRange()
    {
        string q = TimeSearch.Text.Trim();
        Bars.SetData(_rangeStart, _rangeHours, _range.Where(v => v.Match(q)).Select(v => v.Event));
        var shown = Shown();
        TimeGrid.ItemsSource = shown;
        TimeEmpty.Visibility = shown.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ShowHour(shown.Count);
    }

    private void ShowHour(int count) => HourText.Text = Bars.Selected < 0 ? L.T("HourAll", count) : L.T("HourOnly", $"{_rangeStart.AddHours(Bars.Selected):HH}", $"{_rangeStart.AddHours(Bars.Selected + 1):HH}", count);

    private void TimeSearch_Changed(object sender, TextChangedEventArgs e) => ShowRange();
    private void PrevDay_Click(object sender, RoutedEventArgs e) => SetRange(_rangeStart.Date.AddDays(-1), 24);
    private void NextDay_Click(object sender, RoutedEventArgs e) => SetRange(_rangeStart.Date.AddDays(1), 24);
    private void Today_Click(object sender, RoutedEventArgs e) => SetRange(DateTime.Today, 24);
    private void LastNight_Click(object sender, RoutedEventArgs e) => SetRange(DateTime.Today.AddHours(-6), 14);
    private void Export_Click(object sender, RoutedEventArgs e) => Export([.. Shown().Select(v => v.Event).Reverse()]);
    private void ExportAll_Click(object sender, RoutedEventArgs e) => Export(null);

    private async void Export(List<HistoryEvent>? events)
    {
        var d = new Microsoft.Win32.SaveFileDialog { Filter = L.T("CsvFilter") + "|*.csv", FileName = L.T("CsvName", $"{DateTime.Now:yyyyMMdd-HHmm}") };
        if (d.ShowDialog(this) != true) return;
        try
        {
            int n = await Task.Run(() =>
            {
                var list = events ?? _app.History.Read();
                using var w = new StreamWriter(d.FileName, false, new UTF8Encoding(true)); // 带 BOM，Excel 才能正确显示中文
                CsvExport.Write(w, list);
                return list.Count;
            });
            Say(new("SayExported", n, d.FileName));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Say(new("SayExportFailed", e.Message)); }
    }

    // ---------- 设置 ----------

    public void LoadSettings()
    {
        bool was = _loading;
        _loading = true;
        var s = _app.Settings;
        (s.ScanSeconds switch { 2 => Scan2, 5 => Scan5, _ => Scan1 }).IsChecked = true;
        SwNotify.IsChecked = s.Notifications;
        (s.NotifyAllPorts ? NotifyAll : NotifyNotable).IsChecked = true;
        (s.Language switch { LanguageRule.Chinese => LangZh, LanguageRule.English => LangEn, _ => LangSystem }).IsChecked = true;
        LangSub.Text = L.T(L.HasChinese ? "SetLanguageSub" : "SetLanguageMissing");
        SwTray.IsChecked = s.CloseToTray;
        SwDrawing.IsChecked = s.SmoothDrawing;
        ShowDrawing();
        SwMini.IsChecked = s.MiniVisible;
        SwAuto.IsChecked = AutoStart.IsEnabled(Environment.ProcessPath!);
        ShowHotkey();
        var trust = _app.Monitor.TrustRules();
        TrustList.ItemsSource = trust;
        NoTrust.Visibility = trust.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        DataText.Text = L.T("SetDataText", _app.DataDir);
        if (WatchItems.ItemsSource != null) WatchItems.ItemsSource = null; // 换语言后重建，按钮的读屏文字才会跟着变
        ShowWatch();
        _loading = was;
    }

    private void Scan_Checked(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        _app.Settings.ScanSeconds = int.Parse((string)((RadioButton)sender).Tag);
        _app.SaveSettings();
    }

    private void Lang_Checked(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        string tag = (string)((RadioButton)sender).Tag;
        // 先让按钮自己画成选中，再换语言
        Dispatcher.BeginInvoke(DispatcherPriority.Background, () => _app.SetLanguage(tag));
    }

    /// <summary>
    /// 换了语言：XAML 里的固定文字自己会变，这里补上代码里写进去的。窗口、数据行和列表都是原来那些，
    /// 所以选中项、筛选、搜索、滚动位置和当前页面都不动。
    /// </summary>
    public void Relabel()
    {
        foreach (var vm in _rows) vm.Relabel();
        foreach (var v in _events) v.Relabel();
        foreach (var v in _range) v.Relabel();
        // 按文字排序或正在搜索时，顺序和结果要按新文字重算
        if (_search.Length > 0 || _view.SortDescriptions[0].PropertyName is nameof(RowVm.ScopeText) or nameof(RowVm.State) or nameof(RowVm.Publisher) or nameof(RowVm.Name) or nameof(RowVm.PathText) or nameof(RowVm.PeerText)) _view.Refresh();
        if (Grid1.ContextMenu is { IsOpen: true } menu) menu.IsOpen = false;
        _layout = null;
        Arrange();
        Sync(_app.Monitor.Latest, Stats.From(_app.Monitor.Latest.Rows));
        LoadSettings();
        if (_rulesRead) ShowBlocked(_rules);
        ShowSaveProblem();
        ShowAway();
        ShowMax();
        ShowDay();
        ShowHour((TimeGrid.ItemsSource as List<EventVm>)?.Count ?? 0);
        Bars.InvalidateVisual();
        RadarView.InvalidateVisual();
    }

    private void NotifyLevel_Checked(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        _app.Settings.NotifyAllPorts = sender == NotifyAll;
        _app.SaveSettings();
    }

    private void Switch_Click(object sender, RoutedEventArgs e)
    {
        var s = _app.Settings;
        if (_loading) return;
        if (sender == SwNotify) s.Notifications = SwNotify.IsChecked == true;
        else if (sender == SwTray) s.CloseToTray = SwTray.IsChecked == true;
        else if (sender == SwDrawing) _app.Drawing.SetEnabled(s.SmoothDrawing = SwDrawing.IsChecked == true);
        else if (sender == SwMini) _app.SetMini(SwMini.IsChecked == true);
        else if (sender == SwAuto)
        {
            try { AutoStart.Set(SwAuto.IsChecked == true, Environment.ProcessPath!); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException) { Say(new("SayAutoFailed", ex.Message)); }
            LoadSettings();
        }
        _app.SaveSettings();
    }

    /// <summary>开关下面的说明；打开了却没用上显卡时写明原因。</summary>
    public void ShowDrawing()
    {
        string? why = _app.Drawing.State switch { DrawingState.Remote => "DrawingRemote", DrawingState.NoGpu => "DrawingNoGpu", DrawingState.Failed => "DrawingFailed", _ => null };
        DrawingText.Text = L.T(why ?? "SetDrawingSub");
        DrawingText.Foreground = (Brush)FindResource(why is null ? "Muted" : "Warn");
    }

    /// <summary>正在设置里按新组合：这时按到现有的快捷键不弹小窗口。</summary>
    public bool CapturingHotkey => HotkeyBox.IsKeyboardFocused;

    /// <summary>开关只反映真实状态：登记失败就是关着的。</summary>
    private void ShowHotkey(string? typing = null, Msg? note = null)
    {
        bool was = _loading;
        _loading = true;
        SwHotkey.IsChecked = _app.Hotkey != null;
        _loading = was;
        HotkeyBox.Text = typing ?? _app.Settings.Hotkey;
        note ??= _app.HotkeyProblem;
        HotkeyText.Text = note?.Text ?? L.T(CapturingHotkey ? "HotkeyCapture" : "HotkeyIdle");
        HotkeyText.Foreground = (Brush)FindResource(note is null ? "Muted" : "Warn");
    }

    private void Hotkey_Click(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        if (!_app.SetHotkey(SwHotkey.IsChecked == true, HotkeyCombo.Parse(_app.Settings.Hotkey)!.Value))
        {
            _app.Settings.HotkeyOn = false; // 亲手打开却没成功：就是没开，下次启动也不再试
            _app.SaveSettings();
        }
        ShowHotkey();
    }

    private void Hotkey_Focus(object sender, KeyboardFocusChangedEventArgs e) => ShowHotkey();

    private void Hotkey_KeyDown(object sender, KeyEventArgs e)
    {
        var key = e.Key switch { Key.System => e.SystemKey, Key.ImeProcessed => e.ImeProcessedKey, _ => e.Key };
        uint mods = (uint)(Keyboard.Modifiers & (ModifierKeys.Alt | ModifierKeys.Control | ModifierKeys.Shift));
        if (key is Key.Tab or Key.Escape || (mods == 0 && key is Key.Enter or Key.Space)) return; // 键盘操作仍能离开这里
        e.Handled = true;
        TryHotkey(mods, key);
    }

    private void TryHotkey(uint mods, Key key)
    {
        if (key is Key.LeftCtrl or Key.RightCtrl or Key.LeftAlt or Key.RightAlt or Key.LeftShift or Key.RightShift or Key.LWin or Key.RWin) { ShowHotkey(HotkeyCombo.Prefix(mods) + "…"); return; }
        var combo = new HotkeyCombo(mods, (uint)KeyInterop.VirtualKeyFromKey(key));
        if (!combo.IsValid) { ShowHotkey(null, new("HotkeyInvalid")); return; }
        if (_app.SetHotkey(_app.Hotkey != null || _app.Settings.HotkeyOn, combo)) Say(new("SayHotkey", combo.ToString()));
        ShowHotkey();
    }

    private void Untrust_Click(object sender, RoutedEventArgs e)
    {
        if (((Button)sender).DataContext is not TrustRule r) return;
        _app.Monitor.RemoveTrust(r);
        AfterTrust(new("SayUntrusted", r.Name));
    }

    private void OpenData_Click(object sender, RoutedEventArgs e) => App.OpenFolder(_app.DataDir);

    private void Rebase_Click(object sender, RoutedEventArgs e)
    {
        if (!ConfirmDialog.Ask(this, new("AskRebase"), new("AskRebaseBody"), new("AskRebaseImpact"), new("AskRebaseYes"), false)) return;
        _app.Monitor.ResetBaseline();
        ShowUndo();
        Say(new("NoteRebaseline"));
    }

    // ---------- 窗口 ----------

    /// <summary>
    /// 随窗口大小调整布局。窄（半屏）：收起雷达和最近事件，把宽度让给表格，详情改成上下排。
    /// 矮（四分之一屏）：指标卡压成一行，详情限高可滚动，保证表格至少能看到几行。
    /// </summary>
    private void Arrange()
    {
        bool narrow = Root.ActualWidth < 1080, low = Root.ActualHeight < 640;
        if (_layout == (narrow, low)) return;
        _layout = (narrow, low);
        SideCol.Width = new(narrow ? 172 : 316);
        SidePanel.Visibility = narrow ? Visibility.Collapsed : Visibility.Visible;
        Grid.SetColumnSpan(TableCard, narrow ? 2 : 1);
        TableCard.Margin = new(0, 0, narrow ? 0 : 12, 0);

        var sub = low ? Visibility.Collapsed : Visibility.Visible;
        foreach (var t in new[] { SListen, SConn, SNew, SRisk, LookupLabel }) t.Visibility = sub;
        foreach (var t in new[] { NListen, NConn, NNew, NRisk }) { t.FontSize = low ? 17 : 26; t.Margin = new(low ? 8 : 0, 0, 0, 0); }
        foreach (Button card in Cards.Children)
        {
            card.Padding = low ? new(10, 5, 6, 5) : new(14, 9, 14, 9);
            card.Margin = new(0, 0, narrow ? 7 : 10, 0);
            var panel = (StackPanel)card.Content;
            panel.Orientation = low ? Orientation.Horizontal : Orientation.Vertical;
            ((TextBlock)panel.Children[0]).VerticalAlignment = VerticalAlignment.Center;
        }
        LookupCard.Padding = low ? new(5) : new(narrow ? 10 : 14, 9, narrow ? 10 : 14, 9);
        LookupBox.Margin = new(0, low ? 0 : 7, 0, 0);
        LookupBox.Tag = L.T(narrow ? "LookupHintShort" : "LookupHint");
        LookupBox.FontSize = narrow ? 13 : 15;

        DetailRiskCol.Width = narrow ? new(0) : new(4, GridUnitType.Star);
        Grid.SetColumn(DetailRisk, narrow ? 0 : 1);
        Grid.SetRow(DetailRisk, narrow ? 1 : 0);
        DetailRisk.Margin = new(0, narrow ? 8 : 0, 14, 0);
        // 又窄又矮：详情只有约 100 像素高，把风险移到程序名下面、路径上面，不用滚动就能看到
        Panel host = narrow && low ? DetailInfo : DetailGrid;
        if (DetailRisk.Parent != host)
        {
            ((Panel)DetailRisk.Parent).Children.Remove(DetailRisk);
            host.Children.Insert(host == DetailInfo ? 1 : host.Children.Count, DetailRisk);
        }
        if (host == DetailInfo) DetailRisk.Margin = new(0, 1, 0, 4);
        ReasonScroll.MaxHeight = narrow ? double.PositiveInfinity : 112;
        ReasonScroll.VerticalScrollBarVisibility = narrow ? ScrollBarVisibility.Disabled : ScrollBarVisibility.Auto;
        DetailScroll.MaxHeight = low ? 112 : narrow ? 240 : double.PositiveInfinity;
        Detail.Padding = low ? new(12, 6, 8, 6) : new(14, 11, 14, 11);

        TimeSearch.Width = narrow ? 166 : 230;
        DayText.MinWidth = narrow ? 130 : 190;
        DayText.Margin = new(narrow ? 5 : 12, 0, narrow ? 5 : 12, 0);
        DayText.FontSize = narrow ? 13 : 15;
        TodayBtn.Margin = new(narrow ? 6 : 12, 0, 0, 0);
        foreach (var b in new[] { PrevDay, NextDay, TodayBtn, LastNight }) b.Padding = new(narrow ? 8 : 12, 5, narrow ? 8 : 12, 5);
        BarsRow.Height = new(low ? 120 : 170);
        foreach (var c in Chips.Children.OfType<RadioButton>()) c.Margin = new(0, 0, narrow ? 3 : 6, 0);
        FitIncoming();
    }

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (SetPage is null) return;
        DashPage.Visibility = NavDash.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        TimePage.Visibility = NavTime.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        SetPage.Visibility = NavSet.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        if (NavTime.IsChecked == true) LoadRange();
        if (NavSet.IsChecked == true) { LoadSettings(); RefreshFirewall(); }
    }

    private void Min_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void Max_Click(object sender, RoutedEventArgs e) => _frame.Toggle();
    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void OnState()
    {
        bool max = WindowState == WindowState.Maximized;
        if (WindowState != WindowState.Minimized)
        {
            RestoreState = WindowState;
        }
        MaxBtn.Content = max ? "\uE923" : "\uE922";
        ShowMax();
        OnShownChanged();
    }

    /// <summary>标题栏图标约 20 逻辑像素：按当前缩放挑最接近的一张，一个像素对一个像素显示。</summary>
    private void ShowIcon(double scale)
    {
        var frames = System.Windows.Media.Imaging.BitmapDecoder.Create(new Uri("pack://application:,,,/WinProPort;component/Assets/app.ico"), System.Windows.Media.Imaging.BitmapCreateOptions.None, System.Windows.Media.Imaging.BitmapCacheOption.OnLoad).Frames;
        var f = frames[IconSize.Nearest([.. frames.Select(x => x.PixelWidth)], 20 * scale)];
        TitleIcon.Source = f;
        TitleIcon.Width = TitleIcon.Height = f.PixelWidth / scale;
    }

    private void ShowMax() => System.Windows.Automation.AutomationProperties.SetName(MaxBtn, L.T(WindowState == WindowState.Maximized ? "Restore" : "Maximize"));

    private void OnShownChanged()
    {
        bool active = IsVisible && WindowState != WindowState.Minimized;
        _tick.IsEnabled = active;
        RadarView.Paused = false;
        if (!_app.Exiting) _app.Drawing.SetShown(active);
        if (active) Sync(_app.Monitor.Latest, Stats.From(_app.Monitor.Latest.Rows));
        else
        {
            foreach (var vm in _fresh.Keys) vm.Fresh = false;
            _fresh.Clear();
            RadarView.SetRows(_rows); // 高亮清掉了，雷达也要知道，否则波纹会一直跑
        }
        _app.OnPresence();
    }

    public void SavePlacement()
    {
        var s = _app.Settings;
        var b = RestoreBounds;
        s.WindowMaximized = RestoreState == WindowState.Maximized;
        if (b.IsEmpty || !double.IsFinite(b.Left)) return;
        (s.WindowLeft, s.WindowTop, s.WindowWidth, s.WindowHeight) = (b.Left, b.Top, b.Width, b.Height);
    }

    /// <summary>首次关闭：说明去向，并给出真正退出的选择。取消（Esc、Alt+F4）则窗口留着，下次关闭再问。</summary>
    private void AskFirstClose()
    {
        bool? toTray = null;
        try
        {
            if (!_app.Exiting)
                toTray = ConfirmDialog.Choose(this, new("AskClose"), new("AskCloseBody"), new("AskCloseImpact"), new("AskCloseTray"), new("AskCloseQuit"));
        }
        finally { _askingClose = false; }
        if (_app.Exiting || toTray is not { } tray) return; // 提示开着时从托盘菜单退出了，或者选了取消
        _app.Settings.TrayHintShown = true;
        _quitOnClose = !tray;
        if (tray) _app.HintTray();
        Close();
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_app.Exiting) return;
        var s = _app.Settings;
        if (s.CloseToTray && !s.TrayHintShown)
        {
            // 不能在 Closing 里等用户回答：那期间窗口处于“正在关闭”，从托盘退出或打开主窗口都会出错。先取消，出了这个事件再问
            e.Cancel = true;
            if (_askingClose) return;
            _askingClose = true;
            Dispatcher.BeginInvoke(AskFirstClose);
            return;
        }
        bool quit = !s.CloseToTray || _quitOnClose;
        SavePlacement();
        _tick.Stop();
        _app.SaveSettings();
        // 缩到托盘时真正销毁窗口（监控在后台继续），把界面占用的内存还给系统；再次打开时重建
        if (quit) Dispatcher.BeginInvoke(_app.Quit);
        else _app.ReleaseUiMemory();
    }
}
