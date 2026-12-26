using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Text;
using System.Windows.Data;
using System.Windows.Threading;

namespace WinProPort;

/// <summary>设置页“已封锁的端口”里的一项。</summary>
public sealed record BlockedVm(FirewallRule Rule, string Users)
{
    public string Title => $"{(Rule.Proto == Proto.Tcp ? "TCP" : "UDP")} {Rule.Port}";
    public string UnblockName => $"解封 {Title}";
}

/// <summary>历史事件的展示包装。</summary>
public sealed class EventVm(HistoryEvent e)
{
    private static Brush Res(string k) => (Brush)Application.Current.FindResource(k);
    public HistoryEvent Event => e;
    private DateTime Local => e.TimeUtc.ToLocalTime();
    public string Time => Local.Date == DateTime.Today ? Local.ToString("HH:mm:ss") : Local.ToString("MM-dd HH:mm");
    public string FullTime => Local.ToString("MM-dd HH:mm:ss");
    public string PortText => e.Port is null ? "" : $"{e.Proto?.ToString().ToUpperInvariant()} {e.Port}";
    public string RiskText => e.RiskLabel ?? "";
    public string Glyph => e.Kind switch { EventKind.Opened => "▲", EventKind.Verified => "●", EventKind.Closed => "▽", EventKind.Action => "◆", _ => "■" };
    public Brush Brush => e.Kind == EventKind.Closed ? Res("Muted") : e.Kind is not (EventKind.Opened or EventKind.Verified) ? Res("Info")
        : e.Risk switch { RiskLevel.High => Res("Bad"), RiskLevel.Medium => Res("Warn"), _ => Res("Accent") };
    public string Text => e.Port is null ? e.Note ?? "" : e.Kind == EventKind.Action ? $"{e.Note} · {PortText}" : e.Kind == EventKind.Verified ? $"{PortText} 核实为{RiskText} · {e.Name}" : $"{PortText} {e.KindLabel} · {e.Name}";
    public string Tip => e.Port is null ? e.Note ?? "" : $"{PortText} {e.KindLabel}\n程序：{e.Name}（PID {e.Pid}）\n路径：{e.Path}\n风险：{RiskText}" + (e.Note is null ? "" : "\n" + e.Note);
    public bool Match(string q) => q.Length == 0 || $"{PortText}\n{e.Name}\n{e.Path}\n{e.Address}\n{e.Pid}\n{e.Publisher}\n{e.Services}\n{e.Note}".Contains(q, StringComparison.OrdinalIgnoreCase);
}

public partial class MainWindow : Window
{
    private const int MaxRecent = 60;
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
    private (bool Narrow, bool Low)? _layout;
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
        foreach (var p in new[] { nameof(RowVm.RiskScore), nameof(RowVm.IsNew), nameof(RowVm.Trusted), nameof(RowVm.State) }) _view.LiveFilteringProperties.Add(p);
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
        Closing += OnClosing;
        LoadSettings();
        LoadRecent();
        ShowSaveProblem();
        ShowUndo();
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
        SConn.Text = $"另有 {s.Tracked - s.Connections} 个收尾/握手中";
        NNew.Text = s.New.ToString();
        NNew.Foreground = (Brush)FindResource(s.New > 0 ? "Accent" : "Text");
        NRisk.Text = s.High.ToString();
        NRisk.Foreground = (Brush)FindResource(s.High > 0 ? "Bad" : "Text");
        SRisk.Text = $"另有 {s.Medium} 个值得留意";
        AckAllBtn.IsEnabled = s.New > 0;
        RadarSum.Text = $"本机 {s.Listen - s.Lan} · 局域网 {s.Lan}";
        if (listeners) RadarView.SetRows(_rows);
        if (LookupPopup.IsOpen) RunLookup();
        ShowCount();
        ShowStatus();
    }

    private void ShowCount()
    {
        CountText.Text = $"显示 {_view.Count} 条";
        EmptyText.Visibility = _view.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyText.Text = _app.Monitor.Latest.Version == 0 ? "正在读取端口…" : _search.Length > 0 ? "没有符合搜索条件的端口"
            : _filter switch { "New" => "没有新增端口", "Risk" => "没有可疑或需要留意的端口", "Trust" => "还没有信任任何端口", _ => "没有数据" };
    }

    private void ShowStatus()
    {
        if (DateTime.UtcNow < _sayUntil) return;
        string? err = _app.Monitor.LastError;
        StatusDot.Fill = (Brush)FindResource(err is null ? "Good" : "Bad");
        StatusText.Foreground = (Brush)FindResource("Muted");
        var b = _app.Monitor.BaselineUtc;
        StatusText.Text = err is null
            ? $"实时监控中 · 每 {_app.Settings.ScanSeconds} 秒扫描 · 基线记录于 {b?.ToLocalTime():yyyy-MM-dd HH:mm} · 数据只保存在本机"
            : "扫描出错，正在重试：" + err;
    }

    /// <summary>在状态栏显示一条操作结果。</summary>
    public void Say(string text)
    {
        _sayUntil = DateTime.UtcNow.AddSeconds(8);
        StatusText.Text = text;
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
        ShowStatus();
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
        List<BlockedVm> items = [.. (rules ?? []).Select(rule =>
        {
            var users = _rows.Where(v => v.IsListener && v.Row.Proto == rule.Proto && v.Row.Port == rule.Port).Select(v => v.Name).Distinct().ToList();
            return new BlockedVm(rule, users.Count == 0 ? "目前没有程序在用这个端口" : "正在使用：" + string.Join("、", users));
        })];
        // 内容没变就不重建，避免定时刷新时按钮在鼠标下闪动
        if (BlockedList.ItemsSource is not List<BlockedVm> cur || !cur.SequenceEqual(items)) BlockedList.ItemsSource = items;
        NoBlocked.Text = rules is null ? "读取防火墙规则失败，暂时无法列出。" : "没有封锁任何端口。在仪表盘选中一行后点“封锁端口”，封锁后会列在这里。";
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
            _ => true,
        };
        return ok && (_search.Length == 0 || v.SearchText.Contains(_search, StringComparison.OrdinalIgnoreCase));
    }

    private void Chip_Checked(object sender, RoutedEventArgs e)
    {
        _filter = (string)((RadioButton)sender).Tag;
        if (_view is null) return;
        _view.Refresh();
        ShowCount();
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
        if (!_byKey.TryGetValue(key, out var vm)) { Say("这个端口已经关闭，可以在时间线里查看记录"); return; }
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
        if (!vm.Trusted) Add("信任该程序的所有端口", "trustall", vm.CanTrust, "适合浏览器等不断更换端口的程序");
        Add("标为已知", "ack", vm.IsNew);
        menu.Items.Add(new Separator());
        Add("打开文件位置", "folder", vm.CanOpenFolder);
        Add("复制详情", "copy");
        menu.Items.Add(new Separator());
        Add(vm.BlockText + "…", "block");
        Add("结束进程…", "kill", vm.CanKill, vm.KillBlock);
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
        string text = LookupBox.Text.Trim();
        if (text.Length == 0) { LookupPopup.IsOpen = false; return; }
        List<RowVm> hits = [];
        if (!ushort.TryParse(text, out var port) || port == 0)
            (LookupTitle.Text, LookupSub.Text) = ("请输入 1–65535 的端口号", "");
        else
        {
            var all = _rows.Where(r => r.Port == port).OrderByDescending(r => r.IsListener).ToList();
            hits = [.. all.Where(r => r.IsListener)];
            int conns = all.Count - hits.Count;
            if (hits.Count > 0)
            {
                LookupTitle.Text = $"端口 {port} 正被 {string.Join("、", hits.Select(h => h.Name).Distinct())} 占用";
                LookupSub.Text = conns > 0 ? $"另有 {conns} 个使用该端口的连接" : "";
            }
            else if (conns > 0)
            {
                hits = [.. all.Take(5)];
                LookupTitle.Text = $"端口 {port} 没有程序在监听，但有 {conns} 个连接正在使用";
                LookupSub.Text = "以下是正在使用它的程序";
            }
            else (LookupTitle.Text, LookupSub.Text) = ($"端口 {port} 目前空闲", "没有程序在监听或使用它");
        }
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
                try { Clipboard.SetDataObject(vm.Details(), true); Say("已复制详情"); }
                catch (System.Runtime.InteropServices.COMException) { Say("剪贴板正被其他程序占用，请重试"); }
                break;
            case "ack": _app.Monitor.Acknowledge([row]); Say($"已把端口 {row.Port} 标为已知"); break;
            case "trust" when row.Trusted:
                _app.Monitor.RemoveTrust(row);
                _app.Monitor.LogAction(row, "取消信任");
                AfterTrust($"已取消对 {vm.Name} 的信任");
                break;
            case "trust" or "trustall":
                if (!TrustRule.CanTrust(row.Process)) { Say("无法核实这个程序的身份，不能信任"); break; }
                if (row.Signature.State == SignatureState.Pending) { Say("签名还在检查，请稍后再试"); break; }
                bool all = act == "trustall";
                if (row.Risk.Level == RiskLevel.High && !ConfirmDialog.Ask(this, $"信任 {vm.Name}？", $"它目前被标为“可疑”：\n{vm.ReasonTip}",
                    "信任后不再为它弹通知，也不再计入可疑数。请确认你认识这个程序。", "仍然信任", true)) break;
                if (all && !ConfirmDialog.Ask(this, $"信任 {vm.Name} 的所有端口？", $"路径：{vm.PathText}",
                    "影响：\n• 它现在和以后打开的任何端口都不再弹通知，不限监听范围，包括对局域网开放的端口\n• 程序文件换成别的发布者或内容后，信任自动失效\n• 只想信任眼前这一个端口，请改用“信任此端口”", "信任所有端口", false)) break;
                _app.Monitor.AddTrust(TrustRule.For(row, all));
                _app.Monitor.LogAction(row, all ? "信任该程序的所有端口" : "信任此端口");
                AfterTrust($"已信任 {vm.Name}" + (all ? " 的所有端口" : $" 的端口 {row.Port}（{vm.ScopeText}）"));
                break;
            case "kill": await Kill(vm, row); break;
            case "block": await Block(vm, row); break;
        }
    }

    private void AfterTrust(string msg)
    {
        bool saved = _app.SaveSettings();
        Say(saved ? msg : msg + "，但没有保存成功，退出后可能失效");
        LoadSettings();
    }

    private async Task Kill(RowVm vm, PortRow row)
    {
        if (vm.KillBlock is { } why) { Say(why); return; }
        var id = row.Process.Id;
        LookupPopup.IsOpen = false;
        int ports = _rows.Count(r => r.IsListener && r.Row.Process.Id == id);
        string svc = vm.HasServices ? $"\n• 会同时停止它承载的服务：{vm.Services}" : "";
        if (!ConfirmDialog.Ask(this, $"结束 {vm.Name}（PID {id.Pid}）？", $"路径：{vm.PathText}\n父进程：{vm.Parent}",
            $"影响：\n• 程序会立即关闭，未保存的内容会丢失\n• 它占用的 {ports} 个监听端口会一起关闭{svc}\n• 部分程序可能会自动重新启动", "结束进程", true)) return;
        var r = await Task.Run(() => ProcessKiller.Kill(id));
        if (r == KillResult.AccessDenied)
        {
            if (!ConfirmDialog.Ask(this, "需要管理员权限", $"{vm.Name} 以更高权限运行。继续后 Windows 会弹出用户账户控制 (UAC) 窗口。",
                "提权后的助手会重新核对 PID 和进程启动时间，只处理这一个进程，完成后立即退出。", "继续", false)) return;
            int? code = await Elevation.RunAsync(Environment.ProcessPath!, ProcessKiller.ElevatedArgs(id));
            r = code is null ? KillResult.Cancelled : Enum.IsDefined((KillResult)code.Value) ? (KillResult)code.Value : KillResult.Failed;
        }
        _app.Monitor.LogAction(row, r == KillResult.Success ? "结束进程" : "结束进程未成功：" + ProcessKiller.Describe(r));
        Say($"{vm.Name}：{ProcessKiller.Describe(r)}");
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

    private async Task SetBlocked(FirewallRule target, bool unblock, Action<string> log)
    {
        string port = $"{(target.Proto == Proto.Tcp ? "TCP" : "UDP")} {target.Port}", rule = target.Name;
        bool go = unblock
            ? ConfirmDialog.Ask(this, $"解封 {port}？", $"将删除 WinProPort 自己创建的防火墙规则：\n{rule}", "影响：其他设备能否访问该端口，将重新由你原有的防火墙规则决定。Windows 会弹出 UAC 窗口。", "解封", false)
            : ConfirmDialog.Ask(this, $"封锁 {port}？", $"将添加一条入站阻止规则：\n{rule}",
                "影响：\n• 其他设备无法再连接这个端口，对所有程序生效\n• 本机自己访问（127.0.0.1）不受影响，程序也不会被关闭\n• Windows 会弹出 UAC 窗口；规则会一直保留，之后可随时在“设置 → 已封锁的端口”里解封，程序关掉后也可以", "封锁", true);
        if (!go) return;
        int? code = await Elevation.RunAsync(Firewall.NetshPath, unblock ? Firewall.UnblockArgs(rule) : Firewall.BlockArgs(target.Proto, target.Port));
        // 以实际规则为准，而不是只看退出码
        bool? exists = await Task.Run(() => Firewall.ReadOwnRules()?.Any(r => r.Name == rule));
        bool ok = code == 0 && exists == !unblock;
        string what = unblock ? "解封" : "封锁";
        log(ok ? $"防火墙{what}端口" : $"防火墙{what}未完成");
        Say(ok ? $"已{what} {port}" : code is null ? "已取消，没有做任何更改" : exists is null ? $"{what}结果未知：读不到防火墙规则" : $"{what}失败（netsh 返回 {code}），防火墙规则没有变化");
        RefreshFirewall();
    }

    private void AckAll_Click(object sender, RoutedEventArgs e)
    {
        var plan = _app.Monitor.PlanAcknowledgeAll();
        if (plan.Count == 0) { Say("现在没有新增端口"); return; }
        string risk = plan.Notable == 0 ? "其中没有“留意”以上的。" : $"其中 {plan.Notable} 个是“留意”以上（可疑 {plan.High} 个，留意 {plan.Notable - plan.High} 个），请先确认你认识它们。";
        if (plan.Checking > 0) risk += $"\n有 {plan.Checking} 个的签名还在检查，等级可能会升高。";
        if (!ConfirmDialog.Ask(this, $"把 {plan.Count} 个新增端口全部标为已知？", risk,
            "影响：\n• 这些端口不再算“新增”，以后同一程序再打开它们也不弹通知，除非程序文件变了\n• 风险等级不变，可疑的仍会标出来\n• 执行后可以在窗口底部撤销", "全部标为已知", true) || _app.Exiting) return;
        var (done, skipped) = _app.Monitor.AcknowledgeAll(plan);
        ShowUndo();
        Say((done > 0 ? $"已把 {done} 个端口标为已知" : "没有标记任何端口") + (skipped > 0 ? $"；{skipped} 个在你确认期间有变化，没有处理" : ""));
    }

    private void UndoAck_Click(object sender, RoutedEventArgs e)
    {
        var (restored, kept) = _app.Monitor.UndoAcknowledgeAll();
        ShowUndo();
        Say($"已撤销：{restored} 个端口恢复成标记前的状态" + (kept > 0 ? $"；{kept} 个之后又有别的操作，保持现状" : ""));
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
        DayText.Text = _rangeHours == 24 ? from.ToString("yyyy年M月d日 dddd") : $"{from:M月d日 HH}:00 – {to:M月d日 HH}:00";
        NextDay.IsEnabled = from.Date < DateTime.Today;
        var list = await Task.Run(() => _app.History.Read(from.ToUniversalTime(), to.ToUniversalTime()));
        if (seq != _loadSeq) return;
        list.Reverse();
        _range = [.. list.Select(e => new EventVm(e))];
        ShowRange();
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
        HourText.Text = (Bars.Selected < 0 ? "" : $"只看 {_rangeStart.AddHours(Bars.Selected):HH}:00–{_rangeStart.AddHours(Bars.Selected + 1):HH}:00 · ") + $"{shown.Count} 条";
    }

    private void TimeSearch_Changed(object sender, TextChangedEventArgs e) => ShowRange();
    private void PrevDay_Click(object sender, RoutedEventArgs e) => SetRange(_rangeStart.Date.AddDays(-1), 24);
    private void NextDay_Click(object sender, RoutedEventArgs e) => SetRange(_rangeStart.Date.AddDays(1), 24);
    private void Today_Click(object sender, RoutedEventArgs e) => SetRange(DateTime.Today, 24);
    private void LastNight_Click(object sender, RoutedEventArgs e) => SetRange(DateTime.Today.AddHours(-6), 14);
    private void Export_Click(object sender, RoutedEventArgs e) => Export([.. Shown().Select(v => v.Event).Reverse()]);
    private void ExportAll_Click(object sender, RoutedEventArgs e) => Export(null);

    private async void Export(List<HistoryEvent>? events)
    {
        var d = new Microsoft.Win32.SaveFileDialog { Filter = "CSV 文件|*.csv", FileName = $"WinProPort-历史-{DateTime.Now:yyyyMMdd-HHmm}.csv" };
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
            Say($"已导出 {n} 条到 {d.FileName}");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Say("导出失败：" + e.Message); }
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
        SwTray.IsChecked = s.CloseToTray;
        SwMini.IsChecked = s.MiniVisible;
        SwAuto.IsChecked = AutoStart.IsEnabled(Environment.ProcessPath!);
        var trust = _app.Monitor.TrustRules();
        TrustList.ItemsSource = trust;
        NoTrust.Visibility = trust.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        DataText.Text = $"所有数据只保存在本机：{_app.DataDir}\n历史最多保留约 10 万条（40 MB），超出后自动丢弃最旧的部分。历史只记录监听端口的打开和关闭，不记录每条网络连接，也不记录系统服务频繁更换的临时 UDP 端口。";
        _loading = was;
    }

    private void Scan_Checked(object sender, RoutedEventArgs e)
    {
        if (_loading) return;
        _app.Settings.ScanSeconds = int.Parse((string)((RadioButton)sender).Tag);
        _app.SaveSettings();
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
        else if (sender == SwMini) _app.SetMini(SwMini.IsChecked == true);
        else if (sender == SwAuto)
        {
            try { AutoStart.Set(SwAuto.IsChecked == true, Environment.ProcessPath!); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException) { Say("修改启动项失败：" + ex.Message); }
            LoadSettings();
        }
        _app.SaveSettings();
    }

    private void Untrust_Click(object sender, RoutedEventArgs e)
    {
        if (((Button)sender).DataContext is not TrustRule r) return;
        _app.Monitor.RemoveTrust(r);
        AfterTrust($"已取消对 {r.Name} 的信任");
    }

    private void OpenData_Click(object sender, RoutedEventArgs e) => App.OpenFolder(_app.DataDir);

    private void Rebase_Click(object sender, RoutedEventArgs e)
    {
        if (!ConfirmDialog.Ask(this, "重新记录基线？", "把当前打开的所有监听端口都当作“已知”。", "影响：现有的“新增”标记会清空。可疑和高风险项仍会照常标出，不会因为进了基线就当作安全。", "重新记录", false)) return;
        _app.Monitor.ResetBaseline();
        ShowUndo();
        Say("已重新记录基线");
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
        LookupBox.Tag = narrow ? "端口号查占用" : "输入端口号，例如 8080";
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

        TimeSearch.Width = narrow ? 150 : 230;
        DayText.MinWidth = narrow ? 160 : 190;
        BarsRow.Height = new(low ? 120 : 170);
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
        System.Windows.Automation.AutomationProperties.SetName(MaxBtn, max ? "还原" : "最大化");
        OnShownChanged();
    }

    private void OnShownChanged()
    {
        bool active = IsVisible && WindowState != WindowState.Minimized;
        _tick.IsEnabled = active;
        if (active) Sync(_app.Monitor.Latest, Stats.From(_app.Monitor.Latest.Rows));
        else
        {
            foreach (var vm in _fresh.Keys) vm.Fresh = false;
            _fresh.Clear();
        }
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
                toTray = ConfirmDialog.Choose(this, "缩到系统托盘继续监控？", "关闭窗口后，WinProPort 会留在任务栏右下角的托盘里，有值得留意的新端口时仍会提醒你。",
                    "要真正退出：右键托盘图标 → 退出。\n这个行为可以在“设置”里修改。选了“缩到托盘”或“直接退出”后，此提示不再出现。", "缩到托盘", "直接退出");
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
