using System.ComponentModel;

namespace WinProPort;

/// <summary>表格里的一行。底层数据整行替换，这里只负责展示文字和通知。</summary>
public sealed class RowVm : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    private ImageSource? _icon;
    private bool _fresh, _blocked;

    public RowVm(PortRow row)
    {
        Row = row;
        if (row.Process.Path is { } p) LoadIcon(p);
    }

    private async void LoadIcon(string path)
    {
        _icon = await IconCache.Get(path);
        if (_icon != null) Raise(nameof(Icon));
    }

    public PortRow Row { get; private set; }

    public void Update(PortRow row)
    {
        Row = row;
        Raise("");
    }

    /// <summary>换了语言：所有文字重新取一遍。</summary>
    public void Relabel() => Raise("");

    private void Raise(string name) => PropertyChanged?.Invoke(this, new(name));

    public ImageSource? Icon => _icon;
    /// <summary>刚出现的端口，短时间闪烁高亮。</summary>
    public bool Fresh { get => _fresh; set { if (_fresh != value) { _fresh = value; Raise(nameof(Fresh)); } } }
    public bool Blocked { get => _blocked; set { if (_blocked != value) { _blocked = value; Raise(nameof(Blocked)); Raise(nameof(BlockText)); } } }

    public string Name => Row.Process.DisplayName;
    public string Proto => Row.Proto == Core.Proto.Tcp ? "TCP" : "UDP";
    public string ProtoFull => Proto + (Row.Key.Raw.V6 ? " IPv6" : " IPv4");
    public string Local => Row.LocalAddress;
    public int Port => Row.Port;
    public string Remote => Row.RemoteAddress;
    public string State => AddressText.StateLabel(Row.Proto, Row.State);
    public uint Pid => Row.Process.Id.Pid;
    public string PathText => Row.Process.DisplayPath;
    public string Publisher => PublisherMsg.Text;
    private Msg PublisherMsg => Row.Process.IsKernel ? new("KernelPublisher") : Row.Signature.LabelMsg;
    public string Parent => Row.Process.DisplayParent;
    public string Services => L.List(Row.ServicesText);
    public bool HasServices => Row.ServicesText.Length > 0;
    public string ServicesDetail => Row.Process.Services.Count > 1 ? L.T("ServicesShared", Services) : Services;
    public string SubTitle => HasServices ? L.T("ServicePrefix", Services) : Row.Process.Path is null ? PathText : "";
    public string ScopeText => AddressText.ScopeLabel(Row.Scope);
    public DateTime FirstSeen => Row.FirstSeenUtc.ToLocalTime();
    public string FirstSeenText => Row.IsBaseline ? L.T("FirstSeenBaseline", $"{FirstSeen:MM-dd HH:mm:ss}") : $"{FirstSeen:MM-dd HH:mm:ss}";
    public RiskLevel Level => Row.Risk.Level;
    public int RiskScore => Row.Trusted ? -1 : Row.Risk.Score;
    /// <summary>默认排序：可疑的永远在最前（哪怕在基线里），其次是新增，再按风险分。</summary>
    public int SortRank => (Row.Trusted ? 0 : Row.Risk.Level == RiskLevel.High ? 2000 : 0) + (Row.IsNew ? 1000 : 0) + RiskScore;
    public string RiskText => RiskMsg.Text;
    private Msg RiskMsg => Row.Trusted ? new("RiskTrusted") : !Row.Risk.Provisional ? RiskResult.LabelMsg(Row.Risk.Level, false)
        : Row.Risk.Level < RiskLevel.Medium ? new("RiskCheckingShort") : Msg.Join(RiskResult.LabelMsg(Row.Risk.Level, false), Msg.Raw("…"));
    public string RiskKey => Row.Trusted ? "Trusted" : Row.Risk.Provisional && Row.Risk.Level < RiskLevel.Medium ? "Checking" : Row.Risk.Level.ToString();
    public string RiskFull => Row.Trusted ? L.T("RiskFullTrusted", Row.Risk.Label) : L.T("RiskFull", Row.Risk.Label);
    public IReadOnlyList<RiskReason> Reasons => [.. Row.Risk.Reasons]; // 每次给新的一份，换语言后界面才会重新取文字
    public string ReasonTip => string.Join("\n", Row.Risk.Reasons.Select(r => "• " + r.Text));
    public Msg ReasonsMsg => Msg.Join([.. Row.Risk.Reasons.SelectMany((r, i) => new[] { Msg.Raw(i == 0 ? "• " : "\n• "), r.Message })]);
    public bool IsNew => Row.IsNew;
    public bool Trusted => Row.Trusted;
    public bool IsListener => Row.IsListener;
    public bool CanTrust => IsListener && (Trusted || TrustRule.CanTrust(Row.Process));
    public bool CanOpenFolder => Row.Process.Path != null;
    public string TrustText => L.T(Row.Trusted ? "BtnUntrust" : "BtnTrust");
    public string BlockText => L.T(_blocked ? "BtnUnblock" : "BtnBlock");
    public string? KillBlock => Row.Process.Exited ? L.T("NameExited") : ProcessKiller.ProtectedReason(Pid, Row.Process.Name, Row.Process.Path);
    public bool CanKill => KillBlock is null;
    public string KillTip => KillBlock ?? L.T("KillTip");
    // ---------- 谁正在连进来 ----------

    /// <summary>本机网卡的地址，用来分辨局域网和 VPN。主窗口显示着并且有人连进来时才读；没读到之前先不下结论。</summary>
    public static IReadOnlyList<LocalNet>? Nets { get; set; }
    public bool IsIncoming => Row.IsIncoming;
    public Msg PeerMsg => Row.Dir == Direction.Uncertain ? new("PeerUncertain") : Nets is { } n ? Incoming.KindMsg(Incoming.KindOf(Row.Key.Raw, n)) : Msg.Raw("…");
    public string PeerText => IsIncoming ? PeerMsg.Text : "";
    public string AgeText => Incoming.Age(Row.SeenMs, Clock.Ms).Text;
    /// <summary>按连了多久排序：越早看到的数值越小。</summary>
    public long SeenMs => Row.SeenMs;
    public void RefreshPeer() { Raise(nameof(PeerText)); Raise(nameof(AgeText)); }

    /// <summary>地址排序用：按数值而不是文字。</summary>
    public UInt128 LocalSort => Row.Key.Raw.Local;

    /// <summary>会变的文字中英文都放进去，用哪种语言搜都能找到。</summary>
    public string SearchText => $"{Both(Row.Process.Name)}\n{Both(Row.Process.PathOrNote)}\n{Proto}\n{Local}\n{Port}\n{Remote}\n{Pid}\n{Both(PublisherMsg)}\n{Services}\n{Both(RiskMsg)}\n{Both(AddressText.StateMsg(Row.Proto, Row.State))}{(IsIncoming ? "\n" + Both(PeerMsg) : "")}";
    private static string Both(Msg m) => m.In(true) + "\n" + m.In(false);
    private string Both(string stored) => Row.Process.Path is null ? stored + "\n" + Stored.In(stored, false) : stored;

    /// <summary>读屏软件朗读整行时使用。</summary>
    public override string ToString() => $"{ProtoFull} {Port} {Name} {RiskText}";

    public string Details() => string.Join(Environment.NewLine,
        L.T("CopyProgram", Name, Pid), L.T("CopyPath", PathText), L.T("CopyParent", Parent), HasServices ? L.T("CopyServices", Services) : L.T("CopyNoServices"),
        L.T("CopyPublisher", Publisher), L.T("CopyPort", ProtoFull, Local, Port, ScopeText, State), L.T("CopyRemote", Remote),
        L.T("CopyFirstSeen", $"{FirstSeen:yyyy-MM-dd HH:mm:ss}"), RiskFull, ReasonTip);
}
