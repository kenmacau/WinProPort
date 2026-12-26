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

    private void Raise(string name) => PropertyChanged?.Invoke(this, new(name));

    public ImageSource? Icon => _icon;
    /// <summary>刚出现的端口，短时间闪烁高亮。</summary>
    public bool Fresh { get => _fresh; set { if (_fresh != value) { _fresh = value; Raise(nameof(Fresh)); } } }
    public bool Blocked { get => _blocked; set { if (_blocked != value) { _blocked = value; Raise(nameof(Blocked)); Raise(nameof(BlockText)); } } }

    public string Name => Row.Process.Name;
    public string Proto => Row.Proto == Core.Proto.Tcp ? "TCP" : "UDP";
    public string ProtoFull => Proto + (Row.Key.Raw.V6 ? " IPv6" : " IPv4");
    public string Local => Row.LocalAddress;
    public int Port => Row.Port;
    public string Remote => Row.RemoteAddress;
    public string State => AddressText.StateLabel(Row.Proto, Row.State);
    public uint Pid => Row.Process.Id.Pid;
    public string PathText => Row.Process.PathOrNote;
    public string Publisher => Row.Process.IsKernel ? "Windows 内核" : Row.Signature.Label;
    public string Parent => Row.Process.ParentText;
    public string Services => Row.ServicesText;
    public bool HasServices => Row.ServicesText.Length > 0;
    public string ServicesDetail => Row.Process.Services.Count > 1 ? Services + "（同一进程承载多个服务，无法再细分到哪一个）" : Services;
    public string SubTitle => HasServices ? "服务：" + Services : Row.Process.Path is null ? Row.Process.PathNote : "";
    public string ScopeText => AddressText.ScopeLabel(Row.Scope);
    public DateTime FirstSeen => Row.FirstSeenUtc.ToLocalTime();
    public string FirstSeenText => FirstSeen.ToString("MM-dd HH:mm:ss") + (Row.IsBaseline ? "（基线）" : "");
    public RiskLevel Level => Row.Risk.Level;
    public int RiskScore => Row.Trusted ? -1 : Row.Risk.Score;
    /// <summary>默认排序：可疑的永远在最前（哪怕在基线里），其次是新增，再按风险分。</summary>
    public int SortRank => (Row.Trusted ? 0 : Row.Risk.Level == RiskLevel.High ? 2000 : 0) + (Row.IsNew ? 1000 : 0) + RiskScore;
    public string RiskText => Row.Trusted ? "已信任" : !Row.Risk.Provisional ? Row.Risk.Label : Row.Risk.Level < RiskLevel.Medium ? "检查中" : RiskResult.LabelOf(Row.Risk.Level) + "…";
    public string RiskKey => Row.Trusted ? "Trusted" : Row.Risk.Provisional && Row.Risk.Level < RiskLevel.Medium ? "Checking" : Row.Risk.Level.ToString();
    public string RiskFull => Row.Trusted ? $"已信任（规则判断：{Row.Risk.Label}）" : $"风险等级：{Row.Risk.Label}";
    public IReadOnlyList<RiskReason> Reasons => Row.Risk.Reasons;
    public string ReasonTip => string.Join("\n", Row.Risk.Reasons.Select(r => "• " + r.Text));
    public bool IsNew => Row.IsNew;
    public bool Trusted => Row.Trusted;
    public bool IsListener => Row.IsListener;
    public bool CanTrust => IsListener && (Trusted || TrustRule.CanTrust(Row.Process));
    public bool CanOpenFolder => Row.Process.Path != null;
    public string TrustText => Row.Trusted ? "取消信任" : "信任此端口";
    public string BlockText => _blocked ? "解封端口" : "封锁端口";
    public string? KillBlock => Row.Process.Exited ? "进程已退出" : ProcessKiller.ProtectedReason(Pid, Name, Row.Process.Path);
    public bool CanKill => KillBlock is null;
    public string KillTip => KillBlock ?? "强制结束这个程序（会二次确认）";
    /// <summary>地址排序用：按数值而不是文字。</summary>
    public UInt128 LocalSort => Row.Key.Raw.Local;

    public string SearchText => $"{Name}\n{PathText}\n{Proto}\n{Local}\n{Port}\n{Remote}\n{Pid}\n{Publisher}\n{Services}\n{RiskText}\n{State}";

    /// <summary>读屏软件朗读整行时使用。</summary>
    public override string ToString() => $"{ProtoFull} {Port} {Name} {RiskText}";

    public string Details() => string.Join(Environment.NewLine,
        $"程序：{Name}（PID {Pid}）", $"路径：{PathText}", $"父进程：{Parent}", HasServices ? $"服务：{Services}" : "服务：无",
        $"发布者：{Publisher}", $"端口：{ProtoFull} {Local} 端口 {Port}（{ScopeText}，{State}）", $"远端：{Remote}",
        $"首次发现：{FirstSeen:yyyy-MM-dd HH:mm:ss}", RiskFull, ReasonTip);
}
