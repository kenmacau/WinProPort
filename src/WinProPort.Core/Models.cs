using System.Buffers.Binary;
using System.Net;

namespace WinProPort.Core;

public enum Proto { Tcp, Udp }

/// <summary>监听范围：决定局域网里的其他设备能不能碰到这个端口。</summary>
public enum BindScope { Loopback, SpecificAddress, AllInterfaces }

public enum RiskLevel { Normal, Low, Medium, High }

public enum TcpState
{
    None = 0, Closed = 1, Listen = 2, SynSent = 3, SynReceived = 4, Established = 5, FinWait1 = 6,
    FinWait2 = 7, CloseWait = 8, Closing = 9, LastAck = 10, TimeWait = 11, DeleteTcb = 12,
}

/// <summary>
/// 一行端口记录的原始标识。只用数值，避免每秒为几百行反复分配字符串。
/// IPv4 地址放在 UInt128 的低 32 位（网络序解读后的数值）。
/// </summary>
public readonly record struct RawKey(
    Proto Proto, bool V6, UInt128 Local, uint LocalScope, ushort LocalPort,
    UInt128 Remote, uint RemoteScope, ushort RemotePort, uint Pid);

public readonly record struct RawRow(RawKey Key, TcpState State)
{
    public bool IsListener => Key.Proto == Proto.Udp || State == TcpState.Listen;
}

/// <summary>进程的唯一身份：PID 会被系统复用，必须和启动时间一起比较。</summary>
public readonly record struct ProcessIdentity(uint Pid, long StartTime);

/// <summary>会话内端口的唯一身份：端口记录 + 进程启动时间。</summary>
public readonly record struct EndpointKey(RawKey Raw, long ProcessStart, bool Listener);

public static class AddressText
{
    public static IPAddress ToAddress(bool v6, UInt128 value, uint scope)
    {
        if (!v6)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(b, (uint)value);
            return new IPAddress(b);
        }
        Span<byte> b6 = stackalloc byte[16];
        BinaryPrimitives.WriteUInt128BigEndian(b6, value);
        return new IPAddress(b6, scope);
    }

    public static BindScope ScopeOf(bool v6, UInt128 value)
    {
        if (value == 0) return BindScope.AllInterfaces;
        if (!v6) return (uint)value >> 24 == 127 ? BindScope.Loopback : BindScope.SpecificAddress;
        if (value == 1) return BindScope.Loopback;
        // ::ffff:a.b.c.d —— IPv4 映射地址按 IPv4 规则判断
        if (value >> 32 == 0xFFFF)
        {
            uint v4 = (uint)value;
            return v4 == 0 ? BindScope.AllInterfaces : v4 >> 24 == 127 ? BindScope.Loopback : BindScope.SpecificAddress;
        }
        return BindScope.SpecificAddress;
    }

    public static string ScopeLabel(BindScope s) => ScopeMsg(s).Text;
    public static Msg ScopeMsg(BindScope s) => new(s switch
    {
        BindScope.Loopback => "ScopeLoopback",
        BindScope.AllInterfaces => "ScopeAll",
        _ => "ScopeSpecific",
    });

    public static string StateLabel(Proto p, TcpState s) => StateMsg(p, s).Text;
    public static Msg StateMsg(Proto p, TcpState s) => new(p == Proto.Udp ? "StateListenUdp" : s switch
    {
        TcpState.Listen => "StateListen",
        TcpState.Established => "StateEstablished",
        TcpState.SynSent => "StateConnecting",
        TcpState.SynReceived => "StateHandshake",
        TcpState.CloseWait => "StateCloseWait",
        TcpState.TimeWait => "StateTimeWait",
        TcpState.FinWait1 or TcpState.FinWait2 or TcpState.Closing or TcpState.LastAck => "StateClosing",
        _ => "StateClosed",
    });
}

public enum SignatureState { Pending, Valid, Unsigned, Invalid, AccessDenied, FileMissing, NotApplicable }

/// <param name="Sha256">仅对没有有效签名的文件计算，用于信任规则防止文件被替换。</param>
public sealed record SignatureInfo(SignatureState State, string? Publisher = null, string? Detail = null, string? Sha256 = null)
{
    public static readonly SignatureInfo Pending = new(SignatureState.Pending);

    public string Label => LabelMsg.Text;
    public Msg LabelMsg => State switch
    {
        SignatureState.Valid => Publisher is null ? new("SigValid") : Msg.Raw(Publisher),
        SignatureState.Pending => new("SigPending"),
        SignatureState.Unsigned => new("SigUnsigned"),
        SignatureState.Invalid => Publisher is null ? new("SigInvalid") : new("SigInvalidClaims", Publisher),
        SignatureState.AccessDenied => new("NeedAdmin"),
        SignatureState.FileMissing => new("SigFileMissing"),
        _ => new("NotApplicable"),
    };
}

/// <summary>一个进程的归属信息。除 Signature 外创建后不变。</summary>
public sealed class ProcInfo
{
    public required ProcessIdentity Id { get; init; }
    /// <summary>程序名；读不到时是固定的中文占位名，会写进 known.json，不能翻译。显示用 DisplayName。</summary>
    public required string Name { get; init; }
    public string? Path { get; init; }
    /// <summary>Path 为空时说明原因，不留空。和 Name 一样是固定的中文，显示用 DisplayPath。</summary>
    public string PathNote { get; init; } = "";
    /// <summary>固定的中文，显示用 DisplayParent。</summary>
    public string ParentText { get; init; } = "";
    public string DisplayName => Path is null ? Stored.Show(Name) : Name;
    public string DisplayPath => Path ?? Stored.Show(PathNote);
    public string DisplayParent => Stored.Show(ParentText);
    public bool Exited { get; init; }
    public bool IsKernel => Id.Pid is 4;
    public IReadOnlyList<ServiceRef> Services { get; set; } = [];
    public string PathOrNote => Path ?? PathNote;

    private volatile SignatureInfo _sig = SignatureInfo.Pending;
    private readonly TaskCompletionSource _checked = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public SignatureInfo Signature
    {
        get => _sig;
        set
        {
            _sig = value;
            if (value.State != SignatureState.Pending) _checked.TrySetResult();
        }
    }
    /// <summary>签名有结果时完成。</summary>
    public Task SignatureReady => _checked.Task;

    /// <summary>信任/基线用的程序标识：优先完整路径，读不到时退回程序名。</summary>
    public string ProgramKey => (Path ?? "name:" + Name).ToLowerInvariant();
}

public sealed record ServiceRef(string Name, string DisplayName)
{
    public override string ToString() => DisplayName == Name ? Name : $"{DisplayName} ({Name})";
}

public sealed record RiskReason(Msg Message, int Weight)
{
    public string Text => Message.Text;
}

/// <param name="Provisional">签名还没查完，等级只是目前已知的下限，不能当作结论展示。</param>
public sealed record RiskResult(RiskLevel Level, int Score, IReadOnlyList<RiskReason> Reasons, bool Provisional = false)
{
    public static readonly RiskResult None = new(RiskLevel.Normal, 0, []);
    public static string Checking => L.T("RiskChecking");
    public string Label => LabelOf(Level, Provisional);
    /// <summary>签名未出结果时：已达“留意”以上照实说并注明还在检查，其余只说检查中，不说“正常”或“低”。</summary>
    public static string LabelOf(RiskLevel l, bool provisional) => LabelMsg(l, provisional).Text;
    public static string LabelOf(RiskLevel l) => LabelMsg(l, false).Text;
    public static Msg LabelMsg(RiskLevel l, bool provisional) =>
        provisional ? l >= RiskLevel.Medium ? new("RiskProvisional", LabelMsg(l, false)) : new("RiskChecking")
        : new(l switch { RiskLevel.High => "RiskHigh", RiskLevel.Medium => "RiskMedium", RiskLevel.Low => "RiskLow", _ => "RiskNormal" });
}

/// <summary>交给界面的一行，不可变；有变化时整行替换，界面按引用判断是否需要刷新。</summary>
/// <param name="Dir">仅 TCP 连接有：第一次看到时判断的方向。</param>
/// <param name="Via">连进来时对应的监听；它可能已经关闭。</param>
/// <param name="SeenMs">第一次看到时的 Clock.Ms。</param>
public sealed record PortRow(
    EndpointKey Key, TcpState State, string LocalAddress, string RemoteAddress, BindScope Scope,
    ProcInfo Process, SignatureInfo Signature, string ServicesText, DateTime FirstSeenUtc,
    DateTime OpenedUtc, RiskResult Risk, bool IsNew, bool IsBaseline, bool Trusted,
    Direction? Dir = null, EndpointKey? Via = null, long SeenMs = 0)
{
    /// <summary>别的设备连进来、现在还连着；判断不了方向的也列出来，由界面注明。</summary>
    public bool IsIncoming => Dir is Direction.Inbound or Direction.Uncertain && Incoming.IsLive(State);
    public bool IsListener => Key.Listener;
    public Proto Proto => Key.Raw.Proto;
    public ushort Port => Key.Raw.LocalPort;
}

public sealed record Snapshot(long Version, DateTime TimeUtc, IReadOnlyList<PortRow> Rows, TimeSpan ScanTime)
{
    /// <summary>开始读端口表的时刻（Clock.Ms），不受改系统时间影响。</summary>
    public long AtMs { get; init; }
    /// <summary>再往前一次成功扫描的时刻。那次也看不到的东西，才算真的不在了一段时间。</summary>
    public long PrevMs { get; init; }
}
