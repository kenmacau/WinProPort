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

    public static string ScopeLabel(BindScope s) => s switch
    {
        BindScope.Loopback => "仅本机",
        BindScope.AllInterfaces => "所有网卡",
        _ => "指定网卡",
    };

    public static string StateLabel(Proto p, TcpState s) => p == Proto.Udp ? "监听 (UDP)" : s switch
    {
        TcpState.Listen => "监听",
        TcpState.Established => "已连接",
        TcpState.SynSent => "正在连接",
        TcpState.SynReceived => "正在握手",
        TcpState.CloseWait => "等待关闭",
        TcpState.TimeWait => "已断开(收尾)",
        TcpState.FinWait1 or TcpState.FinWait2 or TcpState.Closing or TcpState.LastAck => "正在断开",
        _ => "已关闭",
    };
}

public enum SignatureState { Pending, Valid, Unsigned, Invalid, AccessDenied, FileMissing, NotApplicable }

/// <param name="Sha256">仅对没有有效签名的文件计算，用于信任规则防止文件被替换。</param>
public sealed record SignatureInfo(SignatureState State, string? Publisher = null, string? Detail = null, string? Sha256 = null)
{
    public static readonly SignatureInfo Pending = new(SignatureState.Pending);

    public string Label => State switch
    {
        SignatureState.Valid => Publisher ?? "已签名",
        SignatureState.Pending => "签名检查中",
        SignatureState.Unsigned => "未签名",
        SignatureState.Invalid => "签名无效" + (Publisher is null ? "" : $"（自称 {Publisher}）"),
        SignatureState.AccessDenied => "需要管理员权限",
        SignatureState.FileMissing => "程序文件已不存在",
        _ => "不适用",
    };
}

/// <summary>一个进程的归属信息。除 Signature 外创建后不变。</summary>
public sealed class ProcInfo
{
    public required ProcessIdentity Id { get; init; }
    public required string Name { get; init; }
    public string? Path { get; init; }
    /// <summary>Path 为空时说明原因，界面直接显示，不留空。</summary>
    public string PathNote { get; init; } = "";
    public string ParentText { get; init; } = "";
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

public sealed record RiskReason(string Text, int Weight);

/// <param name="Provisional">签名还没查完，等级只是目前已知的下限，不能当作结论展示。</param>
public sealed record RiskResult(RiskLevel Level, int Score, IReadOnlyList<RiskReason> Reasons, bool Provisional = false)
{
    public static readonly RiskResult None = new(RiskLevel.Normal, 0, []);
    public const string Checking = "签名检查中";
    public string Label => LabelOf(Level, Provisional);
    /// <summary>签名未出结果时：已达“留意”以上照实说并注明还在检查，其余只说检查中，不说“正常”或“低”。</summary>
    public static string LabelOf(RiskLevel l, bool provisional) =>
        !provisional ? LabelOf(l) : l >= RiskLevel.Medium ? $"{LabelOf(l)}（{Checking}）" : Checking;
    public static string LabelOf(RiskLevel l) => l switch
    {
        RiskLevel.High => "可疑",
        RiskLevel.Medium => "留意",
        RiskLevel.Low => "低",
        _ => "正常",
    };
}

/// <summary>交给界面的一行，不可变；有变化时整行替换，界面按引用判断是否需要刷新。</summary>
public sealed record PortRow(
    EndpointKey Key, TcpState State, string LocalAddress, string RemoteAddress, BindScope Scope,
    ProcInfo Process, SignatureInfo Signature, string ServicesText, DateTime FirstSeenUtc,
    DateTime OpenedUtc, RiskResult Risk, bool IsNew, bool IsBaseline, bool Trusted)
{
    public bool IsListener => Key.Listener;
    public Proto Proto => Key.Raw.Proto;
    public ushort Port => Key.Raw.LocalPort;
}

public sealed record Snapshot(long Version, DateTime TimeUtc, IReadOnlyList<PortRow> Rows, TimeSpan ScanTime);
