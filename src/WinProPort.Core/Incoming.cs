using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace WinProPort.Core;

/// <summary>一条 TCP 连接是谁发起的。</summary>
public enum Direction
{
    /// <summary>本机连出去的。</summary>
    Outbound,
    /// <summary>别的设备连进来的。</summary>
    Inbound,
    /// <summary>没有足够的依据，不猜。</summary>
    Uncertain,
    /// <summary>本机连自己。</summary>
    Local,
}

/// <summary>对方在哪里。</summary>
public enum PeerKind { Lan, Vpn, Internet }

/// <summary>
/// 判断连接方向。系统不提供方向，只能推断：连接的本机地址和端口落在一个正在监听的端点上，并且是同一个程序，才算连进来。
/// 只在第一次看到一条连接时判断一次，之后监听先关掉也不改结论。
/// </summary>
public static class Incoming
{
    /// <summary>Windows 默认从这里往上给连出去的连接分配本机端口。</summary>
    private const int DynamicStart = AlertPolicy.DynamicPortStart;
    /// <summary>对方的端口在这以上，多半是对方临时分配的，也就是对方发起的（Linux 从 32768 起，Windows 和 macOS 从 49152 起）。</summary>
    private const int PeerDynamicStart = 32768;

    /// <summary>::ffff:a.b.c.d 当作 IPv4，其余原样。</summary>
    public static (bool V6, UInt128 Ip) Normalize(bool v6, UInt128 ip) => v6 && ip >> 32 == 0xFFFF ? (false, (uint)ip) : (v6, ip);

    /// <summary>这个监听端点收不收得到发往连接本机一侧地址的连接。</summary>
    public static bool Covers(in RawKey listener, in RawKey conn)
    {
        if (listener.Proto != Proto.Tcp || listener.LocalPort != conn.LocalPort) return false;
        var (lv6, lip) = Normalize(listener.V6, listener.Local);
        var (cv6, cip) = Normalize(conn.V6, conn.Local);
        // [::] 可能是双栈，也接收 IPv4；0.0.0.0 只收 IPv4
        if (lip == 0) return lv6 || !cv6;
        if (lv6 != cv6 || lip != cip) return false;
        return listener.LocalScope == 0 || conn.LocalScope == 0 || listener.LocalScope == conn.LocalScope; // fe80:: 地址在不同网卡上可以重复
    }

    /// <param name="listeners">同一端口上的监听（包括刚刚关闭的）和各自的程序标识。</param>
    /// <returns>方向，以及对应的监听；没有对应的为 null。</returns>
    public static (Direction Dir, EndpointKey? Via) Judge(in RawKey c, TcpState state, string program, IReadOnlyList<(EndpointKey Key, string Program)> listeners)
    {
        var (lv6, lip) = Normalize(c.V6, c.Local);
        var (rv6, rip) = Normalize(c.V6, c.Remote);
        if (AddressText.ScopeOf(rv6, rip) == BindScope.Loopback || (lv6 == rv6 && lip == rip)) return (Direction.Local, null);
        if (state == TcpState.SynSent) return (Direction.Outbound, null); // 亲眼看到本机在发起

        EndpointKey? own = null, other = null;
        foreach (var (key, p) in listeners)
        {
            if (!Covers(key.Raw, c)) continue;
            // 先看同一进程，再看同一程序（有的服务由工作进程接手）
            if (key.Raw.Pid == c.Pid) { own = key; break; }
            if (p == program) own ??= key;
            else other ??= key;
        }
        if (own != null)
            // 连着对方的 80、443 之类：也可能是程序用同一个端口主动连出去的
            return (c.RemotePort < 1024 && state != TcpState.SynReceived ? Direction.Uncertain : Direction.Inbound, own);
        if (other != null) return (Direction.Uncertain, other); // 端口有人在听，但连接归另一个程序
        // 没有监听：可能是监听在看到之前就关了。只有两端端口都像“本机临时分配、对方固定”时才认定是连出去的
        return (c.LocalPort < DynamicStart || c.RemotePort >= PeerDynamicStart || state == TcpState.SynReceived ? Direction.Uncertain : Direction.Outbound, null);
    }

    /// <summary>还连着（包括正在握手、对方已关而本机还没关）；正在收尾的不算。</summary>
    public static bool IsLive(TcpState s) => s is TcpState.Established or TcpState.SynReceived or TcpState.CloseWait;

    /// <summary>
    /// 对方在哪里。先看是不是走 VPN：对方在 100.64.0.0/10（运营商共享地址，Tailscale 也用）或 Tailscale 的 fd7a:115c:a1e0::/48，
    /// 或者连接用的是 VPN 网卡。然后私有地址（10/8、172.16/12、192.168/16）、链路本地（169.254/16、fe80::/10）、IPv6 ULA（fc00::/7）算局域网；
    /// 公网地址只有和本机某块网卡在同一子网时才算局域网，其余是互联网。
    /// </summary>
    public static PeerKind KindOf(in RawKey c, IReadOnlyList<LocalNet> nets)
    {
        var (rv6, r) = Normalize(c.V6, c.Remote);
        var (lv6, l) = Normalize(c.V6, c.Local);
        bool In(UInt128 prefix, int len) => LocalNet.Same(r, prefix, len, rv6);
        if (rv6 ? In((UInt128)0xfd7a115ca1e00000 << 64, 48) : In(0x64400000, 10)) return PeerKind.Vpn;
        if (nets.Any(n => n.Vpn && n.V6 == lv6 && n.Ip == l)) return PeerKind.Vpn;
        if (rv6 ? In((UInt128)0xfe80 << 112, 10) || In((UInt128)0xfc00 << 112, 7) : In(0x0A000000, 8) || In(0xAC100000, 12) || In(0xC0A80000, 16) || In(0xA9FE0000, 16)) return PeerKind.Lan;
        return nets.Any(n => !n.Vpn && n.V6 == rv6 && LocalNet.Same(r, n.Ip, n.Prefix, rv6)) ? PeerKind.Lan : PeerKind.Internet;
    }

    public static Msg KindMsg(PeerKind k) => new(k switch { PeerKind.Lan => "PeerLan", PeerKind.Vpn => "PeerVpn", _ => "PeerInternet" });

    /// <summary>从 WinProPort 第一次看到这条连接算起；之前连了多久无从知道。</summary>
    public static Msg Age(long seenMs, long nowMs)
    {
        var t = TimeSpan.FromMilliseconds(Math.Max(0, nowMs - seenMs));
        return t.TotalSeconds < 60 ? new("SpanSeconds", (int)t.TotalSeconds) : AwaySummary.Span(t);
    }
}

/// <summary>本机一块网卡上的一个地址。</summary>
public sealed record LocalNet(bool V6, UInt128 Ip, int Prefix, bool Vpn)
{
    public static bool Same(UInt128 a, UInt128 b, int prefix, bool v6)
    {
        int shift = (v6 ? 128 : 32) - prefix;
        return prefix > 0 && (shift >= 128 || a >> shift == b >> shift);
    }

    /// <summary>只读本机网卡配置，不发出任何网络请求。</summary>
    public static IReadOnlyList<LocalNet> Read()
    {
        var list = new List<LocalNet>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                bool vpn = IsVpn((int)nic.NetworkInterfaceType, nic.Description);
                foreach (var a in nic.GetIPProperties().UnicastAddresses)
                {
                    bool v6 = a.Address.AddressFamily == AddressFamily.InterNetworkV6;
                    UInt128 ip = 0;
                    foreach (byte b in a.Address.GetAddressBytes()) ip = ip << 8 | b;
                    list.Add(new(v6, ip, a.PrefixLength, vpn));
                }
            }
        }
        catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException) { DiagLog.Write("读取网卡信息失败：" + e.Message); }
        return list;
    }

    /// <summary>类型是 PPP、隧道或 53（WireGuard、Tailscale 等虚拟网卡）；用以太网冒充的 VPN 网卡只能看名称。</summary>
    public static bool IsVpn(int type, string description) => type is 23 or 53 or 131
        || new[] { "VPN", "TAP-Windows", "WireGuard", "Wintun", "Tailscale", "ZeroTier" }.Any(k => description.Contains(k, StringComparison.OrdinalIgnoreCase));
}
