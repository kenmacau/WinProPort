using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>地址一律用文档保留段（192.0.2/24、198.51.100/24、203.0.113/24、2001:db8::/32）或回环；局域网判断用的私有地址只作为数值，不建立连接。</summary>
public static class IncomingTests
{
    private static (bool V6, UInt128 Ip, uint Scope) Ip(string s)
    {
        var a = IPAddress.Parse(s);
        UInt128 v = 0;
        foreach (byte b in a.GetAddressBytes()) v = v << 8 | b;
        return (a.AddressFamily == AddressFamily.InterNetworkV6, v, a.AddressFamily == AddressFamily.InterNetworkV6 ? (uint)a.ScopeId : 0);
    }
    private static RawKey Listen(string ip, ushort port, uint pid = 10, Proto p = Proto.Tcp) { var a = Ip(ip); return new(p, a.V6, a.Ip, a.Scope, port, 0, 0, 0, pid); }
    private static RawKey Conn(string local, ushort port, string remote, ushort rport, uint pid = 10)
    {
        var (l, r) = (Ip(local), Ip(remote));
        Assert.Equal(l.V6, r.V6, "同一族");
        return new(Proto.Tcp, l.V6, l.Ip, l.Scope, port, r.Ip, r.Scope, rport, pid);
    }
    private static Direction Dir(RawKey c, TcpState state = TcpState.Established, string program = "a", params (RawKey Key, string Program)[] listeners) =>
        Incoming.Judge(c, state, program, [.. listeners.Select(l => (new EndpointKey(l.Key, 1, true), l.Program))]).Dir;

    [Test("连入方向：监听地址要对得上（具体地址、IPv4 和 IPv6 通配、双栈、IPv4 映射、链路本地的网卡编号），只有端口相同不算")]
    public static void Endpoints()
    {
        const string Me = "192.0.2.10", Peer = "203.0.113.5", Me6 = "2001:db8::10", Peer6 = "2001:db8:ffff::5";
        void Is(Direction want, RawKey conn, string listener, string what) => Assert.Equal(want, Dir(conn, listeners: (Listen(listener, 8080), "a")), what);
        Is(Direction.Inbound, Conn(Me, 8080, Peer, 51000), Me, "具体地址");
        Is(Direction.Inbound, Conn(Me, 8080, Peer, 51000), "0.0.0.0", "IPv4 通配");
        Is(Direction.Inbound, Conn(Me, 8080, Peer, 51000), "::", "双栈监听收到 IPv4");
        Is(Direction.Inbound, Conn("::ffff:192.0.2.10", 8080, "::ffff:203.0.113.5", 51000), "::", "双栈监听，系统写成 IPv4 映射地址");
        Is(Direction.Inbound, Conn("::ffff:192.0.2.10", 8080, "::ffff:203.0.113.5", 51000), Me, "映射地址对 IPv4 监听");
        Is(Direction.Inbound, Conn(Me, 8080, Peer, 51000), "::ffff:192.0.2.10", "IPv4 连接对映射地址的监听");
        Is(Direction.Inbound, Conn(Me, 8080, Peer, 51000), "::ffff:0.0.0.0", "映射的通配");
        Is(Direction.Inbound, Conn(Me6, 8080, Peer6, 51000), "::", "IPv6 通配");
        Is(Direction.Inbound, Conn(Me6, 8080, Peer6, 51000), Me6, "IPv6 具体地址");
        Is(Direction.Inbound, Conn("fe80::1%7", 8080, "fe80::2%7", 51000), "fe80::1%7", "链路本地");
        // 端口相同但监听收不到：不能当成连进来的
        Is(Direction.Uncertain, Conn(Me, 8080, Peer, 51000), "127.0.0.1", "监听只在回环");
        Is(Direction.Uncertain, Conn(Me, 8080, Peer, 51000), "192.0.2.11", "监听在另一个地址");
        Is(Direction.Uncertain, Conn(Me6, 8080, Peer6, 51000), "0.0.0.0", "IPv4 通配收不到 IPv6");
        Is(Direction.Uncertain, Conn("fe80::1%7", 8080, "fe80::2%7", 51000), "fe80::1%9", "另一块网卡上的同名地址");
        Assert.True(!Incoming.Covers(Listen("0.0.0.0", 8080, p: Proto.Udp), Conn(Me, 8080, Peer, 51000)) && !Incoming.Covers(Listen("0.0.0.0", 8081), Conn(Me, 8080, Peer, 51000)), "UDP、别的端口");
    }

    [Test("连入方向：本机主动连出去的不误判；程序不同、没有监听、两边都像临时端口时写不确定，不猜")]
    public static void NotGuessing()
    {
        const string Me = "192.0.2.10", Peer = "203.0.113.5";
        var web = Conn(Me, 52000, Peer, 443);
        Assert.Equal(Direction.Outbound, Dir(web), "普通上网");
        Assert.Equal(Direction.Outbound, Dir(web, listeners: (Listen("127.0.0.1", 52000), "a")), "端口恰好有回环监听");
        Assert.Equal(Direction.Outbound, Dir(Conn(Me, 8080, Peer, 51000), TcpState.SynSent, "a", (Listen("0.0.0.0", 8080), "a")), "亲眼看到正在发起，哪怕端口上有监听");
        Assert.Equal(Direction.Uncertain, Dir(Conn(Me, 8080, Peer, 443), listeners: (Listen("0.0.0.0", 8080), "a")), "用监听端口连对方的 443");
        Assert.Equal(Direction.Inbound, Dir(Conn(Me, 8080, Peer, 443), TcpState.SynReceived, "a", (Listen("0.0.0.0", 8080), "a")), "正在被动握手");
        Assert.Equal(Direction.Uncertain, Dir(Conn(Me, 8080, Peer, 51000, pid: 11), TcpState.Established, "b", (Listen("0.0.0.0", 8080), "a")), "连接归另一个程序");
        Assert.Equal(Direction.Inbound, Dir(Conn(Me, 8080, Peer, 51000, pid: 11), TcpState.Established, "a", (Listen("0.0.0.0", 8080), "a")), "同一程序的工作进程");
        Assert.Equal(Direction.Uncertain, Dir(Conn(Me, 8080, Peer, 51000)), "没看到监听，本机端口像服务端口");
        Assert.Equal(Direction.Uncertain, Dir(Conn(Me, 50100, Peer, 51000)), "没看到监听，两边都像临时端口");
        // 两个程序各有监听：归属进程对得上的优先
        var (_, via) = Incoming.Judge(Conn(Me, 8080, Peer, 51000, 12), TcpState.Established, "b", [(new(Listen(Me, 8080, 10), 1, true), "a"), (new(Listen("0.0.0.0", 8080, 12), 1, true), "b")]);
        Assert.Equal(12u, via!.Value.Raw.Pid, "归属进程");
    }

    [Test("连入方向：本机连自己不算（127/8、::1、映射的回环、用自己的网卡地址连自己）")]
    public static void Self()
    {
        foreach (var (l, r) in new[] { ("127.0.0.1", "127.0.0.1"), ("127.0.0.1", "127.5.6.7"), ("::1", "::1"), ("::ffff:127.0.0.1", "::ffff:127.0.0.1"), ("192.0.2.10", "192.0.2.10"), ("2001:db8::1", "2001:db8::1") })
            Assert.Equal(Direction.Local, Dir(Conn(l, 8080, r, 51000), listeners: (Listen(l, 8080), "a")), l + " ← " + r);
    }

    [Test("对方在哪里：私有、链路本地、ULA、同子网的公网地址算局域网；CGNAT、Tailscale、经 VPN 网卡的单独归类；其余是互联网")]
    public static void Kinds()
    {
        LocalNet Net(string ip, int prefix, bool vpn = false) { var a = Ip(ip); return new(a.V6, a.Ip, prefix, vpn); }
        LocalNet[] nets = [Net("192.0.2.10", 24), Net("2001:db8:1::10", 64), Net("10.8.0.2", 24, true), Net("198.51.100.9", 32, true)];
        void Is(PeerKind want, string peer, string? local = null) => Assert.Equal(want, Incoming.KindOf(Conn(local ?? (peer.Contains(':') ? peer.Contains("ffff:") ? "::ffff:192.0.2.10" : "2001:db8:1::10" : "192.0.2.10"), 80, peer, 51000), nets), peer + " → " + local);
        foreach (var p in new[] { "10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.1.5", "169.254.3.4", "::ffff:192.168.1.5", "fe80::5", "fd00::5", "fc12::5" }) Is(PeerKind.Lan, p);
        foreach (var p in new[] { "192.0.2.77", "2001:db8:1::77", "::ffff:192.0.2.77" }) Is(PeerKind.Lan, p); // 同子网的公网地址
        foreach (var p in new[] { "192.0.3.77", "203.0.113.5", "172.32.0.1", "172.15.0.1", "100.63.255.255", "100.128.0.1", "2001:db8:2::1", "::ffff:203.0.113.5", "198.51.100.10" }) Is(PeerKind.Internet, p);
        foreach (var p in new[] { "100.64.0.1", "100.127.255.254", "::ffff:100.100.1.1", "fd7a:115c:a1e0::5" }) Is(PeerKind.Vpn, p);
        Is(PeerKind.Vpn, "10.8.0.9", "10.8.0.2"); Is(PeerKind.Vpn, "192.168.50.1", "10.8.0.2"); Is(PeerKind.Vpn, "203.0.113.5", "198.51.100.9");
        Assert.Equal(PeerKind.Internet, Incoming.KindOf(Conn("192.0.2.10", 80, "192.0.2.77", 51000), []), "没有网卡信息时公网地址按互联网");
        Assert.True(LocalNet.IsVpn(53, "x") && LocalNet.IsVpn(23, "x") && LocalNet.IsVpn(6, "TAP-Windows Adapter V9") && !LocalNet.IsVpn(6, "Example Ethernet Controller") && !LocalNet.IsVpn(71, "Example Wi-Fi"), "网卡类型");
        Assert.True(LocalNet.Read().All(n => n.Prefix is >= 0 and <= 128), "能读本机网卡");
    }

    [Test("连入：监听先关、连接还在，结论不变；监听和连接同一次扫描里出现又消失也能对上；TIME_WAIT 不算；时长不受改时间影响")]
    public static void ListenerGone()
    {
        uint me = (uint)Environment.ProcessId;
        using var w = new EngineTests.World();
        w.Baseline();
        using var m = w.Run();
        RawRow Row(RawKey k, TcpState s = TcpState.Established) => new(k with { Pid = me }, s);
        void Set(List<RawRow> rows) { long v = m.Latest.Version; w.Rows = rows; EngineTests.World.Wait(() => m.Latest.Version > v && m.Latest.Rows.Count == rows.Count, "扫描"); }
        PortRow C(ushort rport) => m.Latest.Rows.Single(r => r.Key.Raw.RemotePort == rport);
        var listen = Row(Listen("0.0.0.0", 8080), TcpState.Listen);
        var a = Row(Conn("192.0.2.10", 8080, "203.0.113.5", 51001));
        Set([listen]);
        Set([listen, a]);
        Assert.True(C(51001) is { Dir: Direction.Inbound, IsIncoming: true } r0 && r0.Via!.Value.Raw.LocalPort == 8080, "连进来");
        long seen = C(51001).SeenMs;
        var b = Row(Conn("192.0.2.10", 8080, "203.0.113.6", 51002));
        Set([a, b]); // 监听关了，同一次扫描里又看到一条新连接
        Assert.True(C(51001).Dir == Direction.Inbound && C(51001).SeenMs == seen, "监听关了结论不变");
        Assert.Equal(Direction.Inbound, C(51002).Dir, "监听刚关时才看到的连接");
        var c = Row(Conn("192.0.2.10", 8080, "203.0.113.7", 51003));
        Set([a, b, c]);
        Assert.Equal(Direction.Uncertain, C(51003).Dir, "监听早就没了");
        Set([a with { State = TcpState.FinWait1 }, b with { State = TcpState.CloseWait }, c, Row(Conn("192.0.2.10", 8080, "203.0.113.8", 51004), TcpState.TimeWait)]);
        Assert.True(!C(51001).IsIncoming && C(51002).IsIncoming && C(51004).Dir is null && !C(51004).IsIncoming, "收尾中的不算，对方先关的还算");
        var o = Row(Conn("192.0.2.10", 8090, "203.0.113.9", 51005), TcpState.SynSent);
        Set([listen, o]);
        Set([listen, o with { State = TcpState.Established }, Row(Listen("0.0.0.0", 8090), TcpState.Listen)]);
        Assert.Equal(Direction.Outbound, C(51005).Dir, "看到过它在发起，后来同端口有了监听也不改");
        Assert.Equal("1 小时 1 分钟", Incoming.Age(1000, 1000 + 3_660_000).Text, "时长"); Assert.Equal("59 秒", Incoming.Age(0, 59_999).Text, "秒"); Assert.Equal("0 秒", Incoming.Age(5, 0).Text, "不为负");
    }

    [Test("真实端口表：回环上的 IPv4、IPv6、双栈监听都能对上连接，并且归为本机连自己")]
    public static void RealTable()
    {
        foreach (var (bind, dual) in new[] { ("127.0.0.1", false), ("::1", false), ("::ffff:127.0.0.1", true) })
        {
            var at = IPAddress.Parse(bind);
            using var l = new Socket(at.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            if (dual) l.DualMode = true;
            l.Bind(new IPEndPoint(at, 0));
            l.Listen();
            ushort port = (ushort)((IPEndPoint)l.LocalEndPoint!).Port;
            var to = dual ? IPAddress.Loopback : at;
            using var c = new Socket(to.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            c.Connect(new IPEndPoint(to, port));
            using var s = l.Accept();
            using var table = new PortTable();
            var rows = new List<RawRow>();
            table.Read(rows);
            rows = rows.FindAll(r => r.Key.Pid == Environment.ProcessId && r.Key.Proto == Proto.Tcp);
            var listen = rows.Single(r => r.State == TcpState.Listen && r.Key.LocalPort == port);
            var server = rows.First(r => r.State == TcpState.Established && r.Key.LocalPort == port);
            Assert.True(Incoming.Covers(listen.Key, server.Key), $"{bind} 对得上（连接在 {(server.Key.V6 ? "IPv6" : "IPv4")} 表）");
            Assert.Equal(Direction.Local, Dir(server.Key, listeners: (listen.Key, "a")), bind);
        }
    }

    [Test("隐私：对方地址不写进历史、已知端口、日志、CSV 和通知")]
    public static void PeerNotStored()
    {
        const string Peer = "203.0.113.200";
        uint me = (uint)Environment.ProcessId;
        using var w = new EngineTests.World();
        w.Baseline();
        DiagLog.Init(Path.Combine(w.DataDir, "logs"));
        using (var m = w.Run())
        {
            w.Rows = [new(Listen("0.0.0.0", 4444, me), TcpState.Listen), new(Conn("192.0.2.10", 4444, Peer, 51001, me), TcpState.Established)];
            EngineTests.World.Wait(() => !w.Alerts.IsEmpty && m.Latest.Rows.Any(r => r.IsIncoming), "告警和连入");
            Thread.Sleep(300);
            var a = w.Alerts.First();
            Assert.True(!Toast.New(a).ToString().Contains(Peer) && !Toast.Merged([a, a]).ToString().Contains(Peer), "通知");
            m.LogAction(m.Latest.Rows.First(r => r.IsListener), new("NoteTrust"));
            w.Rows = [];
            EngineTests.World.Wait(() => m.Latest.Rows.Count == 0, "都关了");
        }
        var csv = new StringWriter();
        CsvExport.Write(csv, w.History.Read());
        Assert.True(csv.ToString().Contains("4444") && !csv.ToString().Contains(Peer), "CSV");
        foreach (var f in Directory.EnumerateFiles(w.DataDir, "*", SearchOption.AllDirectories))
            Assert.True(!File.ReadAllText(f).Contains("203.0.113"), "文件 " + Path.GetFileName(f));
    }

    [Test("没有任何网络请求：产品源码里没有收发网络数据、域名解析的类型，也没有相关系统函数")]
    public static void NoNetwork()
    {
        string src = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, @"..\..\..\..\..\src"));
        var bad = new Regex(@"\b(HttpClient|HttpWebRequest|WebRequest|WebClient|HttpListener|ClientWebSocket|TcpClient|TcpListener|UdpClient|Socket|Dns|Ping|SmtpClient|FtpWebRequest|NetworkStream|SslStream|QuicConnection|WebView2?|WebBrowser|GetHostEntry|GetNameInfo\w*|getaddrinfo|GetAddrInfo\w*|DnsQuery\w*|InternetOpen\w*|WinHttp\w*|URLDownload\w*|WSAConnect|SendARP|IcmpSendEcho\w*)\b|(ws2_32|wininet|winhttp|dnsapi|urlmon)\.dll|https?://(?!schemas\.)");
        var files = new[] { "*.cs", "*.xaml", "*.csproj" }.SelectMany(p => Directory.EnumerateFiles(src, p, SearchOption.AllDirectories)).Where(f => !f.Contains(@"\obj\") && !f.Contains(@"\bin\")).ToList();
        Assert.True(files.Count > 40, "扫描到的文件：" + files.Count);
        foreach (var f in files)
            foreach (Match m in bad.Matches(Regex.Replace(File.ReadAllText(f), @"//(?!/?schemas)(?<!:\/\/).*", "")))
                Assert.True(false, $"{Path.GetFileName(f)} 用到 {m.Value}");
        // System.Net 只用来表示地址和读本机网卡
        var used = files.SelectMany(f => Regex.Matches(File.ReadAllText(f), @"using (System\.Net[\w.]*);").Select(m => m.Groups[1].Value)).Distinct().Order();
        Assert.Equal("System.Net,System.Net.NetworkInformation,System.Net.Sockets", string.Join(",", used), "用到的命名空间");
        Assert.True(!files.Where(f => f.EndsWith(".csproj")).Any(f => File.ReadAllText(f).Contains("PackageReference")), "没有第三方包");
    }
}
