using System.Net;
using System.Net.Sockets;
using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>用真实的 PortMonitor 和本机回环监听，按真实扫描节奏核对关注列表的关闭确认。</summary>
public static class WatchRestartTests
{
    [Test("服务重启（停掉 0.5 秒）：扫描间隔 1、2、5 秒都不误报关闭；真正关闭时约 5 秒确认一次")]
    public static void Real()
    {
        var all = new[] { 1, 2, 5 }.Select(s => Task.Run(() => Run(s))).ToArray();
        Task.WaitAll(all);
        foreach (var t in all) Console.WriteLine("        " + t.Result.Text);
        foreach (var t in all) Assert.True(t.Result.Ok, t.Result.Text);
    }

    [Test("扫描失败期间不当成关闭：恢复后重新等 5 秒才报；期间重开的不报；没有待确认时不多扫一次")]
    public static void ScanFailure()
    {
        string dir = Path.Combine(Path.GetTempPath(), "wpp-restart-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            RawRow L(ushort p) => new(new(Proto.Tcp, false, 0x7F000001, 0, p, 0, 0, 0, (uint)Environment.ProcessId), TcpState.Listen);
            List<RawRow> rows = [L(9101), L(9102)];
            bool fail = false;
            int scans = 0;
            using var m = new PortMonitor(dir, new(), new HistoryStore(Path.Combine(dir, "h.jsonl")), l =>
            {
                Interlocked.Increment(ref scans);
                if (Volatile.Read(ref fail)) throw new InvalidOperationException("测试：读不到端口表");
                l.Clear();
                l.AddRange(Volatile.Read(ref rows));
            }, _ => new(SignatureState.Unsigned));
            using var d = new WatchDriver(m, [9101, 9102]);
            m.Start();
            Assert.True(SpinWait.SpinUntil(() => d.Ready, 10_000), "开始");
            Thread.Sleep(1500);
            int before = scans;
            Thread.Sleep(5000);
            Assert.True(scans - before <= 6 && !d.Pending, $"没有待确认时 5 秒扫 {scans - before} 次");
            Volatile.Write(ref rows, []);
            Assert.True(SpinWait.SpinUntil(() => d.Pending, 3000), "发现不在");
            Volatile.Write(ref fail, true);
            before = scans;
            Thread.Sleep(9000);
            Assert.True(d.Count == 0 && m.LastError != null && scans - before <= 10, $"失败期间不报，也不加快重试（{scans - before} 次）");
            Volatile.Write(ref rows, [L(9102)]);
            long back = Clock.Ms;
            Volatile.Write(ref fail, false);
            Assert.True(SpinWait.SpinUntil(() => d.Count > 0, 12_000), "恢复后确认");
            var got = d.Take();
            Assert.True(got.Count == 1 && got[0].Change is { Kind: WatchKind.Closed, Port: 9101 } && got[0].At - back >= 4900, $"只报仍不在的，恢复后 {got[0].At - back} ms");
            Assert.True(!d.Pending, "不再等");
        }
        finally { Directory.Delete(dir, true); }
    }

    private static (bool Ok, string Text) Run(int seconds)
    {
        const int Ports = 6, Rounds = 3;
        string dir = Path.Combine(Path.GetTempPath(), "wpp-restart-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var listeners = new List<TcpListener>();
        try
        {
            for (int i = 0; i < Ports; i++) { var l = new TcpListener(IPAddress.Loopback, 0); l.Start(); listeners.Add(l); }
            int[] ports = [.. listeners.Select(l => ((IPEndPoint)l.LocalEndpoint).Port)];
            long scanned = 0;
            int round = 0;
            var missed = new HashSet<(int, int)>();
            var table = new PortTable();
            using var m = new PortMonitor(dir, new() { ScanSeconds = seconds }, new HistoryStore(Path.Combine(dir, "h.jsonl")), l =>
            {
                table.Read(l);
                foreach (int p in ports) if (!l.Exists(r => r.Key.LocalPort == p && r.State == TcpState.Listen)) missed.Add((round, p));
                Volatile.Write(ref scanned, Clock.Ms);
            }, _ => new(SignatureState.Unsigned));
            using var d = new WatchDriver(m, ports);
            m.Start();
            SpinWait.SpinUntil(() => d.Ready, 10_000);
            Thread.Sleep(1500); // 等签名结果引起的几次额外扫描过去
            for (int r = 0; r < Rounds; r++)
            {
                Volatile.Write(ref round, r);
                // 停在下一次扫描之前 0.25 秒，之后 0.25 秒重开：保证扫描正好看到它不在
                long next = Volatile.Read(ref scanned) + seconds * 1000;
                if (next - Clock.Ms < 400) next += seconds * 1000;
                Thread.Sleep((int)Math.Max(0, next - 250 - Clock.Ms));
                foreach (var l in listeners) l.Stop();
                Thread.Sleep(500);
                foreach (var (l, p) in listeners.Zip(ports).ToList()) { listeners.Remove(l); var n = new TcpListener(IPAddress.Loopback, p); n.Start(); listeners.Add(n); }
                ports = [.. listeners.Select(l => ((IPEndPoint)l.LocalEndpoint).Port)];
                Thread.Sleep(6500);
            }
            string wrong = string.Join("；", d.Take().Select(c => $"{c.Change.Kind} 发现后 {c.At - c.Change.Tick} ms").GroupBy(x => x.Split(' ')[0]).Select(g => $"{g.Key} {g.Count()} 次（{g.First()}）"));
            int seen = missed.Count;
            foreach (var l in listeners) l.Stop();
            long stop = Clock.Ms;
            SpinWait.SpinUntil(() => d.Count >= Ports, 16_000);
            Thread.Sleep(500);
            var closed = d.Take();
            var after = closed.Select(c => c.At - c.Change.Tick).Order().ToList();
            bool ok = wrong == "" && seen >= Ports * Rounds && closed.Count == Ports && closed.TrueForAll(c => c.Change.Kind == WatchKind.Closed) && after[0] >= 4900 && after[^1] <= 6000;
            return (ok, $"{seconds} 秒间隔：重启 {Ports * Rounds} 次，扫描看到不在 {seen} 次，误报 {(wrong == "" ? "0 次" : wrong)}；真正关闭 {Ports} 个，报出 {closed.Count} 个，发现后 {(after.Count == 0 ? "—" : $"{after[0]}–{after[^1]}")} ms 确认，距停掉 {(closed.Count == 0 ? "—" : closed.Max(c => c.At) - stop)} ms");
        }
        finally
        {
            foreach (var l in listeners) l.Stop();
            Directory.Delete(dir, true);
        }
    }
}

/// <summary>代替界面：和 App 一样接收快照和确认，没有自己的计时。</summary>
internal sealed class WatchDriver : IDisposable
{
    private readonly PortMonitor _m;
    private readonly WatchList _w = new(new());
    private readonly List<(WatchChange Change, long At)> _got = [];
    private readonly Lock _gate = new();
    public bool Ready { get; private set; }
    public int Count { get { lock (_gate) return _got.Count; } }
    public bool Pending { get { lock (_gate) return _w.NextDue != null; } }

    public WatchDriver(PortMonitor m, int[] ports)
    {
        _m = m;
        m.Checked += at => { lock (_gate) Got(_w.Confirm(m.Latest, at)); };
        m.SnapshotChanged += s =>
        {
            lock (_gate)
            {
                Got(_w.Update(s));
                if (Ready) return;
                foreach (int p in ports) _w.Add(new() { Port = (ushort)p }, s);
                Ready = true;
            }
        };
    }

    private void Got(IReadOnlyList<WatchChange> c)
    {
        _got.AddRange(c.Select(x => (x, Clock.Ms)));
        _m.CheckAt(_w.NextDue);
    }

    public List<(WatchChange Change, long At)> Take() { lock (_gate) { var r = _got.ToList(); _got.Clear(); return r; } }
    public void Dispose() => _m.CheckAt(null);
}

/// <summary>按写明的时刻送快照和确认，读起来像时间表。确认时用最近送过的快照。</summary>
internal static class WatchSteps
{
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<WatchList, Snapshot> Last = [];
    public static IReadOnlyList<WatchChange> Update(this WatchList w, Snapshot s, long ms, int interval = 1000)
    {
        Last.AddOrUpdate(w, s = s with { AtMs = ms, PrevMs = ms - interval });
        return w.Update(s);
    }
    public static IReadOnlyList<WatchChange> Confirm(this WatchList w, long scanned) => w.Confirm(Last.TryGetValue(w, out var s) ? s : throw new InvalidOperationException(), scanned);
}
