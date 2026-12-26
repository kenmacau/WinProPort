using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>“全部标为已知”的确认清单和撤销。端口表和签名由测试给出。</summary>
public static class AckAllTests
{
    private static readonly SignatureInfo X = new(SignatureState.Unsigned, Sha256: "X"), Y = new(SignatureState.Unsigned, Sha256: "Y"), A = new(SignatureState.Valid, "A");
    private static RawRow Row(ushort port, uint local = 0x7F000001) => EngineTests.Row(port, local);
    private static void Wait(Func<bool> f, string what) => EngineTests.World.Wait(f, what);
    private static string New(PortMonitor m) => string.Join(',', m.PlanAcknowledgeAll().Items.Select(i => i.Key.Raw.LocalPort).Order());

    /// <summary>基线里有 100 端口，随后打开给定的新端口并等判断完。</summary>
    private static PortMonitor Start(EngineTests.World w, params ushort[] ports)
    {
        w.Rows = [Row(100)];
        w.Baseline();
        var m = w.Run();
        w.Rows = [Row(100), .. ports.Select(p => Row(p))];
        Wait(() => w.Alerts.Count == ports.Length, "新端口");
        return m;
    }

    private static List<KnownEntry> Disk(EngineTests.World w) => new JsonStore<KnownData>(Path.Combine(w.DataDir, "known.json")).Load().Value.Entries;

    [Test("[全部标为已知] 列清单不改任何东西；数量和等级正确；执行后可撤销，原有的已知端口不受影响")]
    public static void PlanAndUndo()
    {
        using var w = new EngineTests.World();
        using (var m = Start(w, 201, 202))
        {
            var plan = m.PlanAcknowledgeAll();
            Assert.Equal(2, plan.Count); Assert.Equal(2, plan.Notable, "未签名算留意"); Assert.Equal(0, plan.High); Assert.Equal(0, plan.Checking);
            Assert.Equal("201,202", New(m), "取消时什么都不变"); Assert.True(!m.CanUndoAcknowledgeAll, "还没有可撤销的");
            Assert.Equal((2, 0), m.AcknowledgeAll(plan));
            Assert.Equal("", New(m)); Assert.True(m.CanUndoAcknowledgeAll, "可以撤销");
            Wait(() => m.Latest.Rows.All(r => !r.IsNew), "界面更新");
            Assert.Equal((2, 0), m.UndoAcknowledgeAll());
            Assert.Equal("201,202", New(m)); Assert.True(!m.CanUndoAcknowledgeAll, "只能撤销一次"); Assert.Equal((0, 0), m.UndoAcknowledgeAll());
            Wait(() => m.Latest.Rows.Count(r => r.IsNew) == 2, "界面更新");
        }
        var disk = Disk(w);
        Assert.True(disk.Count == 3 && disk.Single(e => e.Port == 100) is { Acked: true, Baseline: true, Sha256: "X" }, "原有记录还在");
        Assert.True(disk.Where(e => e.Port > 200).All(e => !e.Acked && e.Sha256 == "X"), "撤销结果写进了磁盘");
    }

    [Test("[全部标为已知] 确认期间新出现、已关闭、被单独处理的端口都不会被一起标记")]
    public static void ChangedWhileAsking()
    {
        using var w = new EngineTests.World();
        using var m = Start(w, 201, 202, 203);
        var plan = m.PlanAcknowledgeAll();
        m.Acknowledge([.. m.Latest.Rows.Where(r => r.Port == 202)]);
        w.Rows = [Row(100), Row(201), Row(202), Row(204)];
        Wait(() => m.Latest.Rows.Any(r => r.Port == 204) && m.Latest.Rows.All(r => r.Port != 203), "端口变化");
        Assert.Equal((1, 2), m.AcknowledgeAll(plan));
        Assert.Equal("204", New(m), "204 是确认之后才出现的");
        Assert.Equal((1, 0), m.UndoAcknowledgeAll());
        Assert.Equal("201,204", New(m), "202 是单独标记的，撤销不能动");
    }

    [Test("[全部标为已知] 确认期间签名查完、风险升高的端口跳过")]
    public static void RaisedWhileAsking()
    {
        using var w = new EngineTests.World();
        w.Baseline();
        using var gate = new ManualResetEventSlim();
        w.Sig = () => { gate.Wait(8000); return X; };
        using var m = w.Run();
        w.Rows = [Row(201)];
        Wait(() => w.Alerts.Count == 1, "首次判断");
        var plan = m.PlanAcknowledgeAll();
        Assert.Equal((1, 0, 1), (plan.Count, plan.Notable, plan.Checking), "签名检查中");
        gate.Set();
        Wait(() => w.Alerts.Count == 2, "签名结果");
        Assert.Equal((0, 1), m.AcknowledgeAll(plan)); Assert.Equal("201", New(m)); Assert.True(!m.CanUndoAcknowledgeAll, "什么都没标记，就没有可撤销的");
        Assert.Equal(1, m.PlanAcknowledgeAll().Notable, "重新列出时等级已更新");
    }

    [Test("[全部标为已知] 撤销不覆盖之后的操作：再次确认、信任、重新记录基线")]
    public static void KeepsLaterActions()
    {
        using var w = new EngineTests.World();
        using var m = Start(w, 201, 202, 203);
        Assert.Equal((3, 0), m.AcknowledgeAll(m.PlanAcknowledgeAll()));
        PortRow Find(ushort p) => m.Latest.Rows.Single(r => r.Port == p);
        m.Acknowledge([Find(201)]);
        m.AddTrust(TrustRule.For(Find(202), false));
        w.Rows = [.. w.Rows, Row(204)];
        Wait(() => m.Latest.Rows.Any(r => r.Port == 204), "之后的新端口");
        Assert.Equal((2, 1), m.UndoAcknowledgeAll());
        Assert.Equal("203,204", New(m), "201 单独确认过，202 已信任");
        Assert.Equal(1, m.TrustRules().Count, "信任规则还在");
        m.AcknowledgeAll(m.PlanAcknowledgeAll());
        m.ResetBaseline();
        Assert.True(!m.CanUndoAcknowledgeAll, "重建基线后没有可撤销的"); Assert.Equal((0, 0), m.UndoAcknowledgeAll()); Assert.Equal("", New(m));
    }

    [Test("[全部标为已知] 同一端口的 IPv4 多个地址共用一条记录：数量按界面上的行数算")]
    public static void SharedEntry()
    {
        using var w = new EngineTests.World();
        w.Baseline();
        using var m = w.Run();
        w.Rows = [Row(201), Row(201, 0x7F000002)];
        Wait(() => m.Latest.Rows.Count == 2 && w.Alerts.Count == 1, "同一端口两行");
        Assert.Equal((2, 0), m.AcknowledgeAll(m.PlanAcknowledgeAll()));
        Assert.Equal((2, 0), m.UndoAcknowledgeAll()); Assert.Equal("201,201", New(m));
    }

    private static readonly KnownKey Key = new(Proto.Tcp, 80, BindScope.Loopback, "a");
    private static (KnownPorts, KnownEntry) Entry(SignatureInfo? first)
    {
        var k = new KnownPorts(new());
        var e = k.Add(Key, default, false);
        if (first != null) e.CheckFile(first);
        return (k, e);
    }

    [Test("[全部标为已知] 撤销一条记录：文件疑问和身份原样恢复；之后自动核对出的疑问保留；删掉重建的不动")]
    public static void UndoEntry()
    {
        // 标记前有“文件变了”的疑问
        var (k, e) = Entry(X); e.Acknowledge(X); e.CheckFile(Y);
        var u = new AckUndo(e, Y, 1);
        Assert.True(e.IsKnown && u.Revert(k), "可还原");
        Assert.True(!e.Acked && e.FileNote == KnownEntry.ChangedNote && e.Sha256 == "Y", "疑问恢复");

        // 标记前读不到文件，标记时放弃了旧身份：撤销后旧身份要回来，之后换了文件才认得出
        (k, e) = Entry(X); e.Acknowledge(X);
        var denied = new SignatureInfo(SignatureState.AccessDenied);
        e.CheckFile(denied);
        u = new AckUndo(e, denied, 1);
        Assert.True(e.Sha256 is null && u.Revert(k), "可还原");
        Assert.True(e.Acked && e.FileNote == KnownEntry.UnreadableNote && e.Sha256 == "X" && !e.Unreadable, "身份恢复");
        Assert.Equal(FileCheck.Changed, e.CheckFile(Y));

        // 标记时签名没查完，之后补记的身份保留
        (k, e) = Entry(null);
        u = new AckUndo(e, SignatureInfo.Pending, 1);
        e.CheckFile(A);
        Assert.True(u.Revert(k) && !e.Acked && e.Publisher == "A", "保留补记的身份");

        // 标记之后程序文件又变了：疑问不能被撤销抹掉
        (k, e) = Entry(X);
        u = new AckUndo(e, X, 1);
        e.CheckFile(Y);
        Assert.True(u.Revert(k) && !e.Acked && e.FileNote == KnownEntry.ChangedNote && e.Sha256 == "Y", "疑问保留");

        // 记录被删掉、又重新建立
        (k, e) = Entry(X);
        u = new AckUndo(e, X, 1);
        k.Remove(Key);
        Assert.True(!u.Revert(k) && k.Find(Key) is null, "已删除的不恢复");
        var again = k.Add(Key, default, true);
        Assert.True(!u.Revert(k) && again.Acked, "重建的不动");
    }
}
