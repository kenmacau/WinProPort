using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>保存失败的处理。失败用“占用文件”和“只读文件”模拟，只动测试自己的临时目录。</summary>
public static class SaveTests
{
    /// <summary>临时数据目录；释放时先去掉只读再删。</summary>
    private sealed class Dir : IDisposable
    {
        public readonly string Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "wpp-test-" + Guid.NewGuid().ToString("N"));
        public Dir() => Directory.CreateDirectory(Path);
        public string File(string name) => System.IO.Path.Combine(Path, name);
        public void Dispose()
        {
            foreach (var f in Directory.GetFiles(Path)) System.IO.File.SetAttributes(f, FileAttributes.Normal);
            Directory.Delete(Path, true);
        }
    }

    /// <summary>让一个已存在的文件暂时写不进去。</summary>
    private static IDisposable Lock(string file) => new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);

    // 旧代码的 SaveSettings 没有返回值，用反射调用，因此同一个测试可以放到 859974a 上运行，确认那里会失败
    [Test("[保存失败] 设置文件写不进去时，调用方能得知失败；内存保持新值，磁盘保持旧值；恢复后能存上")]
    public static void SettingsFailureIsReported()
    {
        using var d = new Dir();
        var s = new AppSettings();
        var store = new JsonStore<AppSettings>(d.File("settings.json"));
        using var m = new PortMonitor(d.Path, s, new HistoryStore(d.File("h.jsonl")), l => l.Clear(), _ => SignatureInfo.Pending);
        object? Save() => typeof(PortMonitor).GetMethod(nameof(PortMonitor.SaveSettings))!.Invoke(m, [store]);
        Save();
        s.ScanSeconds = 5;
        s.Trust.Add(new() { Program = "p" });
        using (Lock(store.FilePath))
        {
            Assert.Equal<object?>(false, Save(), "占用时应报告失败");
            Assert.True(s.ScanSeconds == 5 && s.Trust.Count == 1, "内存仍是新值");
        }
        Assert.True(store.Load().Value is { ScanSeconds: 1, Trust.Count: 0 }, "磁盘仍是旧值");
        File.SetAttributes(store.FilePath, FileAttributes.ReadOnly);
        Assert.Equal<object?>(false, Save(), "只读时应报告失败");
        File.SetAttributes(store.FilePath, FileAttributes.Normal);
        Assert.Equal<object?>(true, Save(), "恢复后应能保存");
        Assert.True(store.Load().Value is { ScanSeconds: 5, Trust.Count: 1 }, "磁盘变成新值");
    }

    [Test("[保存失败] 连续失败只通知一次；恢复通知一次；再次失败重新通知")]
    public static void NotifiedOnce()
    {
        using var d = new Dir();
        var store = new JsonStore<AppSettings>(d.File("settings.json"));
        int changes = 0;
        store.SaveStateChanged += () => changes++;
        store.Save(new());
        Assert.Equal(0, changes, "一直正常");
        using (Lock(store.FilePath)) for (int i = 0; i < 5; i++) store.Save(new());
        Assert.Equal(1, changes, "连续失败 5 次"); Assert.True(store.SaveError is { Length: > 0 }, "有原因");
        store.Save(new()); store.Save(new());
        Assert.Equal(2, changes, "恢复"); Assert.True(store.SaveError is null, "恢复后清除原因");
        using (Lock(store.FilePath)) store.Save(new());
        Assert.Equal(3, changes, "再次失败");
    }

    [Test("[保存失败] 说明文字：分清是哪一类没保存，并写明界面、生效、硬盘三者关系")]
    public static void Wording()
    {
        Assert.Equal<string?>(null, SaveNotice.Text(false, false));
        string s = SaveNotice.Text(true, false)!, k = SaveNotice.Text(false, true)!, both = SaveNotice.Text(true, true)!;
        Assert.True(s.StartsWith("设置和信任列表没有保存成功") && !s.Contains("已知端口"), s);
        Assert.True(k.StartsWith("已知端口没有保存成功") && !k.Contains("信任"), k);
        Assert.True(both.Contains("信任列表") && both.Contains("已知端口"), both);
        foreach (var t in new[] { s, k, both }) Assert.True(t.Contains("界面上显示的就是现在生效的") && t.Contains("硬盘里还是上次保存的") && t.Contains("退出后会变回去"), t);
    }

    [Test("[保存失败] 已知端口写不进去：标记继续生效并报告失败，磁盘是旧值；恢复后自动存上")]
    public static void KnownPortsFailure()
    {
        using var w = new EngineTests.World();
        w.Baseline();
        using var m = w.Run();
        string file = Path.Combine(w.DataDir, "known.json");
        int changes = 0;
        m.KnownSaveChanged += () => Interlocked.Increment(ref changes);
        w.Rows = [EngineTests.Row(8080)];
        EngineTests.World.Wait(() => m.Latest.Rows.Any(r => r.IsNew) && !w.Alerts.IsEmpty, "新端口");
        Thread.Sleep(300);
        // 从磁盘读，不走 JsonStore.Load，避免它把占用当成损坏
        bool Saved() { try { using var f = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); return System.Text.Json.JsonSerializer.Deserialize<KnownData>(f, JsonStore<KnownData>.Options)!.Entries.Any(e => e.Port == 8080 && e.Acked); } catch (IOException) { return false; } }
        using (Lock(file))
        {
            m.Acknowledge(m.Latest.Rows);
            EngineTests.World.Wait(() => m.KnownSaveError != null, "应报告失败");
            EngineTests.World.Wait(() => !m.Latest.Rows.Single().IsNew, "标记在内存里生效");
            m.Acknowledge(m.Latest.Rows); // 再触发一次保存
            Thread.Sleep(600);
            Assert.Equal(1, changes, "连续失败只报告一次"); Assert.True(!Saved(), "磁盘仍是旧值");
        }
        m.Acknowledge(m.Latest.Rows);
        EngineTests.World.Wait(() => m.KnownSaveError is null, "恢复");
        Assert.Equal(2, changes); Assert.True(Saved(), "磁盘变成新值");
    }
}
