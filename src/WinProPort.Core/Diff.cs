namespace WinProPort.Core;

/// <summary>两次扫描之间的差异。PID 相同但进程启动时间不同，视为旧端口关闭 + 新端口打开。</summary>
public static class DiffEngine
{
    public static (List<EndpointKey> Opened, List<EndpointKey> Closed) Compare(
        IReadOnlyCollection<EndpointKey> previous, IReadOnlySet<EndpointKey> current)
    {
        var prev = previous as IReadOnlySet<EndpointKey> ?? previous.ToHashSet();
        var opened = new List<EndpointKey>();
        var closed = new List<EndpointKey>();
        foreach (var k in current) if (!prev.Contains(k)) opened.Add(k);
        foreach (var k in prev) if (!current.Contains(k)) closed.Add(k);
        return (opened, closed);
    }
}
