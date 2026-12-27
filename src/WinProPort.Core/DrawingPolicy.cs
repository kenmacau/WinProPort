namespace WinProPort.Core;

/// <summary>现在用哪种方式画，以及没用显卡的原因。</summary>
public enum DrawingState
{
    Gpu,
    /// <summary>主窗口没显示（在托盘、最小化），不需要显卡。</summary>
    Hidden,
    /// <summary>用户在设置里关掉了。</summary>
    Off,
    /// <summary>远程桌面。</summary>
    Remote,
    /// <summary>没有可用的显卡，或者这次打开窗口期间显卡中断过。</summary>
    NoGpu,
    /// <summary>这次运行中显卡绘图出过错，到退出前都不再用。</summary>
    Failed,
}

/// <summary>系统的真实状态和切换动作；测试里换成假的。</summary>
public interface IDrawingSystem
{
    /// <summary>显卡是否可用（WPF 的 RenderCapability.Tier 为 2）。</summary>
    bool GpuReady { get; }
    bool Remote { get; }
    void Use(bool gpu);
}

/// <summary>
/// 决定主窗口用显卡还是软件绘图。只在有事件时重新判断（窗口显示或隐藏、改设置、显卡能力变化、会话变化），不用定时器。
/// 显卡一旦中断，这次打开窗口期间就一直用软件绘图，免得来回切换闪烁；下次打开或恢复窗口再试。
/// </summary>
public sealed class DrawingPolicy(IDrawingSystem system, bool enabled, bool failed = false)
{
    private bool _enabled = enabled, _shown, _lost, _failed = failed, _gpu;

    public DrawingState State { get; private set; } = DrawingState.Hidden;
    /// <summary>主窗口现在是否显示（最小化和在托盘都不算）。</summary>
    public bool Shown => _shown;
    /// <summary>这次运行用过显卡。之后退回软件也仍然是 true：显卡的错误可能过一会才报出来。</summary>
    public bool UsedGpu { get; private set; }
    public event Action? Changed;

    public void SetShown(bool shown)
    {
        if (shown && !_shown) _lost = false;
        _shown = shown;
        Update();
    }

    public void SetEnabled(bool on)
    {
        if (on && !_enabled) _lost = false; // 用户重新打开开关：再试一次
        _enabled = on;
        Update();
    }

    /// <summary>系统说显卡能力或会话变了。</summary>
    public void Update()
    {
        if (_shown && _enabled && !system.Remote && !system.GpuReady) _lost = true;
        var now = !_shown ? DrawingState.Hidden : !_enabled ? DrawingState.Off : _failed ? DrawingState.Failed
            : system.Remote ? DrawingState.Remote : _lost ? DrawingState.NoGpu : DrawingState.Gpu;
        bool gpu = now == DrawingState.Gpu;
        if (gpu != _gpu)
        {
            _gpu = gpu;
            UsedGpu |= gpu;
            system.Use(gpu);
        }
        if (now == State) return;
        State = now;
        Changed?.Invoke();
    }
}

/// <summary>
/// 绘图线程出错以后怎么办。出错后本进程的窗口再也画不出来，而且同一个错误会一直报，所以只处理第一次。
/// 这次运行用过显卡：重新启动一次，改用软件绘图；主窗口没显示的，重启后留在托盘。
/// 没用过显卡、已经是软件重启，或者没能重新启动：重启也没用，提醒用户自己退出再打开，监控照常运行。
/// </summary>
/// <param name="software">这次运行已经是出错后重启的。</param>
/// <param name="restart">启动新进程；参数是要不要留在托盘，返回是否成功。</param>
public sealed class RenderRecovery(DrawingPolicy drawing, bool software, Func<bool, bool> restart, Action quit, Action notify)
{
    /// <summary>窗口已经画不出来了。</summary>
    public bool Broken { get; private set; }

    public void OnError()
    {
        if (Broken) return;
        Broken = true;
        if (!software && drawing.UsedGpu && restart(!drawing.Shown)) quit();
        else notify();
    }
}

/// <summary>命令行参数。显卡绘图出错时 WPF 的绘图线程无法恢复，只能带着下面两个内部参数重新启动自己。</summary>
public static class Restart
{
    public const string Software = "--software", After = "--after";

    /// <summary>重新启动用的参数：保留用户原来给的，换掉托盘和内部参数。</summary>
    public static List<string> Args(IReadOnlyList<string> old, bool tray, int pid)
    {
        var l = new List<string>();
        for (int i = 0; i < old.Count; i++)
        {
            if (old[i] == After) i++; // 连同后面的编号一起去掉
            else if (old[i] == "--data-dir" && i + 1 < old.Count) l.AddRange([old[i], old[++i]]);
            else if (old[i] is not (Software or "--tray")) l.Add(old[i]);
        }
        if (tray) l.Add("--tray");
        l.AddRange([Software, After, pid.ToString()]);
        return l;
    }

    /// <summary>要先等它退出的进程；没有就是 null。</summary>
    public static int? WaitFor(IReadOnlyList<string> args)
    {
        for (int i = 0; i + 1 < args.Count; i++)
            if (args[i] == After) return int.TryParse(args[i + 1], out int pid) && pid > 0 ? pid : null;
        return null;
    }

    /// <summary>
    /// WPF 绘图线程出错，多半是显卡驱动的问题。通常是 UCEERR_RENDERTHREADFAILURE；
    /// 由 WPF 自己的通知报出来时，是没有专门错误码的普通异常，只能认抛出它的方法。
    /// </summary>
    public static bool IsRenderFailure(Exception e) => e.HResult == unchecked((int)0x88980406)
        || (e is InvalidOperationException or OutOfMemoryException && e.StackTrace?.Contains("NotifyPartitionIsZombie") == true);
}
