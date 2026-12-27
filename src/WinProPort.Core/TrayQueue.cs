using System.Diagnostics;

namespace WinProPort.Core;

/// <summary>真正操作托盘的一方。所有方法只在 TrayQueue 的线程上调用，一次一个；可能要等资源管理器几百毫秒甚至更久。</summary>
public interface ITrayShell
{
    bool Add(string tip, TrayLevel level);
    bool Update(string tip, TrayLevel level);
    bool Notify(string title, string text, bool warning);
    void Remove();
    /// <summary>释放图标句柄。保证是最后一次调用。</summary>
    void Release();
}

/// <summary>
/// 把托盘操作排到一个专用线程上依次执行，界面线程只登记“想要什么样子”，不等结果。
/// 图标：积压时只留最新一次；变得更严重（蓝→黄→红）立即更新，变轻要连续平静满 5 秒，免得一开一关的端口让图标闪；
/// 只有文字变了，距上次更新满 5 秒才更新，期间最后一次变化一定会补上。
/// 通知：按先后逐条发，不合并。图标该立即更新时先更新图标，再发通知。
/// </summary>
public sealed class TrayQueue(ITrayShell shell, Action<string>? log = null)
{
    public static readonly TimeSpan TextInterval = TimeSpan.FromSeconds(5), CalmTime = TimeSpan.FromSeconds(5);

    private readonly object _gate = new();
    private readonly Queue<(string Title, string Text, bool Warning)> _notes = [];
    private (string Tip, TrayLevel Level) _want = ("WinProPort", TrayLevel.Normal), _shown;
    private TimeSpan _sentAt;
    /// <summary>从什么时候起，想要的颜色一直比显示的轻。</summary>
    private TimeSpan? _calmSince;
    private bool _add = true, _retry, _changed, _stop;
    private Thread? _thread;

    public void Start()
    {
        _thread = new(Run) { IsBackground = true, Name = "Tray" };
        _thread.Start();
    }

    /// <param name="now">换了语言等情况：文字马上更新，不受 5 秒限制。</param>
    public void Update(string tip, TrayLevel level, bool now = false)
    {
        lock (_gate)
        {
            if (_want == (tip, level)) return;
            _want = (tip, level);
            if (level >= _shown.Level) _calmSince = null; // 托盘线程可能正忙，来不及看到这一下，所以在这里记
            if (now) _sentAt = -TextInterval;
            Wake();
        }
    }

    /// <returns>是否已排队；停止后返回 false。真正发送失败时写日志。</returns>
    public bool Notify(string title, string text, bool warning)
    {
        lock (_gate)
        {
            if (_stop) return false;
            _notes.Enqueue((title, text, warning));
            Wake();
            return true;
        }
    }

    /// <summary>资源管理器重启后调用：图标没了，按最新的样子重新加。</summary>
    public void AddAgain()
    {
        lock (_gate) { _add = true; Wake(); }
    }

    /// <summary>
    /// 停止：不再执行排队中的操作，等正在进行的那一次结束，然后由托盘线程自己删图标、释放句柄。
    /// </summary>
    /// <returns>
    /// 限时内是否全部做完。返回 false 说明资源管理器没有响应：调用方不能释放窗口或图标句柄（那次调用还在用），直接退出即可。
    /// 托盘线程是后台线程，不会拦住进程退出；留下的图标由系统在鼠标经过时清掉。
    /// </returns>
    public bool Stop(TimeSpan limit)
    {
        lock (_gate) { _stop = true; Wake(); }
        return _thread is null || _thread.Join(limit);
    }

    private void Wake()
    {
        _changed = true;
        Monitor.Pulse(_gate);
    }

    private void Run()
    {
        long start = Stopwatch.GetTimestamp();
        while (true)
        {
            var wait = Step(Stopwatch.GetElapsedTime(start));
            lock (_gate)
            {
                if (_stop) break;
                if (!_changed && wait != TimeSpan.Zero) Monitor.Wait(_gate, wait);
                _changed = false;
            }
        }
        Try(() => { shell.Remove(); return true; });
        Try(() => { shell.Release(); return true; });
    }

    /// <summary>最多执行一个操作。调用托盘时不持锁，所以托盘再慢，登记的一方也不用等。</summary>
    /// <param name="now">单调时钟。</param>
    /// <returns>多久后再来：0 表示马上，无限表示等有新变化。</returns>
    internal TimeSpan Step(TimeSpan now)
    {
        (string Tip, TrayLevel Level) look;
        (string Title, string Text, bool Warning) note = ("", "", false);
        bool add = false, update = false, retry;
        lock (_gate)
        {
            (look, retry) = (_want, _retry);
            if (_stop) return Timeout.InfiniteTimeSpan;
            var calmAt = TimeSpan.MaxValue;
            if (look.Level < _shown.Level)
            {
                _calmSince ??= now;
                if (_calmSince + CalmTime is { } at && at > now) (calmAt, look.Level) = (at, _shown.Level); // 先保持原来的颜色，文字照常更新
            }
            if (_add) add = true;
            else if (look != _shown || _retry)
            {
                var due = look.Level != _shown.Level ? now : _sentAt + TextInterval;
                update = due <= now;
                if (!update && _notes.Count == 0) return (due < calmAt ? due : calmAt) - now;
            }
            else if (_notes.Count == 0) return calmAt == TimeSpan.MaxValue ? Timeout.InfiniteTimeSpan : calmAt - now;

            if (add || update)
            {
                if (look.Level != _shown.Level) _calmSince = null;
                (_add, _retry, _shown, _sentAt) = (false, false, look, now);
            }
            else note = _notes.Dequeue();
        }

        if (add || update)
        {
            // 失败（资源管理器忙、图标已存在等）就当作还没更新，满 5 秒再试
            bool ok = Try(() => add ? shell.Add(look.Tip, look.Level) : shell.Update(look.Tip, look.Level));
            // 上次失败后，图标可能其实加上了（更新就能成功），也可能根本没加上（更新一直失败，要重新加）
            if (!ok && !add && retry) ok = Try(() => shell.Add(look.Tip, look.Level));
            if (!ok) lock (_gate) _retry = true;
        }
        else if (!Try(() => shell.Notify(note.Title, note.Text, note.Warning))) log?.Invoke("通知没有发送成功：" + note.Title);
        return TimeSpan.Zero;
    }

    private bool Try(Func<bool> call)
    {
        try { return call(); }
        catch (Exception e) { log?.Invoke("托盘操作出错：" + e); return false; }
    }
}
