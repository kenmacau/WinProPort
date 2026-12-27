namespace WinProPort.Core;

/// <summary>开机以来的毫秒数，包含睡眠和休眠，不受修改系统时间影响。算时长一律用它，显示时再换成当地时间。</summary>
public static class Clock
{
    public static long Ms => (long)Native.GetTickCount64();
}

/// <summary>会话是不是“人不在”：锁屏、切换到其他用户、远程桌面断开。只靠系统通知更新，不轮询。</summary>
public sealed class SessionState(bool locked, bool disconnected)
{
    public bool Gone => locked || disconnected;

    /// <param name="code">WM_WTSSESSION_CHANGE 的 wParam。</param>
    /// <param name="query">重新连上时向系统核对是否还锁着；null 表示问不到。</param>
    /// <returns>Gone 有没有变。</returns>
    public bool Apply(int code, Func<bool?> query)
    {
        bool was = Gone;
        switch (code)
        {
            case 1 or 3: // 本机或远程重新连上。连上时可能还停在锁屏，也可能不再补发“解锁”，所以要核对
                disconnected = false;
                locked = query() ?? locked;
                break;
            case 2 or 4: disconnected = true; break;
            case 5 or 8: locked = false; break; // 登录、解锁
            case 7: locked = true; break;
        }
        return Gone != was;
    }
}

/// <summary>away.json 的内容。程序退出或重启后仍知道是从什么时候开始离开的；人在时为空。</summary>
public sealed class AwayState
{
    public DateTime? SinceUtc { get; set; }
}

/// <summary>一次离开的摘要。文字不定语言，显示时才写出来。</summary>
/// <param name="FromUtc">按现在的系统时间换算的离开时刻；中途改过系统时间也不影响时长。</param>
/// <param name="ViewFromUtc">时间线要看的起点。历史里的时间是当时的系统时间，中途改过时间时会放宽，避免漏掉。</param>
public sealed record AwaySummary(TimeSpan Length, DateTime FromUtc, DateTime ToUtc, DateTime ViewFromUtc, DateTime ViewToUtc,
    int Opened, int High, int Medium, IReadOnlyList<(DateTime FromUtc, DateTime ToUtc)> Gaps, IReadOnlyList<WatchChange> Watched)
{
    private TimeSpan Missing => TimeSpan.FromTicks(Gaps.Sum(g => (g.ToUtc - g.FromUtc).Ticks));
    /// <summary>没有变化、也没有漏记的时段，就不必显示。</summary>
    public bool Worth => Opened > 0 || Gaps.Count > 0 || Watched.Count > 0;

    public Msg Text
    {
        get
        {
            var parts = new List<Msg> { new("AwayTitle", Span(Length)) };
            parts.Add(Opened > 0 ? new("AwayOpened", Opened, High, Medium) : new(Gaps.Count > 0 ? "AwayNoneSeen" : "AwayNone"));
            if (Watched.Count > 0)
            {
                var list = Watched.Take(3).SelectMany((w, i) => new object[] { i == 0 ? Msg.Raw("") : new Msg("AwayListJoin"), w.Short });
                parts.Add(new("AwayWatched", Watched.Count, new Msg("", [.. list]), Watched.Count > 3 ? new Msg("AwayWatchedMore") : null));
            }
            if (Gaps.Count == 1) parts.Add(new("AwayGap", Time(Gaps[0].FromUtc), Time(Gaps[0].ToUtc)));
            else if (Gaps.Count > 1) parts.Add(new("AwayGaps", Gaps.Count, Span(Missing)));
            return Msg.Join([.. parts]);
        }
    }

    public static Msg Span(TimeSpan t) => t.TotalMinutes < 60 ? new("SpanMinutes", (int)t.TotalMinutes)
        : t.TotalHours < 24 ? new("SpanHours", (int)t.TotalHours, t.Minutes) : new("SpanDays", (int)t.TotalDays, t.Hours);

    private string Time(DateTime utc)
    {
        var t = utc.ToLocalTime();
        return t.ToString(FromUtc.ToLocalTime().Date == ToUtc.ToLocalTime().Date ? "HH:mm" : "MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture);
    }
}

/// <summary>
/// 记住离开了多久、期间新开了哪些端口、哪些时段没有记录。“离开”是锁屏或主窗口没有显示，连续 10 分钟以上。
/// 没有自己的计时：只在状态变化和有新事件时被调用。只在界面线程使用。
/// </summary>
public sealed class AwayTracker
{
    /// <summary>离开这么久才值得说；漏记这么久才算一段空白。</summary>
    public const long MinAway = 10 * 60_000, MinGap = 60_000;
    private const int MaxPorts = 5000;

    private sealed class Period
    {
        public long Start, End;
        public DateTime StartUtc;
        /// <summary>从上次运行延续下来的：启动时补查到的端口也算在内。</summary>
        public bool Cold;
        public readonly List<(long From, long To)> Gaps = [];
        public readonly Dictionary<(Proto, ushort, string), RiskLevel> Ports = [];
        /// <summary>关注的端口，每个只留最后一次变化。</summary>
        public readonly Dictionary<(Proto, ushort), WatchChange> Watched = [];
    }

    private Period? _away, _last;
    private long _bootTick;
    private DateTime _bootUtc;

    public bool IsAway => _away != null;
    /// <summary>上次运行留下的记录要从什么时候读起；没有就是 null。</summary>
    public (DateTime FromUtc, DateTime ToUtc)? Prior { get; private set; }

    /// <summary>程序启动。此时主窗口还没显示，算离开；如果上次退出前就离开了，接着算。</summary>
    /// <param name="sinceUtc">上次运行保存的离开时刻；上次是在窗口开着时异常退出的就没有。</param>
    /// <param name="lastRecordUtc">上次运行最后一条历史的时间：之后到现在都没有记录。</param>
    public void Start(long now, DateTime utc, DateTime? sinceUtc, DateTime? lastRecordUtc)
    {
        (_bootTick, _bootUtc) = (now, utc);
        _away = new() { Start = now, StartUtc = utc };
        if (lastRecordUtc is null || (sinceUtc ?? lastRecordUtc) is not { } since || since >= utc) return; // 首次运行，或系统时间被往回调过：从现在算起
        var alive = lastRecordUtc > since && lastRecordUtc < utc ? lastRecordUtc.Value : since;
        _away.Start = Tick(since);
        _away.StartUtc = since;
        _away.Cold = true;
        if (now - Tick(alive) >= MinGap) _away.Gaps.Add((Tick(alive), now));
        Prior = (since, utc);
    }

    /// <summary>上次运行期间的时刻只有系统时间可用，换算到现在的计时上。</summary>
    private long Tick(DateTime utc) => _bootTick - (long)(_bootUtc - utc).TotalMilliseconds;

    /// <summary>补上次运行留下的历史。</summary>
    public AwaySummary? AddPrior(IReadOnlyList<HistoryEvent> events, long now, DateTime utc)
    {
        Prior = null;
        if ((_away ?? _last) is not { Cold: true } p) return null;
        long seen = p.Start; // 之前几次运行之间的空白：从上一条记录到再次启动
        foreach (var e in events)
        {
            if (e.TimeUtc >= _bootUtc) continue;
            long at = Tick(e.TimeUtc);
            if (e.Codes?.FirstOrDefault(c => c.Key == "NoteGap") is { Args: [string m] } && int.TryParse(m, out int min))
                p.Gaps.Add((Math.Max(p.Start, at - min * 60_000L), at));
            else if (e.Kind == EventKind.MonitorStarted && at - seen >= MinGap) p.Gaps.Add((seen, at));
            else Count(p, e);
            seen = at;
        }
        return p == _last ? Build(p, now, utc) : null;
    }

    /// <summary>人在不在变了。</summary>
    /// <returns>刚回来、并且离开够久时是摘要（可能没有可说的内容，看 Worth）。</returns>
    public AwaySummary? Update(bool present, long now, DateTime utc)
    {
        if (!present)
        {
            _away ??= new() { Start = now, StartUtc = utc };
            return null;
        }
        if (_away is not { } p) return null;
        _away = null;
        if (now - p.Start < MinAway) { _last = null; return null; }
        p.End = now;
        _last = p;
        return Build(p, now, utc);
    }

    /// <summary>新的历史事件。</summary>
    /// <returns>已经显示的摘要需要更新时是新的内容。</returns>
    public AwaySummary? Add(IReadOnlyList<HistoryEvent> events, long now, DateTime utc)
    {
        if (_away is { } p)
        {
            foreach (var e in events) Count(p, e);
            return null;
        }
        if (_last is not { } last) return null;
        bool changed = false;
        foreach (var e in events)
            // 回来之后只补两种：启动时发现的端口，和期间那些端口的签名结果
            if (e.Kind == EventKind.Verified || (last.Cold && e.Codes?.Any(c => c.Key == "NoteFoundAtStart") == true)) changed |= Count(last, e);
        return changed ? Build(last, now, utc) : null;
    }

    /// <summary>关注的端口有变化。关闭要等 5 秒才确认，确认时人可能已经回来了，所以按发生的时刻归入哪一次离开。</summary>
    public AwaySummary? AddWatch(IReadOnlyList<WatchChange> changes, long now, DateTime utc)
    {
        bool amended = false;
        foreach (var c in changes)
        {
            var p = _away ?? _last;
            if (p is null || (p.Cold && c.AtStart ? false : c.Tick < p.Start || (p == _last && c.Tick > p.End))) continue;
            p.Watched[(c.Proto, c.Port)] = c;
            amended |= p == _last;
        }
        return amended ? Build(_last!, now, utc) : null;
    }

    /// <summary>扫描中断了一段时间：电脑睡眠，或程序被挂起。</summary>
    /// <returns>窗口开着、没有锁屏就睡眠的，睡眠本身算离开，醒来时给出摘要。</returns>
    public AwaySummary? Gap(long from, long to, long now, DateTime utc)
    {
        if (_away is { } p)
        {
            if (from < p.Start) (p.Start, p.StartUtc) = (from, utc.AddMilliseconds(from - now)); // 醒来时系统才补发“锁屏”：离开从睡眠开始算
            p.Gaps.Add((from, to));
            return null;
        }
        // 解锁的通知可能先到，扫描线程随后才报告睡眠：补进刚给出的摘要
        if (_last is { } l && from < l.End && to > l.Start)
        {
            l.Gaps.Add((Math.Max(from, l.Start), Math.Min(to, l.End)));
            return Build(l, now, utc);
        }
        if (to - from < MinAway) return null;
        _last = new() { Start = from, StartUtc = utc.AddMilliseconds(from - now), End = to, Gaps = { (from, to) } };
        return Build(_last, now, utc);
    }

    /// <summary>退出时要保存的离开时刻：已经离开的沿用，窗口还开着的从现在算起。</summary>
    public DateTime Since(long now, DateTime utc) => _away is { } p ? utc.AddMilliseconds(p.Start - now) : utc;

    private static bool Count(Period p, HistoryEvent e)
    {
        if (e is not { Proto: { } proto, Port: { } port }) return false;
        var key = (proto, port, e.Path ?? e.Name ?? "");
        var level = e.Risk ?? RiskLevel.Normal;
        if (e.Kind == EventKind.Opened && e.New == true)
        {
            if (p.Ports.Count >= MaxPorts && level < RiskLevel.Medium) return false;
            p.Ports[key] = p.Ports.TryGetValue(key, out var old) && old > level ? old : level;
            return true;
        }
        if (e.Kind != EventKind.Verified || !p.Ports.ContainsKey(key)) return false;
        if (e.New == true) p.Ports[key] = level;
        else p.Ports.Remove(key); // 签名查完后已自动视为已知
        return true;
    }

    private static AwaySummary Build(Period p, long now, DateTime utc)
    {
        DateTime At(long tick) => utc.AddMilliseconds(tick - now);
        // 浏览器等不停更换的临时 UDP 端口，没到“留意”的不算，否则每次回来都会显示
        var levels = p.Ports.Where(x => x.Key.Item1 != Proto.Udp || x.Key.Item2 < AlertPolicy.DynamicPortStart || x.Value >= RiskLevel.Medium).Select(x => x.Value).ToList();
        var gaps = new List<(long From, long To)>();
        foreach (var g in p.Gaps.Where(g => g.To > g.From).OrderBy(g => g.From))
            if (gaps.Count > 0 && g.From <= gaps[^1].To) gaps[^1] = (gaps[^1].From, Math.Max(gaps[^1].To, g.To));
            else gaps.Add(g);
        DateTime from = At(p.Start), to = At(p.End);
        var length = TimeSpan.FromMilliseconds(p.End - p.Start);
        return new(length, from, to, p.StartUtc < from ? p.StartUtc : from, p.StartUtc + length > to ? p.StartUtc + length : to,
            levels.Count, levels.Count(l => l == RiskLevel.High), levels.Count(l => l == RiskLevel.Medium), [.. gaps.Select(g => (At(g.From), At(g.To)))], [.. p.Watched.Values.OrderByDescending(w => w.Tick)]);
    }
}
