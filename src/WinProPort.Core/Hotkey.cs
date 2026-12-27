namespace WinProPort.Core;

/// <summary>一个全局快捷键组合。Mods 的数值和系统登记热键时用的一样：1 Alt、2 Ctrl、4 Shift。</summary>
public readonly record struct HotkeyCombo(uint Mods, uint Key)
{
    public const string Default = "Ctrl+Alt+P";
    private const uint Alt = 1, Ctrl = 2, Shift = 4, F1 = 0x70, F12 = 0x7B, F24 = 0x87;

    /// <summary>
    /// 至少两个修饰键（其中有 Ctrl 或 Alt）加一个字母、数字或功能键，避免抢走 Ctrl+C、Alt+F4 这类常用组合。
    /// F12 是系统留给调试器的，登记不可靠。
    /// </summary>
    public bool IsValid => (Mods & ~7u) == 0 && System.Numerics.BitOperations.PopCount(Mods) >= 2
        && (Key is >= 'A' and <= 'Z' or >= '0' and <= '9' || (Key is >= F1 and <= F24 && Key != F12));

    public override string ToString() => Prefix(Mods) + (Key is >= F1 and <= F24 ? $"F{Key - F1 + 1}" : ((char)Key).ToString());

    /// <summary>只按着修饰键时显示用。</summary>
    public static string Prefix(uint mods) => ((mods & Ctrl) != 0 ? "Ctrl+" : "") + ((mods & Alt) != 0 ? "Alt+" : "") + ((mods & Shift) != 0 ? "Shift+" : "");

    public static HotkeyCombo? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var parts = text.Split('+', StringSplitOptions.TrimEntries);
        uint mods = 0;
        foreach (var p in parts[..^1])
        {
            uint m = p.ToUpperInvariant() switch { "CTRL" => Ctrl, "ALT" => Alt, "SHIFT" => Shift, _ => 0 };
            if (m == 0 || (mods & m) != 0) return null;
            mods |= m;
        }
        string k = parts[^1].ToUpperInvariant();
        uint key = k.Length == 1 ? k[0] : k.Length is 2 or 3 && k[0] == 'F' && int.TryParse(k.AsSpan(1), out int n) && n is >= 1 and <= 24 ? F1 + (uint)n - 1 : 0;
        var c = new HotkeyCombo(mods, key);
        return c.IsValid ? c : null;
    }
}

/// <summary>系统的热键登记。测试里换成假的。</summary>
public interface IHotkeyApi
{
    /// <returns>0 成功，否则是系统错误码。</returns>
    int Register(int id, HotkeyCombo combo);
    void Unregister(int id);
}

/// <summary>管理一个全局快捷键。Current 始终是真正登记成功的那个，界面只按它显示有没有开启。</summary>
public sealed class HotkeyManager(IHotkeyApi api)
{
    /// <summary>这个组合已被其他程序（或系统）占用。</summary>
    public const int Taken = 1409;
    private int _id;

    public HotkeyCombo? Current { get; private set; }

    /// <summary>开启，或换成另一个组合。先登记新的，成功了才放掉旧的；失败时旧的照常能用。</summary>
    /// <returns>0 成功，否则是系统错误码。</returns>
    public int Set(HotkeyCombo combo)
    {
        if (Current == combo) return 0;
        int id = _id == 1 ? 2 : 1, error = api.Register(id, combo);
        if (error != 0) return error;
        Clear();
        (_id, Current) = (id, combo);
        return 0;
    }

    /// <summary>没开启时试一下组合能不能用，不留下登记。</summary>
    public int Probe(HotkeyCombo combo)
    {
        int error = api.Register(3, combo);
        if (error == 0) api.Unregister(3);
        return error;
    }

    public void Clear()
    {
        if (Current is null) return;
        api.Unregister(_id);
        (_id, Current) = (0, null);
    }

    /// <summary>收到的热键消息是不是现在登记的这个；换组合时旧的可能还在消息队列里。</summary>
    public bool IsMine(int id) => Current != null && id == _id;
}

/// <summary>按端口号查占用。主窗口的速查框和快捷键小窗口共用，直接用内存里的数据。</summary>
public sealed record PortLookup(Msg Title, Msg? Sub, IReadOnlyList<PortRow> Hits)
{
    /// <returns>没输入时为 null。</returns>
    public static PortLookup? Find(string text, IEnumerable<PortRow> rows)
    {
        text = text.Trim();
        if (text.Length == 0) return null;
        if (!ushort.TryParse(text, out var port) || port == 0) return new(new("LookupBad"), null, []);
        var all = rows.Where(r => r.Port == port).OrderByDescending(r => r.IsListener).ToList();
        var hits = all.FindAll(r => r.IsListener);
        int conns = all.Count - hits.Count;
        if (hits.Count > 0)
            return new(new("LookupUsed", $"{port}", Msg.Raw(L.List(hits.Select(h => h.Process.DisplayName).Distinct()))), conns > 0 ? new("LookupMore", conns) : null, hits);
        return conns > 0 ? new(new("LookupConns", $"{port}", conns), new("LookupConnsSub"), [.. all.Take(5)])
            : new(new("LookupFree", $"{port}"), new("LookupFreeSub"), []);
    }
}
