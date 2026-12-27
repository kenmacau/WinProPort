using WinProPort.Core;

namespace WinProPort.Tests;

/// <summary>托盘图标什么时候红、黄、蓝，以及提示里的数字。</summary>
public static class TrayRuleTests
{
    private const RiskLevel High = RiskLevel.High, Medium = RiskLevel.Medium, Low = RiskLevel.Low;
    private static PortRow Row(RiskLevel l, bool isNew = false, bool trusted = false, TcpState state = TcpState.Listen) =>
        new(new(new(Proto.Tcp, false, 1, 0, 8080, 0, 0, 0, 9), 1, state == TcpState.Listen), state, "", "", BindScope.Loopback, new() { Id = new(9, 1), Name = "a.exe" }, new(SignatureState.Unsigned), "", default, default,
            new(l, 0, []), IsNew: isNew, IsBaseline: false, Trusted: trusted);
    private static TrayLevel Of(params PortRow[] rows) => Stats.From(rows).Tray;

    [Test("托盘颜色：只有没信任的可疑才红，新的留意才黄，其他都是蓝")]
    public static void Rule()
    {
        Assert.Equal(TrayLevel.Alert, Of(Row(High, isNew: true)), "可疑");
        Assert.Equal(TrayLevel.Alert, Of(Row(High)), "可疑，标为已知也红");
        Assert.Equal(TrayLevel.Normal, Of(Row(High, isNew: true, trusted: true)), "可疑且信任");
        Assert.Equal(TrayLevel.Notice, Of(Row(Medium, isNew: true)), "留意且新");
        Assert.Equal(TrayLevel.Normal, Of(Row(Medium)), "留意且已知");
        Assert.Equal(TrayLevel.Normal, Of(Row(Medium, isNew: true, trusted: true)), "留意且信任");
        Assert.Equal(TrayLevel.Normal, Of(Row(Low, isNew: true), Row(RiskLevel.Normal, isNew: true)), "只有低风险新端口");
        Assert.Equal(TrayLevel.Normal, Of(), "什么都没有");
        Assert.Equal(TrayLevel.Alert, Of(Row(Medium, isNew: true), Row(High)), "红黄同时存在取红");
        Assert.Equal(TrayLevel.Alert, Of(Row(High), Row(Medium, isNew: true)), "和先后无关");
        Assert.Equal(TrayLevel.Normal, Of(Row(High, isNew: true, state: TcpState.Established), Row(Medium, isNew: true, state: TcpState.Established)), "不是监听的不算");
        var s = Stats.From([Row(Medium, isNew: true), Row(Medium), Row(Medium, isNew: true, trusted: true), Row(Low, isNew: true)]);
        Assert.Equal((3, 1, 2), (s.New, s.Notice, s.Medium), "Medium 仍然包括已知的，Notice 只算新的");
    }

    [Test("托盘提示：写明新增里有几个要留意，中英文都有；数字再大也放得下，不会被截断")]
    public static void Tip()
    {
        bool was = L.Chinese;
        try
        {
            foreach (bool zh in new[] { true, false })
            {
                L.Use(zh);
                string t = Toast.Tip(42, 118, 5, 2, 0), big = Toast.Tip(int.MaxValue, int.MaxValue, int.MaxValue, int.MaxValue, int.MaxValue);
                Console.WriteLine($"    {t.ReplaceLineEndings(" / ")}（{t.Length} 个字符；数字最大时 {big.Length}，上限 {Toast.TipMax}）");
                Assert.True(t.ReplaceLineEndings("\n").EndsWith(zh ? "\n新增 5（留意 2）· 可疑 0" : "\nNew 5 (2 to review) · Flagged 0"), t);
                Assert.True(big.Length <= Toast.TipMax && !big.Contains('…') && big.EndsWith(int.MaxValue.ToString()), big);
            }
        }
        finally { L.Use(was); }
    }
}
