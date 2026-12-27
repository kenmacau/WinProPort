using System.Reflection;
using WinProPort.Core;

namespace WinProPort.Tests;

// 零依赖的小型测试运行器：找出所有带 [Test] 的方法逐个执行。退出码 = 失败数。
[AttributeUsage(AttributeTargets.Method)]
public sealed class TestAttribute(string name) : Attribute { public string Name => name; }

public sealed class AssertException(string m) : Exception(m);

public static class Assert
{
    public static void True(bool c, string what) { if (!c) throw new AssertException(what); }
    public static void Equal<T>(T expected, T actual, string what = "")
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual)) throw new AssertException($"{what} 期望 <{expected}>，实际 <{actual}>");
    }
    public static void Throws<TE>(Action a) where TE : Exception
    {
        try { a(); } catch (TE) { return; }
        throw new AssertException("应抛出 " + typeof(TE).Name);
    }
}

public static class Program
{
    public static int Main(string[] args)
    {
        // 测试需要一个“自己启动的、可以安全结束的进程”，用自身的睡眠模式充当
        if (args is ["--sleep", var s]) { Thread.Sleep(int.Parse(s) * 1000); return 0; }
        // 充当“占用了快捷键的其他程序”：只用很少有人用的组合
        if (args is ["--hotkey", var secs2])
        {
            int error = HotkeyTests.RealApi.Instance.Register(1, HotkeyTests.Rare);
            Console.WriteLine(error);
            Thread.Sleep(int.Parse(secs2) * 1000);
            return 0;
        }
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        L.Use(true); // 测试里核对的文案都是中文，不能随系统语言变
        int pass = 0, fail = 0;
        foreach (var m in Assembly.GetExecutingAssembly().GetTypes().SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public)))
        {
            if (m.GetCustomAttribute<TestAttribute>() is not { } t) continue;
            if (args is ["--only", var only] && m.DeclaringType!.Name != only) continue;
            try { m.Invoke(null, null); pass++; Console.WriteLine($"  通过  {m.DeclaringType!.Name}: {t.Name}"); }
            catch (TargetInvocationException e) { fail++; Console.WriteLine($"  失败  {m.DeclaringType!.Name}: {t.Name}\n        {e.InnerException}"); }
        }
        Console.WriteLine($"\n合计 {pass + fail}：通过 {pass}，失败 {fail}");
        return fail;
    }
}
