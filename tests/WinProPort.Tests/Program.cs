using System.Reflection;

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
        // 充当“被监控的程序”：只监听 127.0.0.1，不会触发防火墙询问框
        if (args is ["--listen", var port, var secs])
        {
            using var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, int.Parse(port));
            l.Start();
            Thread.Sleep(int.Parse(secs) * 1000);
            return 0;
        }
        Console.OutputEncoding = System.Text.Encoding.UTF8;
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
