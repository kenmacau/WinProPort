using WinProPort.Core;

namespace WinProPort;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // 提权后的一次性助手：只接受 PID + 启动时间，自己重新核对身份后结束进程，不显示界面
        if (args is ["--elevated-kill", var pid, var start])
            return uint.TryParse(pid, out var p) && long.TryParse(start, out var s) ? (int)ProcessKiller.Kill(new(p, s)) : (int)KillResult.Failed;

        // 显卡绘图出错后重新启动：等上一个进程退出，否则会被当成重复打开
        if (Restart.WaitFor(args) is { } old)
            try { using var p = System.Diagnostics.Process.GetProcessById(old); p.WaitForExit(10000); }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException) { }

        using var mutex = new Mutex(true, @"Local\WinProPort.SingleInstance", out bool first);
        using var wake = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\WinProPort.ShowWindow");
        if (!first)
        {
            Win32.AllowSetForegroundWindow(-1);
            wake.Set();
            return 0;
        }

        int dir = Array.IndexOf(args, "--data-dir");
        string data = dir >= 0 && dir + 1 < args.Length
            ? Path.GetFullPath(args[dir + 1])
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WinProPort");
        var app = new App(data, args.Contains("--tray"), wake, args.Contains(Restart.Software));
        app.InitializeComponent();
        int code = app.Run();
        mutex.ReleaseMutex();
        return code;
    }
}
