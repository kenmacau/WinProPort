// 自测用探针：打开一个监听端口，把“端口真正打开”的 UTC 时刻打印出来，保持 N 秒后退出。
// 用法：WppProbe tcp|udp|tcp6 <端口,0=随机> <秒> [wait]
// wait：先打印 ready，从标准输入收到一行后才打开端口。大文件启动很慢，用它控制打开的时机。
// 只监听本机回环地址：监听 0.0.0.0 会触发 Windows 防火墙询问框，并让系统自动新增规则。
using System.Net;
using System.Net.Sockets;

string kind = args[0];
int port = int.Parse(args[1]), seconds = int.Parse(args[2]);
bool v6 = kind.EndsWith('6'), udp = kind.StartsWith("udp");
var ip = v6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
if (args.Length > 3) { Console.WriteLine("ready"); Console.ReadLine(); }
using var s = new Socket(v6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, udp ? SocketType.Dgram : SocketType.Stream, udp ? ProtocolType.Udp : ProtocolType.Tcp);
s.Bind(new IPEndPoint(ip, port));
if (!udp) s.Listen(1);
var opened = DateTime.UtcNow;
Console.WriteLine($"{kind} port={((IPEndPoint)s.LocalEndPoint!).Port} pid={Environment.ProcessId} opened={opened:yyyy-MM-ddTHH:mm:ss.fffZ}");
Thread.Sleep(seconds * 1000);
