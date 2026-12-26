using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace WinProPort.Core;

/// <summary>用 GetExtendedTcpTable / GetExtendedUdpTable 读取端口表（IPv4 + IPv6）。缓冲区复用，非线程安全。</summary>
public sealed unsafe class PortTable : IDisposable
{
    private const int AfInet = 2, AfInet6 = 23, TcpOwnerPidAll = 5, UdpOwnerPid = 1;
    private byte* _buffer;
    private uint _capacity;

    public void Read(List<RawRow> rows)
    {
        rows.Clear();
        ReadTcp(rows, false);
        ReadTcp(rows, true);
        ReadUdp(rows, false);
        ReadUdp(rows, true);
    }

    private uint Fill(bool tcp, bool v6)
    {
        for (int attempt = 0; attempt < 8; attempt++)
        {
            uint size = _capacity;
            int af = v6 ? AfInet6 : AfInet;
            uint err = tcp
                ? Native.GetExtendedTcpTable(_buffer, ref size, 0, af, TcpOwnerPidAll, 0)
                : Native.GetExtendedUdpTable(_buffer, ref size, 0, af, UdpOwnerPid, 0);
            if (err == 0 && _buffer != null) return *(uint*)_buffer;
            if (err is not (0 or 122)) throw new Win32Exception((int)err); // 122 = 缓冲区不足
            // 两次调用之间表可能变大，多留余量
            _capacity = Math.Max(size + 8192, 65536);
            _buffer = (byte*)NativeMemory.Realloc(_buffer, _capacity);
        }
        throw new InvalidOperationException("端口表持续增长，读取失败");
    }

    private static ushort Port(uint raw) => BinaryPrimitives.ReverseEndianness((ushort)raw);
    private static UInt128 V4(uint raw) => BinaryPrimitives.ReverseEndianness(raw);
    private static UInt128 V6(byte* p) => BinaryPrimitives.ReadUInt128BigEndian(new ReadOnlySpan<byte>(p, 16));

    private void ReadTcp(List<RawRow> rows, bool v6)
    {
        uint n = Fill(true, v6);
        byte* p = _buffer + 4;
        for (uint i = 0; i < n; i++)
        {
            uint* d = (uint*)p;
            if (v6)
            {
                // MIB_TCP6ROW_OWNER_PID: local[16] scope lport remote[16] scope rport state pid
                rows.Add(new(new(Proto.Tcp, true, V6(p), d[4], Port(d[5]), V6(p + 24), d[10], Port(d[11]), d[13]), (TcpState)d[12]));
                p += 56;
            }
            else
            {
                // MIB_TCPROW_OWNER_PID: state laddr lport raddr rport pid
                rows.Add(new(new(Proto.Tcp, false, V4(d[1]), 0, Port(d[2]), V4(d[3]), 0, Port(d[4]), d[5]), (TcpState)d[0]));
                p += 24;
            }
        }
    }

    private void ReadUdp(List<RawRow> rows, bool v6)
    {
        uint n = Fill(false, v6);
        byte* p = _buffer + 4;
        for (uint i = 0; i < n; i++)
        {
            uint* d = (uint*)p;
            if (v6)
            {
                rows.Add(new(new(Proto.Udp, true, V6(p), d[4], Port(d[5]), 0, 0, 0, d[6]), TcpState.None));
                p += 28;
            }
            else
            {
                rows.Add(new(new(Proto.Udp, false, V4(d[0]), 0, Port(d[1]), 0, 0, 0, d[2]), TcpState.None));
                p += 12;
            }
        }
    }

    public void Dispose()
    {
        NativeMemory.Free(_buffer);
        _buffer = null;
        _capacity = 0;
    }
}
