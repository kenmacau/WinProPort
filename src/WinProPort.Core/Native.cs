using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace WinProPort.Core;

internal static unsafe partial class Native
{
    [LibraryImport("kernel32.dll")]
    internal static partial ulong GetTickCount64();

    [LibraryImport("iphlpapi.dll")]
    internal static partial uint GetExtendedTcpTable(void* table, ref uint size, int order, int af, int tableClass, uint reserved);

    [LibraryImport("iphlpapi.dll")]
    internal static partial uint GetExtendedUdpTable(void* table, ref uint size, int order, int af, int tableClass, uint reserved);

    [LibraryImport("ntdll.dll")]
    internal static partial int NtQuerySystemInformation(int infoClass, void* buffer, uint length, out uint returned);

    [StructLayout(LayoutKind.Sequential)]
    internal struct UnicodeString { public ushort Length, MaximumLength; public char* Buffer; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SystemProcessIdInformation { public nint ProcessId; public UnicodeString ImageName; }

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint QueryDosDevice(string device, char* target, uint max);

    internal const uint ProcessTerminate = 0x0001, ProcessQueryLimited = 0x1000, Synchronize = 0x00100000;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    internal static partial SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetFileInformationByHandleEx(SafeFileHandle h, int infoClass, void* info, uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetProcessTimes(SafeProcessHandle h, out long create, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool TerminateProcess(SafeProcessHandle h, uint code);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    internal static partial uint WaitForSingleObject(SafeProcessHandle h, uint ms);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool IsProcessCritical(SafeProcessHandle h, [MarshalAs(UnmanagedType.Bool)] out bool critical);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool QueryFullProcessImageName(SafeProcessHandle h, uint flags, char* name, ref uint size);

    // ---- 服务 ----
    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    internal static partial nint OpenSCManager(string? machine, string? db, uint access);

    [LibraryImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseServiceHandle(nint h);

    [LibraryImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool EnumServicesStatusEx(nint scm, int level, uint type, uint state, void* buffer, uint size,
        out uint needed, out uint returned, ref uint resume, string? group);

    [StructLayout(LayoutKind.Sequential)]
    internal struct EnumServiceStatusProcess
    {
        public char* ServiceName, DisplayName;
        public uint Type, CurrentState, Controls, Win32Exit, SpecificExit, CheckPoint, WaitHint, ProcessId, Flags;
    }

    // ---- 数字签名 ----
    [StructLayout(LayoutKind.Sequential)]
    internal struct WinTrustFileInfo { public uint Size; public char* FilePath; public nint File; public Guid* KnownSubject; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WinTrustCatalogInfo
    {
        public uint Size, CatalogVersion;
        public char* CatalogPath, MemberTag, MemberPath;
        public nint MemberFile;
        public byte* Hash;
        public uint HashSize;
        public nint CatalogContext, CatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct WinTrustData
    {
        public uint Size;
        public nint PolicyCallback, SipClient;
        public uint UiChoice, RevocationChecks, UnionChoice;
        public void* Info;
        public uint StateAction;
        public nint StateData;
        public char* UrlReference;
        public uint ProvFlags, UiContext;
        public nint SignatureSettings;
    }

    [LibraryImport("wintrust.dll")]
    internal static partial int WinVerifyTrust(nint hwnd, Guid* action, WinTrustData* data);

    [LibraryImport("wintrust.dll")]
    internal static partial nint WTHelperProvDataFromStateData(nint state);

    [LibraryImport("wintrust.dll")]
    internal static partial nint WTHelperGetProvSignerFromChain(nint provData, uint signer, int counter, uint counterIndex);

    [LibraryImport("wintrust.dll")]
    internal static partial nint WTHelperGetProvCertFromChain(nint signer, uint index);

    [LibraryImport("crypt32.dll", EntryPoint = "CertGetNameStringW")]
    internal static partial uint CertGetNameString(nint cert, uint type, uint flags, void* para, char* name, uint size);

    [LibraryImport("wintrust.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminAcquireContext2(out nint admin, nint subsystem, string? algorithm, nint policy, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminCalcHashFromFileHandle2(nint admin, SafeFileHandle file, ref uint size, byte* hash, uint flags);

    [LibraryImport("wintrust.dll")]
    internal static partial nint CryptCATAdminEnumCatalogFromHash(nint admin, byte* hash, uint size, uint flags, nint* prev);

    [LibraryImport("wintrust.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATCatalogInfoFromContext(nint catInfo, CatalogInfo* info, uint flags);

    [LibraryImport("wintrust.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminReleaseCatalogContext(nint admin, nint catInfo, uint flags);

    [LibraryImport("wintrust.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CryptCATAdminReleaseContext(nint admin, uint flags);

    [StructLayout(LayoutKind.Sequential)]
    internal struct CatalogInfo { public uint Size; public fixed char File[260]; }
}
