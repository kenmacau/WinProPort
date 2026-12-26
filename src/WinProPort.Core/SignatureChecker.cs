using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace WinProPort.Core;

/// <summary>
/// Authenticode 校验：先验内嵌签名，再查系统目录签名（多数 Windows 自带程序只有目录签名）。
/// 全程只用本地缓存，不做联网吊销检查。结果按 路径+大小+修改时间+变更时间 缓存，文件被替换会重新校验。
/// </summary>
public sealed unsafe class SignatureChecker
{
    private readonly record struct FileKey(string Path, long Size, long Modified, long Changed);
    private readonly ConcurrentDictionary<FileKey, Lazy<SignatureInfo>> _cache = new();
    private const int NoSignature = unchecked((int)0x800B0100), SubjectFormUnknown = unchecked((int)0x800B0003),
        ProviderUnknown = unchecked((int)0x800B0001), BadDigest = unchecked((int)0x80096010),
        Expired = unchecked((int)0x800B0101), UntrustedRoot = unchecked((int)0x800B0109), Chaining = unchecked((int)0x800B010A),
        Revoked = unchecked((int)0x800B010C), Distrust = unchecked((int)0x800B0111);

    public SignatureInfo Check(string path)
    {
        FileKey key;
        try
        {
            var f = new FileInfo(path);
            if (!f.Exists) return new(SignatureState.FileMissing);
            key = new(path.ToLowerInvariant(), f.Length, f.LastWriteTimeUtc.Ticks, ChangeTime(path));
        }
        catch (UnauthorizedAccessException) { return new(SignatureState.AccessDenied); }
        catch (IOException) { return new(SignatureState.FileMissing); }
        if (_cache.Count > 2000) _cache.Clear();
        var result = _cache.GetOrAdd(key, _ => new(() => Verify(path))).Value;
        // 没读到文件可能只是暂时被占用，不缓存，下次重试
        if (result.State is SignatureState.AccessDenied or SignatureState.FileMissing) _cache.TryRemove(key, out _);
        return result;
    }

    /// <summary>文件系统维护的变更时间：替换文件后把“修改时间”改回去也骗不过它。读不到时返回 0。</summary>
    private static long ChangeTime(string path)
    {
        try
        {
            using var h = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long* info = stackalloc long[5]; // FILE_BASIC_INFO：创建、访问、写入、变更、属性
            return Native.GetFileInformationByHandleEx(h, 0, info, 40) ? info[3] : 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return 0; }
    }

    private static SignatureInfo Verify(string path)
    {
        try
        {
            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var (code, publisher) = VerifyEmbedded(path, handle);
            if (code == 0) return new(SignatureState.Valid, publisher);
            if (code is NoSignature or SubjectFormUnknown or ProviderUnknown)
            {
                var cat = VerifyCatalog(path, handle);
                if (cat is { } c && c.Code == 0) return new(SignatureState.Valid, c.Publisher);
                return new(SignatureState.Unsigned, Sha256: Hash(handle));
            }
            return new(SignatureState.Invalid, publisher, Describe(code), Hash(handle));
        }
        catch (UnauthorizedAccessException) { return new(SignatureState.AccessDenied); }
        catch (FileNotFoundException) { return new(SignatureState.FileMissing); }
        catch (IOException e) { return new(SignatureState.AccessDenied, Detail: e.Message); }
    }

    private static string Describe(int code) => code switch
    {
        BadDigest => "文件内容和签名对不上，可能被修改过",
        Expired => "签名证书已过期且没有时间戳",
        UntrustedRoot or Chaining => "签发机构不受本机信任（可能是自签名）",
        Revoked => "签名证书已被吊销",
        Distrust => "签名证书被明确标记为不信任",
        _ => $"校验失败 (0x{code:X8})",
    };

    private static string Hash(SafeFileHandle h)
    {
        using var s = new FileStream(new SafeFileHandle(h.DangerousGetHandle(), false), FileAccess.Read, 1 << 16);
        s.Position = 0;
        return Convert.ToHexString(SHA256.HashData(s));
    }

    private static (int Code, string? Publisher) VerifyEmbedded(string path, SafeFileHandle handle)
    {
        fixed (char* p = path)
        {
            var file = new Native.WinTrustFileInfo { Size = (uint)sizeof(Native.WinTrustFileInfo), FilePath = p, File = handle.DangerousGetHandle() };
            return Run(1, &file);
        }
    }

    private static (int Code, string? Publisher)? VerifyCatalog(string path, SafeFileHandle handle)
    {
        byte* hash = stackalloc byte[64];
        foreach (var alg in new[] { "SHA256", "SHA1" })
        {
            if (!Native.CryptCATAdminAcquireContext2(out nint admin, 0, alg, 0, 0)) continue;
            try
            {
                uint size = 64;
                if (!Native.CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, hash, 0)) continue;
                nint cat = Native.CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, null);
                if (cat == 0) continue;
                try
                {
                    var info = new Native.CatalogInfo { Size = (uint)sizeof(Native.CatalogInfo) };
                    if (!Native.CryptCATCatalogInfoFromContext(cat, &info, 0)) continue;
                    fixed (char* member = path)
                    fixed (char* tag = Convert.ToHexString(new ReadOnlySpan<byte>(hash, (int)size)))
                    {
                        var ci = new Native.WinTrustCatalogInfo
                        {
                            Size = (uint)sizeof(Native.WinTrustCatalogInfo), CatalogPath = info.File, MemberTag = tag, MemberPath = member,
                            MemberFile = handle.DangerousGetHandle(), Hash = hash, HashSize = size, CatAdmin = admin,
                        };
                        return Run(2, &ci);
                    }
                }
                finally { Native.CryptCATAdminReleaseCatalogContext(admin, cat, 0); }
            }
            finally { Native.CryptCATAdminReleaseContext(admin, 0); }
        }
        return null;
    }

    private static (int, string?) Run(uint choice, void* info)
    {
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        var data = new Native.WinTrustData
        {
            Size = (uint)sizeof(Native.WinTrustData),
            UiChoice = 2,           // 不弹界面
            RevocationChecks = 0,   // 不查吊销
            UnionChoice = choice,
            Info = info,
            StateAction = 1,        // VERIFY，随后必须 CLOSE
            ProvFlags = 0x1000 | 0x10, // 只用本地 URL 缓存 + 不做吊销检查：保证不联网
        };
        int code = Native.WinVerifyTrust(-1, &action, &data);
        string? publisher = null;
        nint prov = data.StateData == 0 ? 0 : Native.WTHelperProvDataFromStateData(data.StateData);
        nint signer = prov == 0 ? 0 : Native.WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        nint cert = signer == 0 ? 0 : Native.WTHelperGetProvCertFromChain(signer, 0);
        if (cert != 0)
        {
            nint ctx = *(nint*)(cert + 8); // CRYPT_PROVIDER_CERT.pCert
            char* name = stackalloc char[256];
            if (ctx != 0 && Native.CertGetNameString(ctx, 4, 0, null, name, 256) > 1) publisher = new string(name);
        }
        data.StateAction = 2;
        Native.WinVerifyTrust(-1, &action, &data);
        return (code, publisher);
    }
}
