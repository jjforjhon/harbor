using System.Security.Cryptography;

namespace Harbor.Core.Crypto;

public static class DpapiProtector
{
    public static byte[] ProtectForCurrentUser(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> entropy)
    {
        return ProtectedData.Protect(plaintext.ToArray(), entropy.ToArray(), DataProtectionScope.CurrentUser);
    }

    public static byte[] UnprotectForCurrentUser(ReadOnlySpan<byte> protectedBytes, ReadOnlySpan<byte> entropy)
    {
        return ProtectedData.Unprotect(protectedBytes.ToArray(), entropy.ToArray(), DataProtectionScope.CurrentUser);
    }
}
