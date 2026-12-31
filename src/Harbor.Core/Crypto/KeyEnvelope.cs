using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Harbor.Core.Crypto;

public sealed record VaultHeader
{
    public int Version { get; init; } = 1;
    public required string VaultId { get; init; }
    public string KdfAlgorithm { get; init; } = "Argon2id";
    public int MemorySizeKiB { get; init; } = CryptoPrimitives.DefaultMemorySizeKiB;
    public int Iterations { get; init; } = CryptoPrimitives.DefaultIterations;
    public int DegreeOfParallelism { get; init; } = CryptoPrimitives.DefaultParallelism;
    public required string SaltBase64 { get; init; }
    public required string WrappedDekNonceBase64 { get; init; }
    public required string WrappedDekCiphertextBase64 { get; init; }
    public required string WrappedDekTagBase64 { get; init; }
    public bool DpapiEnabled { get; init; }
    public string? DpapiEntropyBase64 { get; init; }
    public string? DpapiWrappedDekBase64 { get; init; }
    public required string CreatedUtc { get; init; }
}

public static class KeyEnvelope
{
    public static byte[] BuildDekAad(string vaultId) =>
        Encoding.UTF8.GetBytes($"harbor:v1:dek:{vaultId}");

    public static byte[] BuildRecordAad(string vaultId, string recordId) =>
        Encoding.UTF8.GetBytes($"harbor:v1:record:{vaultId}:{recordId}");

    public static byte[] BuildAttachmentMetaAad(string vaultId, string attachmentId) =>
        Encoding.UTF8.GetBytes($"harbor:v1:attmeta:{vaultId}:{attachmentId}");

    public static byte[] BuildBlobAad(string vaultId, string blobId) =>
        Encoding.UTF8.GetBytes($"harbor:v1:blob:{vaultId}:{blobId}");

    public static byte[] BuildSettingsAad(string vaultId) =>
        Encoding.UTF8.GetBytes($"harbor:v1:settings:{vaultId}");

    public static byte[] BuildAuditPayloadAad(string vaultId, long seq) =>
        Encoding.UTF8.GetBytes($"harbor:v1:audit:{vaultId}:{seq}");

    public static byte[] DeriveRecordKey(ReadOnlySpan<byte> dek, string recordId) =>
        CryptoPrimitives.DeriveSubkey(dek, Encoding.UTF8.GetBytes(recordId), "harbor:v1:record-key");

    public static byte[] DeriveAttachmentMetaKey(ReadOnlySpan<byte> dek, string attachmentId) =>
        CryptoPrimitives.DeriveSubkey(dek, Encoding.UTF8.GetBytes(attachmentId), "harbor:v1:attmeta-key");

    public static byte[] DeriveBlobKey(ReadOnlySpan<byte> dek, string blobId) =>
        CryptoPrimitives.DeriveSubkey(dek, Encoding.UTF8.GetBytes(blobId), "harbor:v1:blob-key");

    public static byte[] DeriveSettingsKey(ReadOnlySpan<byte> dek, string vaultId) =>
        CryptoPrimitives.DeriveSubkey(dek, Encoding.UTF8.GetBytes(vaultId), "harbor:v1:settings-key");

    public static byte[] DeriveAuditHmacKey(ReadOnlySpan<byte> dek, string vaultId) =>
        CryptoPrimitives.DeriveSubkey(dek, Encoding.UTF8.GetBytes(vaultId), "harbor:v1:audit-hmac");

    public static byte[] DeriveAuditEncKey(ReadOnlySpan<byte> dek, string vaultId) =>
        CryptoPrimitives.DeriveSubkey(dek, Encoding.UTF8.GetBytes(vaultId), "harbor:v1:audit-enc");

    public static VaultHeader WrapDekWithPassphrase(
        string vaultId,
        ReadOnlySpan<byte> dek,
        string passphrase,
        Argon2Parameters parameters,
        bool allowFastTestProfile = false,
        string? existingCreatedUtc = null,
        bool preserveDpapi = false,
        string? dpapiEntropyBase64 = null,
        string? dpapiWrappedDekBase64 = null)
    {
        byte[] salt = CryptoPrimitives.GenerateRandomBytes(CryptoPrimitives.SaltLengthBytes);
        byte[] kek = CryptoPrimitives.DeriveKeyArgon2id(passphrase, salt, parameters, allowFastTestProfile: allowFastTestProfile);
        try
        {
            CipherBlob wrapped = CryptoPrimitives.EncryptAesGcm(kek, dek, BuildDekAad(vaultId));
            return new VaultHeader
            {
                Version = 1,
                VaultId = vaultId,
                KdfAlgorithm = "Argon2id",
                MemorySizeKiB = parameters.MemorySizeKiB,
                Iterations = parameters.Iterations,
                DegreeOfParallelism = parameters.DegreeOfParallelism,
                SaltBase64 = Convert.ToBase64String(salt),
                WrappedDekNonceBase64 = Convert.ToBase64String(wrapped.Nonce),
                WrappedDekCiphertextBase64 = Convert.ToBase64String(wrapped.Ciphertext),
                WrappedDekTagBase64 = Convert.ToBase64String(wrapped.Tag),
                DpapiEnabled = preserveDpapi,
                DpapiEntropyBase64 = preserveDpapi ? dpapiEntropyBase64 : null,
                DpapiWrappedDekBase64 = preserveDpapi ? dpapiWrappedDekBase64 : null,
                CreatedUtc = existingCreatedUtc ?? DateTimeOffset.UtcNow.ToString("O")
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public static byte[] UnwrapDekWithPassphrase(
        VaultHeader header,
        string passphrase,
        bool allowFastTestProfile = false)
    {
        if (header.Version != 1 || !string.Equals(header.KdfAlgorithm, "Argon2id", StringComparison.Ordinal))
        {
            throw new CryptographicException("Unsupported vault header format.");
        }

        var parameters = new Argon2Parameters(header.MemorySizeKiB, header.Iterations, header.DegreeOfParallelism);
        byte[] salt = Convert.FromBase64String(header.SaltBase64);
        byte[] nonce = Convert.FromBase64String(header.WrappedDekNonceBase64);
        byte[] ciphertext = Convert.FromBase64String(header.WrappedDekCiphertextBase64);
        byte[] tag = Convert.FromBase64String(header.WrappedDekTagBase64);

        byte[] kek = CryptoPrimitives.DeriveKeyArgon2id(passphrase, salt, parameters, allowFastTestProfile: allowFastTestProfile);
        try
        {
            return CryptoPrimitives.DecryptAesGcm(kek, nonce, ciphertext, tag, BuildDekAad(header.VaultId));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    public static VaultHeader EnableDpapi(VaultHeader header, ReadOnlySpan<byte> dek)
    {
        byte[] entropy = CryptoPrimitives.GenerateRandomBytes(32);
        byte[] protectedDek = DpapiProtector.ProtectForCurrentUser(dek, entropy);
        return header with
        {
            DpapiEnabled = true,
            DpapiEntropyBase64 = Convert.ToBase64String(entropy),
            DpapiWrappedDekBase64 = Convert.ToBase64String(protectedDek)
        };
    }

    public static VaultHeader DisableDpapi(VaultHeader header) =>
        header with
        {
            DpapiEnabled = false,
            DpapiEntropyBase64 = null,
            DpapiWrappedDekBase64 = null
        };

    public static byte[] UnwrapDekWithDpapi(VaultHeader header)
    {
        if (!header.DpapiEnabled ||
            string.IsNullOrEmpty(header.DpapiEntropyBase64) ||
            string.IsNullOrEmpty(header.DpapiWrappedDekBase64))
        {
            throw new CryptographicException("Windows quick unlock is not enabled for this vault.");
        }

        byte[] entropy = Convert.FromBase64String(header.DpapiEntropyBase64);
        byte[] protectedDek = Convert.FromBase64String(header.DpapiWrappedDekBase64);
        byte[] dek = DpapiProtector.UnprotectForCurrentUser(protectedDek, entropy);
        if (dek.Length != CryptoPrimitives.KeyLengthBytes)
        {
            CryptographicOperations.ZeroMemory(dek);
            throw new CryptographicException("Invalid DPAPI-unwrapped vault key length.");
        }

        return dek;
    }

    public static string Serialize(VaultHeader header) => JsonSerializer.Serialize(header);

    public static VaultHeader Deserialize(string json)
    {
        VaultHeader? header = JsonSerializer.Deserialize<VaultHeader>(json);
        if (header is null || string.IsNullOrWhiteSpace(header.VaultId))
        {
            throw new CryptographicException("Corrupt vault header metadata.");
        }

        return header;
    }
}
