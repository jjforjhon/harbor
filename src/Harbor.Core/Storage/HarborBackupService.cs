using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Harbor.Core.Crypto;
using Harbor.Core.Domain;

namespace Harbor.Core.Storage;

public sealed record BackupAttachmentEntry(
    AttachmentMetadata Meta,
    string DataBase64);

public sealed record HarborBackupBundle(
    int FormatVersion,
    string ExportedUtc,
    IReadOnlyList<VaultRecord> Records,
    IReadOnlyList<BackupAttachmentEntry> Attachments);

public static class HarborBackupService
{
    public const int MaxBackupBytes = 100 * 1024 * 1024; // 100 MB cap
    public const int MaxRecordCount = 5000;
    public const int MaxAttachmentCount = 500;

    private static readonly byte[] MagicBytes = Encoding.ASCII.GetBytes("HRBRBK01"); // 8 bytes
    private const int HeaderSize = 8 + 12 + 32 + 12 + 16 + 4; // 84 bytes

    public static byte[] CreateEncryptedBackup(
        HarborBackupBundle bundle,
        string backupPassword,
        Argon2Parameters? kdfParams = null,
        bool allowFastTestProfile = false)
    {
        if (string.IsNullOrEmpty(backupPassword) || backupPassword.Length < CryptoPrimitives.MinPassphraseLength)
        {
            throw new ArgumentException($"Backup password must be at least {CryptoPrimitives.MinPassphraseLength} characters.");
        }

        Argon2Parameters parameters = kdfParams ?? new Argon2Parameters();
        CryptoPrimitives.ValidateArgon2Parameters(parameters, allowFastTestProfile);

        byte[] plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(bundle));
        if (plaintext.Length > MaxBackupBytes)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new InvalidDataException("Backup payload exceeds the 100 MB safety limit.");
        }

        byte[] salt = CryptoPrimitives.GenerateRandomBytes(CryptoPrimitives.SaltLengthBytes);
        byte[] key = CryptoPrimitives.DeriveKeyArgon2id(backupPassword, salt, parameters, allowFastTestProfile: allowFastTestProfile);

        try
        {
            byte[] header = new byte[HeaderSize];
            MagicBytes.CopyTo(header, 0);
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(8, 4), parameters.MemorySizeKiB);
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(12, 4), parameters.Iterations);
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(16, 4), parameters.DegreeOfParallelism);
            salt.CopyTo(header, 20);
            BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(80, 4), plaintext.Length);

            // AAD binds magic + Argon2 params + salt + payload length (all header bytes excluding nonce/tag slots)
            byte[] aad = BuildHeaderAad(header);
            CipherBlob enc = CryptoPrimitives.EncryptAesGcm(key, plaintext, aad);
            enc.Nonce.CopyTo(header, 52);
            enc.Tag.CopyTo(header, 64);

            byte[] output = new byte[HeaderSize + enc.Ciphertext.Length];
            header.CopyTo(output, 0);
            enc.Ciphertext.CopyTo(output, HeaderSize);
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static HarborBackupBundle DecryptBackup(
        ReadOnlySpan<byte> backupBytes,
        string backupPassword,
        bool allowFastTestProfile = false)
    {
        if (backupBytes.Length < HeaderSize || backupBytes.Length > MaxBackupBytes + HeaderSize)
        {
            throw new InvalidDataException("Backup file size is invalid or exceeds safety limit.");
        }

        if (!backupBytes[..8].SequenceEqual(MagicBytes))
        {
            throw new InvalidDataException("Unrecognized backup file header (not a Harbor AEAD backup).");
        }

        int memKiB = BinaryPrimitives.ReadInt32LittleEndian(backupBytes.Slice(8, 4));
        int iterations = BinaryPrimitives.ReadInt32LittleEndian(backupBytes.Slice(12, 4));
        int parallelism = BinaryPrimitives.ReadInt32LittleEndian(backupBytes.Slice(16, 4));
        var parameters = new Argon2Parameters(memKiB, iterations, parallelism);
        CryptoPrimitives.ValidateArgon2Parameters(parameters, allowFastTestProfile);

        ReadOnlySpan<byte> salt = backupBytes.Slice(20, 32);
        ReadOnlySpan<byte> nonce = backupBytes.Slice(52, 12);
        ReadOnlySpan<byte> tag = backupBytes.Slice(64, 16);
        int payloadLen = BinaryPrimitives.ReadInt32LittleEndian(backupBytes.Slice(80, 4));

        if (payloadLen <= 0 || payloadLen > MaxBackupBytes || HeaderSize + payloadLen != backupBytes.Length)
        {
            throw new InvalidDataException("Backup payload length header is invalid or tampered.");
        }

        ReadOnlySpan<byte> ciphertext = backupBytes.Slice(HeaderSize, payloadLen);
        byte[] aad = BuildHeaderAad(backupBytes[..HeaderSize]);
        byte[] key = CryptoPrimitives.DeriveKeyArgon2id(backupPassword, salt, parameters, allowFastTestProfile: allowFastTestProfile);
        byte[]? plaintext = null;

        try
        {
            plaintext = CryptoPrimitives.DecryptAesGcm(key, nonce, ciphertext, tag, aad);
            HarborBackupBundle? bundle = JsonSerializer.Deserialize<HarborBackupBundle>(
                plaintext,
                new JsonSerializerOptions { MaxDepth = 16 });

            if (bundle is null || bundle.FormatVersion != 1)
            {
                throw new InvalidDataException("Unsupported backup bundle format version.");
            }

            if (bundle.Records.Count > MaxRecordCount || bundle.Attachments.Count > MaxAttachmentCount)
            {
                throw new InvalidDataException("Backup bundle exceeds record or attachment count limits.");
            }

            return bundle;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static byte[] BuildHeaderAad(ReadOnlySpan<byte> header)
    {
        // Bytes [0..52) (magic + kdf params + salt) + [80..84) (payload length)
        byte[] aad = new byte[56];
        header[..52].CopyTo(aad);
        header.Slice(80, 4).CopyTo(aad.AsSpan(52, 4));
        return aad;
    }
}
