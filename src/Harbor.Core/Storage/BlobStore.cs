using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using Harbor.Core.Crypto;
using Harbor.Core.Security;

namespace Harbor.Core.Storage;

public sealed class BlobStore
{
    public const int BlobMagicVersionV1 = 0x48423031; // "HB01" (legacy unpadded)
    public const int BlobMagicVersionV2 = 0x48423032; // "HB02" (64 KiB bucket-padded)
    public const int PaddingBucketBytes = 65536;      // 64 KiB padding buckets

    public string BlobsDirectory { get; }

    public BlobStore(string vaultDirectory)
    {
        BlobsDirectory = Path.Combine(Path.GetFullPath(vaultDirectory), "blobs");
        Directory.CreateDirectory(BlobsDirectory);
        PathGuard.ApplyOwnerOnlyDirectoryAcl(BlobsDirectory);
    }

    public string ResolveBlobPath(string blobId)
    {
        string normalized = PathGuard.RequireValidUuid(blobId, nameof(blobId));
        string fileName = Guid.Parse(normalized).ToString("N") + ".hblob";
        return PathGuard.EnsureContainedPath(BlobsDirectory, fileName);
    }

    public bool IsLegacyV1Blob(string blobId)
    {
        string targetPath = ResolveBlobPath(blobId);
        if (!File.Exists(targetPath))
        {
            return false;
        }

        using var fs = new FileStream(targetPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (fs.Length < 4)
        {
            return false;
        }

        Span<byte> magicBytes = stackalloc byte[4];
        return fs.Read(magicBytes) == 4 && BinaryPrimitives.ReadInt32LittleEndian(magicBytes) == BlobMagicVersionV1;
    }

    public string WriteEncryptedBlob(string vaultId, ReadOnlySpan<byte> dek, string blobId, ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length > MagicByteValidator.MaxAttachmentBytes)
        {
            throw new InvalidDataException($"Attachment exceeds maximum size of {MagicByteValidator.MaxAttachmentBytes} bytes.");
        }

        string targetPath = ResolveBlobPath(blobId);
        string tempPath = PathGuard.EnsureContainedPath(BlobsDirectory, $"{Guid.NewGuid():N}.tmp");
        string sha256Hex = CryptoPrimitives.ComputeSha256Hex(plaintext);

        // Pad to the next 64 KiB bucket with cryptographic random bytes to defeat exact-size correlation.
        int minPayload = 4 + plaintext.Length;
        int paddedLength = ((minPayload + PaddingBucketBytes - 1) / PaddingBucketBytes) * PaddingBucketBytes;
        byte[] paddedPayload = new byte[paddedLength];
        byte[] blobKey = KeyEnvelope.DeriveBlobKey(dek, blobId);
        byte[] aad = KeyEnvelope.BuildBlobAad(vaultId, blobId);

        try
        {
            BinaryPrimitives.WriteInt32LittleEndian(paddedPayload.AsSpan(0, 4), plaintext.Length);
            plaintext.CopyTo(paddedPayload.AsSpan(4));
            if (paddedLength > minPayload)
            {
                RandomNumberGenerator.Fill(paddedPayload.AsSpan(minPayload));
            }

            CipherBlob enc = CryptoPrimitives.EncryptAesGcm(blobKey, paddedPayload, aad);
            using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var bw = new BinaryWriter(fs))
            {
                bw.Write(BlobMagicVersionV2);
                bw.Write(enc.Nonce);
                bw.Write(enc.Tag);
                bw.Write(enc.Ciphertext.Length);
                bw.Write(enc.Ciphertext);
                bw.Flush();
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, targetPath, overwrite: true);
            return sha256Hex;
        }
        catch
        {
            TryDeleteFile(tempPath);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(paddedPayload);
            CryptographicOperations.ZeroMemory(blobKey);
        }
    }

    public byte[] ReadDecryptedBlob(string vaultId, ReadOnlySpan<byte> dek, string blobId, string expectedSha256Hex)
    {
        string targetPath = ResolveBlobPath(blobId);
        if (!File.Exists(targetPath))
        {
            throw new FileNotFoundException("Encrypted attachment blob is missing.");
        }

        byte[] fileBytes = File.ReadAllBytes(targetPath);
        if (fileBytes.Length < 4 + CryptoPrimitives.NonceLengthBytes + CryptoPrimitives.TagLengthBytes + 4)
        {
            throw new CryptographicException("Encrypted blob file is truncated or corrupt.");
        }

        int magic = BinaryPrimitives.ReadInt32LittleEndian(fileBytes.AsSpan(0, 4));
        if (magic != BlobMagicVersionV1 && magic != BlobMagicVersionV2)
        {
            throw new CryptographicException("Invalid encrypted blob header.");
        }

        int offset = 4;
        ReadOnlySpan<byte> nonce = fileBytes.AsSpan(offset, CryptoPrimitives.NonceLengthBytes);
        offset += CryptoPrimitives.NonceLengthBytes;
        ReadOnlySpan<byte> tag = fileBytes.AsSpan(offset, CryptoPrimitives.TagLengthBytes);
        offset += CryptoPrimitives.TagLengthBytes;
        int cipherLen = BinaryPrimitives.ReadInt32LittleEndian(fileBytes.AsSpan(offset, 4));
        offset += 4;

        int maxCipherLen = MagicByteValidator.MaxAttachmentBytes + PaddingBucketBytes + 1024;
        if (cipherLen < 0 || cipherLen > maxCipherLen || offset + cipherLen != fileBytes.Length)
        {
            throw new CryptographicException("Encrypted blob length header is invalid.");
        }

        ReadOnlySpan<byte> ciphertext = fileBytes.AsSpan(offset, cipherLen);
        byte[] blobKey = KeyEnvelope.DeriveBlobKey(dek, blobId);
        byte[] aad = KeyEnvelope.BuildBlobAad(vaultId, blobId);
        byte[]? decrypted = null;
        byte[]? plaintext = null;

        try
        {
            decrypted = CryptoPrimitives.DecryptAesGcm(blobKey, nonce, ciphertext, tag, aad);

            if (magic == BlobMagicVersionV2)
            {
                if (decrypted.Length < 4)
                {
                    throw new CryptographicException("Padded blob payload is truncated.");
                }

                int actualLength = BinaryPrimitives.ReadInt32LittleEndian(decrypted.AsSpan(0, 4));
                if (actualLength < 0 || actualLength > decrypted.Length - 4 || actualLength > MagicByteValidator.MaxAttachmentBytes)
                {
                    throw new CryptographicException("Invalid padded blob length prefix.");
                }

                plaintext = new byte[actualLength];
                decrypted.AsSpan(4, actualLength).CopyTo(plaintext);
            }
            else
            {
                plaintext = decrypted;
                decrypted = null;
            }

            if (!string.IsNullOrEmpty(expectedSha256Hex))
            {
                string actualHash = CryptoPrimitives.ComputeSha256Hex(plaintext);
                if (!CryptoPrimitives.FixedTimeEqualsHex(actualHash, expectedSha256Hex))
                {
                    CryptographicOperations.ZeroMemory(plaintext);
                    throw new CryptographicException("Attachment integrity hash mismatch.");
                }
            }

            byte[] result = plaintext;
            plaintext = null;
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blobKey);
            if (decrypted is not null) CryptographicOperations.ZeroMemory(decrypted);
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public void DeleteBlob(string blobId)
    {
        string targetPath = ResolveBlobPath(blobId);
        TryDeleteFile(targetPath);
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Ignore cleanup failure for transient temp file.
        }
    }
}
