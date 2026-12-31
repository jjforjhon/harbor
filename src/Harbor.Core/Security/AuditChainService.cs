using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Harbor.Core.Crypto;

namespace Harbor.Core.Security;

public sealed record AuditEntry(
    long Seq,
    string UtcTimestamp,
    string EventType,
    string Summary,
    string PrevHash,
    string EntryHash,
    string EntryHmac);

public sealed record StoredAuditRow(
    long Seq,
    string LegacyUtcTimestamp,
    string LegacyEventType,
    string LegacySummary,
    string PrevHash,
    string EntryHash,
    string EntryHmac,
    byte[]? PayloadNonce,
    byte[]? PayloadCiphertext,
    byte[]? PayloadTag);

public sealed record IntegrityReport(
    bool IsValid,
    int VerifiedEntries,
    int VerifiedBlobs,
    string? FirstFailureReason,
    string CheckedUtc);

public static class AuditChainService
{
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    public const string SealedPlaceholder = "SEALED";

    private sealed record EncryptedAuditPayload(string U, string E, string S);

    public static AuditEntry CreateEntry(
        ReadOnlySpan<byte> dek,
        string vaultId,
        long nextSeq,
        string prevHash,
        string eventType,
        string summary,
        DateTimeOffset? timestampUtc = null)
    {
        string safeEventType = SanitizeField(eventType, 48).ToUpperInvariant();
        string safeSummary = SanitizeField(summary, 280);
        string utc = (timestampUtc ?? DateTimeOffset.UtcNow).ToString("O");
        string prev = string.IsNullOrEmpty(prevHash) ? GenesisHash : prevHash;

        string canonical = BuildCanonicalPayload(nextSeq, utc, safeEventType, safeSummary, prev);
        byte[] canonicalBytes = Encoding.UTF8.GetBytes(canonical);
        string entryHash = CryptoPrimitives.ComputeSha256Hex(canonicalBytes);

        byte[] hmacKey = KeyEnvelope.DeriveAuditHmacKey(dek, vaultId);
        try
        {
            byte[] macInput = Encoding.UTF8.GetBytes($"{canonical}|{entryHash}");
            string entryHmac = CryptoPrimitives.ComputeHmacSha256Hex(hmacKey, macInput);
            return new AuditEntry(nextSeq, utc, safeEventType, safeSummary, prev, entryHash, entryHmac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hmacKey);
        }
    }

    public static StoredAuditRow SealEntry(ReadOnlySpan<byte> dek, string vaultId, AuditEntry entry)
    {
        byte[] encKey = KeyEnvelope.DeriveAuditEncKey(dek, vaultId);
        byte[] aad = KeyEnvelope.BuildAuditPayloadAad(vaultId, entry.Seq);
        byte[] plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new EncryptedAuditPayload(entry.UtcTimestamp, entry.EventType, entry.Summary)));
        try
        {
            CipherBlob enc = CryptoPrimitives.EncryptAesGcm(encKey, plaintext, aad);
            return new StoredAuditRow(
                entry.Seq,
                SealedPlaceholder,
                SealedPlaceholder,
                string.Empty,
                entry.PrevHash,
                entry.EntryHash,
                entry.EntryHmac,
                enc.Nonce,
                enc.Ciphertext,
                enc.Tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static AuditEntry DecryptRow(ReadOnlySpan<byte> dek, string vaultId, StoredAuditRow row)
    {
        if (row.PayloadNonce is null || row.PayloadCiphertext is null || row.PayloadTag is null)
        {
            return new AuditEntry(
                row.Seq,
                row.LegacyUtcTimestamp,
                row.LegacyEventType,
                row.LegacySummary,
                row.PrevHash,
                row.EntryHash,
                row.EntryHmac);
        }

        byte[] encKey = KeyEnvelope.DeriveAuditEncKey(dek, vaultId);
        byte[] aad = KeyEnvelope.BuildAuditPayloadAad(vaultId, row.Seq);
        byte[]? plaintext = null;
        try
        {
            plaintext = CryptoPrimitives.DecryptAesGcm(encKey, row.PayloadNonce, row.PayloadCiphertext, row.PayloadTag, aad);
            EncryptedAuditPayload? payload = JsonSerializer.Deserialize<EncryptedAuditPayload>(plaintext);
            if (payload is null)
            {
                throw new CryptographicException($"Audit payload #{row.Seq} could not be parsed.");
            }

            return new AuditEntry(row.Seq, payload.U, payload.E, payload.S, row.PrevHash, row.EntryHash, row.EntryHmac);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encKey);
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static (bool IsValid, int VerifiedCount, string? FailureReason) VerifyChain(
        ReadOnlySpan<byte> dek,
        string vaultId,
        IReadOnlyList<AuditEntry> entries)
    {
        string expectedPrev = GenesisHash;
        long expectedSeq = 1;
        byte[] hmacKey = KeyEnvelope.DeriveAuditHmacKey(dek, vaultId);

        try
        {
            for (int i = 0; i < entries.Count; i++)
            {
                AuditEntry e = entries[i];
                if (e.Seq != expectedSeq)
                {
                    return (false, i, $"Sequence break at index {i}: expected #{expectedSeq}, found #{e.Seq}.");
                }

                if (!CryptoPrimitives.FixedTimeEqualsHex(e.PrevHash, expectedPrev))
                {
                    return (false, i, $"Hash chain mismatch at entry #{e.Seq}.");
                }

                string canonical = BuildCanonicalPayload(e.Seq, e.UtcTimestamp, e.EventType, e.Summary, e.PrevHash);
                string recomputedHash = CryptoPrimitives.ComputeSha256Hex(Encoding.UTF8.GetBytes(canonical));
                if (!CryptoPrimitives.FixedTimeEqualsHex(e.EntryHash, recomputedHash))
                {
                    return (false, i, $"SHA-256 content mismatch at entry #{e.Seq}.");
                }

                byte[] macInput = Encoding.UTF8.GetBytes($"{canonical}|{e.EntryHash}");
                string recomputedHmac = CryptoPrimitives.ComputeHmacSha256Hex(hmacKey, macInput);
                if (!CryptoPrimitives.FixedTimeEqualsHex(e.EntryHmac, recomputedHmac))
                {
                    return (false, i, $"HMAC signature verification failed at entry #{e.Seq} (unauthorized modification detected).");
                }

                expectedPrev = e.EntryHash;
                expectedSeq++;
            }

            return (true, entries.Count, null);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hmacKey);
        }
    }

    private static string BuildCanonicalPayload(long seq, string utc, string eventType, string summary, string prevHash) =>
        $"{seq}|{utc}|{eventType}|{summary}|{prevHash}";

    private static string SanitizeField(string input, int maxLength)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(input.Length, maxLength));
        foreach (char c in input)
        {
            if (sb.Length >= maxLength)
            {
                break;
            }

            if (c < 0x20 || c == '|')
            {
                sb.Append(' ');
            }
            else
            {
                sb.Append(c);
            }
        }

        return sb.ToString().Trim();
    }
}
