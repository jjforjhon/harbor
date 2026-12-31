using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Harbor.Core.Crypto;
using Harbor.Core.Domain;
using Harbor.Core.Security;
using Microsoft.Data.Sqlite;

namespace Harbor.Core.Storage;

public sealed class EncryptedRecordRow
{
    public required string Id { get; init; }
    public required string UpdatedUtc { get; init; }
    public required byte[] Nonce { get; init; }
    public required byte[] Ciphertext { get; init; }
    public required byte[] Tag { get; init; }
}

public sealed class EncryptedAttachmentRow
{
    public required string Id { get; init; }
    public required string RecordId { get; init; }
    public required long SizeBytes { get; init; }
    public required string Sha256Hex { get; init; }
    public required byte[] MetaNonce { get; init; }
    public required byte[] MetaCiphertext { get; init; }
    public required byte[] MetaTag { get; init; }
}

public sealed class VaultRepository
{
    private const string SecMacKeyMeta = "sec_mac_key_dpapi";
    private const string SecMacEntropyMeta = "sec_mac_entropy";

    private readonly string _connectionString;
    public string DatabasePath { get; }

    public VaultRepository(string databasePath)
    {
        DatabasePath = Path.GetFullPath(databasePath);
        string? dir = Path.GetDirectoryName(DatabasePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
            PathGuard.ApplyOwnerOnlyDirectoryAcl(dir);
        }

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = false
        }.ToString();

        EnsureSchema();
    }

    private SqliteConnection OpenConnection()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using SqliteCommand pragma = conn.CreateCommand();
        pragma.CommandText = """
            PRAGMA journal_mode = WAL;
            PRAGMA secure_delete = ON;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            """;
        pragma.ExecuteNonQuery();
        return conn;
    }

    private void EnsureSchema()
    {
        using SqliteConnection conn = OpenConnection();
        using (SqliteCommand cmd = conn.CreateCommand())
        {
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS vault_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS records (
                    id TEXT PRIMARY KEY,
                    updated_utc TEXT NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    tag BLOB NOT NULL
                );

                CREATE TABLE IF NOT EXISTS attachments (
                    id TEXT PRIMARY KEY,
                    record_id TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256_hex TEXT NOT NULL,
                    meta_nonce BLOB NOT NULL,
                    meta_ciphertext BLOB NOT NULL,
                    meta_tag BLOB NOT NULL,
                    FOREIGN KEY (record_id) REFERENCES records(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY,
                    utc_timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    entry_hmac TEXT NOT NULL,
                    payload_nonce BLOB,
                    payload_ciphertext BLOB,
                    payload_tag BLOB
                );

            CREATE TABLE IF NOT EXISTS security_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                failed_attempts INTEGER NOT NULL,
                lockout_until_utc TEXT,
                total_failed INTEGER NOT NULL,
                pending_failed_json TEXT NOT NULL,
                state_mac TEXT NOT NULL DEFAULT ''
            );
            """;
            cmd.ExecuteNonQuery();
        }

        // Seamless in-place schema upgrade for v1 databases BEFORE inserting into newly added columns.
        EnsureColumnExists(conn, "audit_log", "payload_nonce");
        EnsureColumnExists(conn, "audit_log", "payload_ciphertext");
        EnsureColumnExists(conn, "audit_log", "payload_tag");
        EnsureColumnExists(conn, "security_state", "state_mac");

        using (SqliteCommand seedCmd = conn.CreateCommand())
        {
            seedCmd.CommandText = """
                INSERT OR IGNORE INTO security_state (id, failed_attempts, lockout_until_utc, total_failed, pending_failed_json, state_mac)
                VALUES (1, 0, NULL, 0, '[]', '');
                """;
            seedCmd.ExecuteNonQuery();
        }
    }

    private static void EnsureColumnExists(SqliteConnection conn, string tableName, string columnName)
    {
        // Compile-time literal SQL allowlist — eliminates any dynamic SQL string interpolation.
        (string pragmaSql, string alterSql) = (tableName, columnName) switch
        {
            ("audit_log", "payload_nonce") => ("PRAGMA table_info(audit_log);", "ALTER TABLE audit_log ADD COLUMN payload_nonce BLOB;"),
            ("audit_log", "payload_ciphertext") => ("PRAGMA table_info(audit_log);", "ALTER TABLE audit_log ADD COLUMN payload_ciphertext BLOB;"),
            ("audit_log", "payload_tag") => ("PRAGMA table_info(audit_log);", "ALTER TABLE audit_log ADD COLUMN payload_tag BLOB;"),
            ("security_state", "state_mac") => ("PRAGMA table_info(security_state);", "ALTER TABLE security_state ADD COLUMN state_mac TEXT NOT NULL DEFAULT '';"),
            _ => throw new ArgumentException($"Unsupported schema migration target: {tableName}.{columnName}")
        };

        var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (SqliteCommand pragma = conn.CreateCommand())
        {
            pragma.CommandText = pragmaSql;
            using SqliteDataReader reader = pragma.ExecuteReader();
            while (reader.Read())
            {
                cols.Add(reader.GetString(1));
            }
        }

        if (!cols.Contains(columnName))
        {
            using SqliteCommand alter = conn.CreateCommand();
            alter.CommandText = alterSql;
            alter.ExecuteNonQuery();
        }
    }

    public bool HasHeader()
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(1) FROM vault_meta WHERE key = @key;";
        cmd.Parameters.AddWithValue("@key", "header_json");
        return Convert.ToInt64(cmd.ExecuteScalar()) > 0;
    }

    public VaultHeader? GetHeader()
    {
        string? json = GetMetaValue("header_json");
        return json is null ? null : KeyEnvelope.Deserialize(json);
    }

    public void SaveHeader(VaultHeader header)
    {
        SetMetaValue("header_json", KeyEnvelope.Serialize(header));
    }

    public void SaveEncryptedSettings(string vaultId, ReadOnlySpan<byte> dek, VaultSettings settings)
    {
        byte[] key = KeyEnvelope.DeriveSettingsKey(dek, vaultId);
        byte[] plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(settings));
        try
        {
            CipherBlob blob = CryptoPrimitives.EncryptAesGcm(key, plaintext, KeyEnvelope.BuildSettingsAad(vaultId));
            string encoded = JsonSerializer.Serialize(new
            {
                n = Convert.ToBase64String(blob.Nonce),
                c = Convert.ToBase64String(blob.Ciphertext),
                t = Convert.ToBase64String(blob.Tag)
            });
            SetMetaValue("settings_enc", encoded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public VaultSettings LoadEncryptedSettings(string vaultId, ReadOnlySpan<byte> dek)
    {
        string? encoded = GetMetaValue("settings_enc");
        if (encoded is null)
        {
            return new VaultSettings();
        }

        using JsonDocument doc = JsonDocument.Parse(encoded);
        JsonElement root = doc.RootElement;
        byte[] nonce = Convert.FromBase64String(root.GetProperty("n").GetString() ?? string.Empty);
        byte[] ciphertext = Convert.FromBase64String(root.GetProperty("c").GetString() ?? string.Empty);
        byte[] tag = Convert.FromBase64String(root.GetProperty("t").GetString() ?? string.Empty);

        byte[] key = KeyEnvelope.DeriveSettingsKey(dek, vaultId);
        byte[]? plaintext = null;
        try
        {
            plaintext = CryptoPrimitives.DecryptAesGcm(key, nonce, ciphertext, tag, KeyEnvelope.BuildSettingsAad(vaultId));
            return JsonSerializer.Deserialize<VaultSettings>(plaintext) ?? new VaultSettings();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private string? GetMetaValue(string key)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT value FROM vault_meta WHERE key = @key;";
        cmd.Parameters.AddWithValue("@key", key);
        object? val = cmd.ExecuteScalar();
        return val is string s ? s : null;
    }

    private void SetMetaValue(string key, string value)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO vault_meta (key, value) VALUES (@key, @value)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """;
        cmd.Parameters.AddWithValue("@key", key);
        cmd.Parameters.AddWithValue("@value", value);
        cmd.ExecuteNonQuery();
    }

    public int GetRecordCount()
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(1) FROM records;";
        return Convert.ToInt32(cmd.ExecuteScalar());
    }

    public void UpsertRecord(EncryptedRecordRow row)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        // Zero-metadata storage: never persist plaintext updated_utc in SQLite; sort in memory after decryption.
        cmd.CommandText = """
            INSERT INTO records (id, updated_utc, nonce, ciphertext, tag)
            VALUES (@id, '', @nonce, @ciphertext, @tag)
            ON CONFLICT(id) DO UPDATE SET
                updated_utc = '',
                nonce = excluded.nonce,
                ciphertext = excluded.ciphertext,
                tag = excluded.tag;
            """;
        cmd.Parameters.AddWithValue("@id", row.Id);
        cmd.Parameters.AddWithValue("@nonce", row.Nonce);
        cmd.Parameters.AddWithValue("@ciphertext", row.Ciphertext);
        cmd.Parameters.AddWithValue("@tag", row.Tag);
        cmd.ExecuteNonQuery();
    }

    public int ScrubLegacyRecordTimestamps()
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE records SET updated_utc = '' WHERE updated_utc != '';";
        return cmd.ExecuteNonQuery();
    }

    public EncryptedRecordRow? GetRecordRow(string id)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, updated_utc, nonce, ciphertext, tag FROM records WHERE id = @id;";
        cmd.Parameters.AddWithValue("@id", id);
        using SqliteDataReader reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new EncryptedRecordRow
        {
            Id = reader.GetString(0),
            UpdatedUtc = reader.GetString(1),
            Nonce = (byte[])reader.GetValue(2),
            Ciphertext = (byte[])reader.GetValue(3),
            Tag = (byte[])reader.GetValue(4)
        };
    }

    public IReadOnlyList<EncryptedRecordRow> GetAllRecordRows()
    {
        var results = new List<EncryptedRecordRow>();
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, updated_utc, nonce, ciphertext, tag FROM records;";
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new EncryptedRecordRow
            {
                Id = reader.GetString(0),
                UpdatedUtc = reader.GetString(1),
                Nonce = (byte[])reader.GetValue(2),
                Ciphertext = (byte[])reader.GetValue(3),
                Tag = (byte[])reader.GetValue(4)
            });
        }

        return results;
    }

    public bool DeleteRecord(string id)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM records WHERE id = @id;";
        cmd.Parameters.AddWithValue("@id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    public void InsertAttachment(EncryptedAttachmentRow row)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        // Zero-metadata storage: exact size_bytes and plaintext sha256_hex live strictly inside meta_ciphertext.
        cmd.CommandText = """
            INSERT INTO attachments (id, record_id, size_bytes, sha256_hex, meta_nonce, meta_ciphertext, meta_tag)
            VALUES (@id, @record_id, 0, '', @meta_nonce, @meta_ciphertext, @meta_tag);
            """;
        cmd.Parameters.AddWithValue("@id", row.Id);
        cmd.Parameters.AddWithValue("@record_id", row.RecordId);
        cmd.Parameters.AddWithValue("@meta_nonce", row.MetaNonce);
        cmd.Parameters.AddWithValue("@meta_ciphertext", row.MetaCiphertext);
        cmd.Parameters.AddWithValue("@meta_tag", row.MetaTag);
        cmd.ExecuteNonQuery();
    }

    public void ScrubLegacyAttachmentColumns(string id)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE attachments SET size_bytes = 0, sha256_hex = '' WHERE id = @id;";
        cmd.Parameters.AddWithValue("@id", id);
        cmd.ExecuteNonQuery();
    }

    public EncryptedAttachmentRow? GetAttachmentRow(string id)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, record_id, size_bytes, sha256_hex, meta_nonce, meta_ciphertext, meta_tag
            FROM attachments WHERE id = @id;
            """;
        cmd.Parameters.AddWithValue("@id", id);
        using SqliteDataReader reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return ReadAttachmentRow(reader);
    }

    public IReadOnlyList<EncryptedAttachmentRow> GetAttachmentsForRecord(string recordId)
    {
        var results = new List<EncryptedAttachmentRow>();
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, record_id, size_bytes, sha256_hex, meta_nonce, meta_ciphertext, meta_tag
            FROM attachments WHERE record_id = @record_id ORDER BY id ASC;
            """;
        cmd.Parameters.AddWithValue("@record_id", recordId);
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadAttachmentRow(reader));
        }

        return results;
    }

    public IReadOnlyList<EncryptedAttachmentRow> GetAllAttachments()
    {
        var results = new List<EncryptedAttachmentRow>();
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, record_id, size_bytes, sha256_hex, meta_nonce, meta_ciphertext, meta_tag
            FROM attachments ORDER BY id ASC;
            """;
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(ReadAttachmentRow(reader));
        }

        return results;
    }

    public bool DeleteAttachment(string id)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM attachments WHERE id = @id;";
        cmd.Parameters.AddWithValue("@id", id);
        return cmd.ExecuteNonQuery() > 0;
    }

    private static EncryptedAttachmentRow ReadAttachmentRow(SqliteDataReader reader) =>
        new()
        {
            Id = reader.GetString(0),
            RecordId = reader.GetString(1),
            SizeBytes = reader.GetInt64(2),
            Sha256Hex = reader.GetString(3),
            MetaNonce = (byte[])reader.GetValue(4),
            MetaCiphertext = (byte[])reader.GetValue(5),
            MetaTag = (byte[])reader.GetValue(6)
        };

    public (long LastSeq, string LastHash) GetAuditTip()
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1;";
        using SqliteDataReader reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return (0, AuditChainService.GenesisHash);
        }

        return (reader.GetInt64(0), reader.GetString(1));
    }

    public void AppendEncryptedAuditRow(StoredAuditRow row)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO audit_log (seq, utc_timestamp, event_type, summary, prev_hash, entry_hash, entry_hmac, payload_nonce, payload_ciphertext, payload_tag)
            VALUES (@seq, @utc, @event_type, @summary, @prev_hash, @entry_hash, @entry_hmac, @pn, @pc, @pt);
            """;
        cmd.Parameters.AddWithValue("@seq", row.Seq);
        cmd.Parameters.AddWithValue("@utc", row.LegacyUtcTimestamp);
        cmd.Parameters.AddWithValue("@event_type", row.LegacyEventType);
        cmd.Parameters.AddWithValue("@summary", row.LegacySummary);
        cmd.Parameters.AddWithValue("@prev_hash", row.PrevHash);
        cmd.Parameters.AddWithValue("@entry_hash", row.EntryHash);
        cmd.Parameters.AddWithValue("@entry_hmac", row.EntryHmac);
        cmd.Parameters.AddWithValue("@pn", (object?)row.PayloadNonce ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@pc", (object?)row.PayloadCiphertext ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@pt", (object?)row.PayloadTag ?? DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    public void UpdateAuditRowEncrypted(StoredAuditRow row)
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE audit_log
            SET utc_timestamp = @utc,
                event_type = @event_type,
                summary = @summary,
                payload_nonce = @pn,
                payload_ciphertext = @pc,
                payload_tag = @pt
            WHERE seq = @seq;
            """;
        cmd.Parameters.AddWithValue("@seq", row.Seq);
        cmd.Parameters.AddWithValue("@utc", AuditChainService.SealedPlaceholder);
        cmd.Parameters.AddWithValue("@event_type", AuditChainService.SealedPlaceholder);
        cmd.Parameters.AddWithValue("@summary", string.Empty);
        cmd.Parameters.AddWithValue("@pn", (object?)row.PayloadNonce ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@pc", (object?)row.PayloadCiphertext ?? DBNull.Value);
        cmd.Parameters.AddWithValue("@pt", (object?)row.PayloadTag ?? DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    public IReadOnlyList<StoredAuditRow> GetAllStoredAuditRows(bool descending = false)
    {
        var results = new List<StoredAuditRow>();
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = descending
            ? "SELECT seq, utc_timestamp, event_type, summary, prev_hash, entry_hash, entry_hmac, payload_nonce, payload_ciphertext, payload_tag FROM audit_log ORDER BY seq DESC;"
            : "SELECT seq, utc_timestamp, event_type, summary, prev_hash, entry_hash, entry_hmac, payload_nonce, payload_ciphertext, payload_tag FROM audit_log ORDER BY seq ASC;";
        using SqliteDataReader reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            results.Add(new StoredAuditRow(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                reader.GetString(6),
                reader.IsDBNull(7) ? null : (byte[])reader.GetValue(7),
                reader.IsDBNull(8) ? null : (byte[])reader.GetValue(8),
                reader.IsDBNull(9) ? null : (byte[])reader.GetValue(9)));
        }

        return results;
    }

    public void EnsureSecurityMacKey()
    {
        if (GetMetaValue(SecMacKeyMeta) is not null && GetMetaValue(SecMacEntropyMeta) is not null)
        {
            return;
        }

        byte[] macKey = CryptoPrimitives.GenerateRandomBytes(32);
        byte[] entropy = CryptoPrimitives.GenerateRandomBytes(32);
        try
        {
            byte[] protectedKey = DpapiProtector.ProtectForCurrentUser(macKey, entropy);
            SetMetaValue(SecMacKeyMeta, Convert.ToBase64String(protectedKey));
            SetMetaValue(SecMacEntropyMeta, Convert.ToBase64String(entropy));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(macKey);
        }
    }

    private byte[]? TryLoadSecurityMacKey()
    {
        string? protectedB64 = GetMetaValue(SecMacKeyMeta);
        string? entropyB64 = GetMetaValue(SecMacEntropyMeta);
        if (string.IsNullOrEmpty(protectedB64) || string.IsNullOrEmpty(entropyB64))
        {
            return null;
        }

        try
        {
            return DpapiProtector.UnprotectForCurrentUser(
                Convert.FromBase64String(protectedB64),
                Convert.FromBase64String(entropyB64));
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            return null;
        }
    }

    public SecurityStateSnapshot GetSecurityState(out bool tampered)
    {
        tampered = false;
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT failed_attempts, lockout_until_utc, total_failed, pending_failed_json, state_mac
            FROM security_state WHERE id = 1;
            """;
        using SqliteDataReader reader = cmd.ExecuteReader();
        if (!reader.Read())
        {
            return new SecurityStateSnapshot(0, null, 0, []);
        }

        int failed = reader.GetInt32(0);
        string lockoutStr = reader.IsDBNull(1) ? string.Empty : reader.GetString(1);
        DateTimeOffset? lockout = string.IsNullOrEmpty(lockoutStr)
            ? null
            : DateTimeOffset.TryParse(lockoutStr, out DateTimeOffset parsed) ? parsed : null;
        long total = reader.GetInt64(2);
        string pendingJson = reader.GetString(3);
        string storedMac = reader.IsDBNull(4) ? string.Empty : reader.GetString(4);

        bool hasMacKey = GetMetaValue(SecMacKeyMeta) is not null;
        if (hasMacKey)
        {
            byte[]? macKey = TryLoadSecurityMacKey();
            if (macKey is null || string.IsNullOrEmpty(storedMac))
            {
                tampered = true;
            }
            else
            {
                try
                {
                    string expectedMac = ComputeSecurityStateMac(macKey, failed, lockoutStr, total, pendingJson);
                    if (!CryptoPrimitives.FixedTimeEqualsHex(storedMac, expectedMac))
                    {
                        tampered = true;
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(macKey);
                }
            }
        }

        List<string> pending;
        try
        {
            pending = JsonSerializer.Deserialize<List<string>>(pendingJson) ?? [];
        }
        catch (JsonException)
        {
            tampered = true;
            pending = [];
        }

        return new SecurityStateSnapshot(failed, lockout, total, pending);
    }

    public void SaveSecurityState(SecurityStateSnapshot snapshot)
    {
        EnsureSecurityMacKey();
        string lockoutStr = snapshot.LockoutUntilUtc?.ToString("O") ?? string.Empty;
        string pendingJson = JsonSerializer.Serialize(snapshot.PendingFailedTimestampsUtc);
        string stateMac = string.Empty;

        byte[]? macKey = TryLoadSecurityMacKey();
        if (macKey is not null)
        {
            try
            {
                stateMac = ComputeSecurityStateMac(macKey, snapshot.FailedAttempts, lockoutStr, snapshot.TotalFailedLifetime, pendingJson);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(macKey);
            }
        }

        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE security_state
            SET failed_attempts = @failed,
                lockout_until_utc = @lockout,
                total_failed = @total,
                pending_failed_json = @pending,
                state_mac = @mac
            WHERE id = 1;
            """;
        cmd.Parameters.AddWithValue("@failed", snapshot.FailedAttempts);
        cmd.Parameters.AddWithValue("@lockout", string.IsNullOrEmpty(lockoutStr) ? DBNull.Value : lockoutStr);
        cmd.Parameters.AddWithValue("@total", snapshot.TotalFailedLifetime);
        cmd.Parameters.AddWithValue("@pending", pendingJson);
        cmd.Parameters.AddWithValue("@mac", stateMac);
        cmd.ExecuteNonQuery();
    }

    private static string ComputeSecurityStateMac(
        ReadOnlySpan<byte> macKey,
        int failedAttempts,
        string lockoutIso,
        long totalFailed,
        string pendingJson)
    {
        string canonical = $"harbor:v1:secstate|{failedAttempts}|{lockoutIso}|{totalFailed}|{pendingJson}";
        return CryptoPrimitives.ComputeHmacSha256Hex(macKey, Encoding.UTF8.GetBytes(canonical));
    }

    public void CheckpointWalTruncate()
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA wal_checkpoint(TRUNCATE);";
        cmd.ExecuteNonQuery();
    }

    public void CompactAndPurgeFreePages()
    {
        using SqliteConnection conn = OpenConnection();
        using SqliteCommand cmd = conn.CreateCommand();
        cmd.CommandText = """
            PRAGMA wal_checkpoint(TRUNCATE);
            VACUUM;
            PRAGMA wal_checkpoint(TRUNCATE);
            """;
        cmd.ExecuteNonQuery();
    }
}
