using System.IO;
using System.Security.Cryptography;
using System.Text;
using Harbor.Core.Crypto;
using Harbor.Core.Domain;
using Harbor.Core.Security;
using Harbor.Core.Services;
using Harbor.Core.Storage;
using Microsoft.Data.Sqlite;
using Xunit;

namespace Harbor.Core.Tests;

public sealed class SecurityAdversarialTests : IDisposable
{
    private readonly string _tempRoot;
    private static readonly Argon2Parameters FastTestKdf = new(2048, 1, 1);

    public SecurityAdversarialTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"harbor-pentest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Theory]
    [InlineData("..\\secret.txt")]
    [InlineData("../../etc/passwd")]
    [InlineData("nested/../../escape.db")]
    [InlineData("file.txt:hiddenstream")]
    [InlineData("CON.txt")]
    [InlineData("NUL")]
    [InlineData("COM1")]
    [InlineData("bad\0name.png")]
    [InlineData("")]
    public void PathGuard_BlocksTraversalAdsReservedAndControlChars(string attackPath)
    {
        Assert.Throws<UnauthorizedAccessException>(() =>
            PathGuard.EnsureContainedPath(_tempRoot, attackPath));
    }

    [Fact]
    public void PathGuard_BlocksAbsoluteEscapeOutsideRoot()
    {
        string outside = Path.Combine(Path.GetTempPath(), "outside.txt");
        Assert.Throws<UnauthorizedAccessException>(() =>
            PathGuard.EnsureContainedPath(_tempRoot, outside));
    }

    [Fact]
    public void MagicByteValidator_BlocksSpoofedExecutablesSvgAndHtml()
    {
        byte[] peExe = [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00];
        byte[] svg = Encoding.UTF8.GetBytes("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>");
        byte[] html = Encoding.UTF8.GetBytes("<!doctype html><script>alert(1)</script>");
        byte[] fakeJpg = Encoding.UTF8.GetBytes("not a jpeg at all");

        Assert.Throws<InvalidDataException>(() => MagicByteValidator.ValidateAttachment(peExe, "photo.jpg"));
        Assert.Throws<InvalidDataException>(() => MagicByteValidator.ValidateAttachment(svg, "icon.png"));
        Assert.Throws<InvalidDataException>(() => MagicByteValidator.ValidateAttachment(svg, "vector.svg"));
        Assert.Throws<InvalidDataException>(() => MagicByteValidator.ValidateAttachment(html, "doc.pdf"));
        Assert.Throws<InvalidDataException>(() => MagicByteValidator.ValidateImage(fakeJpg, "id.jpg"));
    }

    [Fact]
    public void RawDiskFile_ContainsZeroPlaintextSecretsOrFileNames()
    {
        const string sentinelTitle = "ULTRA_SECRET_PASSPORT_TITLE_99481";
        const string sentinelSecret = "ZZQ-PRIVATE-KEY-8812-NEVER-DISK";
        const string sentinelNote = "PRIVATE_DOCTOR_NOTE_77291";
        const string sentinelFileName = "my-secret-id-scan-771.png";

        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);

        VaultRecordView saved = vault.SaveRecord(new VaultRecord
        {
            Id = string.Empty,
            Category = VaultCategory.Identity,
            Title = sentinelTitle,
            Notes = sentinelNote,
            Fields =
            [
                new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Key", Value = sentinelSecret, IsSecret = true, FieldType = FieldType.Secret }
            ],
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });

        // Valid minimal PNG bytes
        byte[] png = CreateTinyValidPng();
        vault.AddAttachment(saved.Record.Id, sentinelFileName, png);
        vault.Lock();

        // Scan EVERY file on disk inside vault directory for plaintext leaks
        foreach (string file in Directory.GetFiles(_tempRoot, "*", SearchOption.AllDirectories))
        {
            string rawText = Encoding.UTF8.GetString(File.ReadAllBytes(file));
            Assert.DoesNotContain(sentinelTitle, rawText, StringComparison.Ordinal);
            Assert.DoesNotContain(sentinelSecret, rawText, StringComparison.Ordinal);
            Assert.DoesNotContain(sentinelNote, rawText, StringComparison.Ordinal);
            Assert.DoesNotContain(sentinelFileName, rawText, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void SqlInjectionPayloads_AreSafelyParameterizedAndEncrypted()
    {
        const string sqli = "'; DROP TABLE records; -- ' OR '1'='1";
        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);

        VaultRecordView saved = vault.SaveRecord(new VaultRecord
        {
            Id = string.Empty,
            Category = VaultCategory.Documents,
            Title = sqli,
            Subtitle = sqli,
            Notes = sqli,
            Tags = [sqli],
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });

        var list = vault.ListRecords();
        Assert.Single(list);
        Assert.Equal(sqli, list[0].Record.Title);
        Assert.Throws<ArgumentException>(() => vault.DeleteRecord(sqli));
        Assert.Equal(saved.Record.Id, vault.ListRecords()[0].Record.Id);
    }

    [Fact]
    public void CiphertextRowSwapAttack_IsRejectedByAesGcmAad()
    {
        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);

        var r1 = vault.SaveRecord(new VaultRecord
        {
            Id = string.Empty,
            Title = "Record Alpha",
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });
        var r2 = vault.SaveRecord(new VaultRecord
        {
            Id = string.Empty,
            Title = "Record Beta",
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });

        // Simulate attacker with direct DB write swapping ciphertext/nonce/tag from r1 into r2
        string dbPath = Path.Combine(_tempRoot, "vault.db");
        using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            conn.Open();
            using var readCmd = conn.CreateCommand();
            readCmd.CommandText = "SELECT nonce, ciphertext, tag FROM records WHERE id = @id;";
            readCmd.Parameters.AddWithValue("@id", r1.Record.Id);
            using var reader = readCmd.ExecuteReader();
            Assert.True(reader.Read());
            byte[] n = (byte[])reader.GetValue(0);
            byte[] c = (byte[])reader.GetValue(1);
            byte[] t = (byte[])reader.GetValue(2);
            reader.Close();

            using var updateCmd = conn.CreateCommand();
            updateCmd.CommandText = "UPDATE records SET nonce = @n, ciphertext = @c, tag = @t WHERE id = @id;";
            updateCmd.Parameters.AddWithValue("@n", n);
            updateCmd.Parameters.AddWithValue("@c", c);
            updateCmd.Parameters.AddWithValue("@t", t);
            updateCmd.Parameters.AddWithValue("@id", r2.Record.Id);
            updateCmd.ExecuteNonQuery();
        }

        IntegrityReport report = vault.VerifyIntegrity();
        Assert.False(report.IsValid);
        Assert.ThrowsAny<CryptographicException>(() => vault.ListRecords());
    }

    [Fact]
    public void AuditLogTampering_EvenWithForgedSha256_IsCaughtByHmacChain()
    {
        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);
        vault.SaveRecord(new VaultRecord
        {
            Id = string.Empty,
            Title = "Audited Item",
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });

        Assert.True(vault.VerifyIntegrity().IsValid);

        // Attacker modifies encrypted audit payload AND tries forging a SHA-256 hash without knowing DEK
        string dbPath = Path.Combine(_tempRoot, "vault.db");
        using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            conn.Open();
            using var readCmd = conn.CreateCommand();
            readCmd.CommandText = "SELECT seq, prev_hash, payload_ciphertext FROM audit_log WHERE seq = 2;";
            using var reader = readCmd.ExecuteReader();
            Assert.True(reader.Read());
            long seq = reader.GetInt64(0);
            string prev = reader.GetString(1);
            byte[] cipher = (byte[])reader.GetValue(2);
            reader.Close();

            cipher[0] ^= 0x01;
            string fakeHash = CryptoPrimitives.ComputeSha256Hex(Encoding.UTF8.GetBytes($"{seq}|forged|{prev}"));

            using var upd = conn.CreateCommand();
            upd.CommandText = "UPDATE audit_log SET payload_ciphertext = @c, entry_hash = @h WHERE seq = 2;";
            upd.Parameters.AddWithValue("@c", cipher);
            upd.Parameters.AddWithValue("@h", fakeHash);
            upd.ExecuteNonQuery();
        }

        IntegrityReport report = vault.VerifyIntegrity();
        Assert.False(report.IsValid);
        Assert.Contains("tampered", report.FirstFailureReason ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ZeroMetadataStorage_AuditLogAttachmentsAndBlobsLeakNothingOnDisk()
    {
        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);

        VaultRecordView saved = vault.SaveRecord(new VaultRecord
        {
            Id = string.Empty,
            Category = VaultCategory.Medical,
            Title = "Zero Metadata Record",
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });

        byte[] png = CreateTinyValidPng();
        string rawPngSha256 = CryptoPrimitives.ComputeSha256Hex(png);
        vault.AddAttachment(saved.Record.Id, "private-scan.png", png);
        vault.RecordClipboardAudit("TopSecretFieldLabel");
        vault.Lock();

        string dbPath = Path.Combine(_tempRoot, "vault.db");
        using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            conn.Open();

            // Audit log plaintext columns must be completely sealed
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT utc_timestamp, event_type, summary, payload_ciphertext FROM audit_log;";
                using var r = cmd.ExecuteReader();
                int count = 0;
                while (r.Read())
                {
                    Assert.Equal("SEALED", r.GetString(0));
                    Assert.Equal("SEALED", r.GetString(1));
                    Assert.Equal(string.Empty, r.GetString(2));
                    Assert.False(r.IsDBNull(3));
                    count++;
                }
                Assert.True(count >= 4);
            }

            // Attachments plaintext size_bytes and sha256_hex must be zeroed/empty
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT size_bytes, sha256_hex FROM attachments;";
                using var r = cmd.ExecuteReader();
                Assert.True(r.Read());
                Assert.Equal(0L, r.GetInt64(0));
                Assert.Equal(string.Empty, r.GetString(1));
            }

            // Records plaintext updated_utc must be empty
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT updated_utc FROM records;";
                using var r = cmd.ExecuteReader();
                Assert.True(r.Read());
                Assert.Equal(string.Empty, r.GetString(0));
            }
        }

        // Raw vault.db bytes must NOT contain sensitive event labels, categories, or raw PNG SHA-256
        string rawDb = Encoding.UTF8.GetString(File.ReadAllBytes(dbPath));
        Assert.DoesNotContain("VAULT_CREATED", rawDb, StringComparison.Ordinal);
        Assert.DoesNotContain("ATTACHMENT_ADDED", rawDb, StringComparison.Ordinal);
        Assert.DoesNotContain("Medical", rawDb, StringComparison.Ordinal);
        Assert.DoesNotContain("TopSecretFieldLabel", rawDb, StringComparison.Ordinal);
        Assert.DoesNotContain(rawPngSha256, rawDb, StringComparison.OrdinalIgnoreCase);

        // Blob must use HB02 header and be padded to an exact multiple of 64 KiB (plus 36-byte header)
        string blobFile = Directory.GetFiles(Path.Combine(_tempRoot, "blobs"), "*.hblob").Single();
        byte[] blobBytes = File.ReadAllBytes(blobFile);
        Assert.Equal(BlobStore.BlobMagicVersionV2, BitConverter.ToInt32(blobBytes, 0));
        int payloadSize = blobBytes.Length - 36; // 4 magic + 12 nonce + 16 tag + 4 cipherLen
        Assert.True(payloadSize > 0 && payloadSize % BlobStore.PaddingBucketBytes == 0);
    }

    [Fact]
    public void SecurityStateTampering_TriggersProtectiveLockout()
    {
        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);
        vault.Lock();

        for (int i = 0; i < 4; i++)
        {
            Assert.Throws<UnauthorizedAccessException>(() => vault.Unlock("wrong-password"));
        }

        Assert.Throws<VaultLockoutException>(() => vault.Unlock("wrong-password"));

        // Attacker resets failed_attempts and lockout_until_utc directly in SQLite
        string dbPath = Path.Combine(_tempRoot, "vault.db");
        using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE security_state SET failed_attempts = 0, lockout_until_utc = NULL WHERE id = 1;";
            cmd.ExecuteNonQuery();
        }

        Assert.True(vault.GetStatus().LockoutRemainingSeconds >= 300);
        Assert.Throws<VaultLockoutException>(() => vault.Unlock("Strong!Test#Vault2026"));
    }

    [Fact]
    public void LegacyV1Vault_AutoMigratesAndVacuumsPlaintextMetadataOnUnlock()
    {
        byte[] png = CreateTinyValidPng();
        string rawPngSha256 = CryptoPrimitives.ComputeSha256Hex(png);
        string dbPath = Path.Combine(_tempRoot, "vault.db");

        using (var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true))
        {
            vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);
            VaultRecordView rec = vault.SaveRecord(new VaultRecord
            {
                Id = string.Empty,
                Category = VaultCategory.Documents,
                Title = "Legacy Record",
                CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
                UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
            });
            vault.AddAttachment(rec.Record.Id, "legacy.png", png);
            vault.Lock();
        }

        // Simulate legacy v1 plaintext columns left in SQLite (audit summaries, sha256, size, updated_utc)
        using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            conn.Open();
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = """
                    UPDATE records SET updated_utc = '2026-12-31T17:38:23.0000000+00:00';
                    UPDATE attachments SET size_bytes = @sz, sha256_hex = @sha;
                    """;
                cmd.Parameters.AddWithValue("@sz", png.Length);
                cmd.Parameters.AddWithValue("@sha", rawPngSha256);
                cmd.ExecuteNonQuery();
            }
        }

        // Unlocking triggers automatic in-place migration + VACUUM
        using (var upgraded = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true))
        {
            upgraded.Unlock("Strong!Test#Vault2026");
            Assert.True(upgraded.VerifyIntegrity().IsValid);
            upgraded.Lock();
        }

        string rawDbAfter = Encoding.UTF8.GetString(File.ReadAllBytes(dbPath));
        Assert.DoesNotContain("2026-12-31T17:38:23.0000000+00:00", rawDbAfter, StringComparison.Ordinal);
        Assert.DoesNotContain(rawPngSha256, rawDbAfter, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LegacyV1Schema_WithoutStateMacOrAuditPayloadColumns_OpensCleanly()
    {
        string legacyDb = Path.Combine(_tempRoot, "vault.db");
        using (var conn = new SqliteConnection($"Data Source={legacyDb};Pooling=False"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE vault_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE records (id TEXT PRIMARY KEY, updated_utc TEXT NOT NULL, nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, tag BLOB NOT NULL);
                CREATE TABLE attachments (id TEXT PRIMARY KEY, record_id TEXT NOT NULL, size_bytes INTEGER NOT NULL, sha256_hex TEXT NOT NULL, meta_nonce BLOB NOT NULL, meta_ciphertext BLOB NOT NULL, meta_tag BLOB NOT NULL);
                CREATE TABLE audit_log (seq INTEGER PRIMARY KEY, utc_timestamp TEXT NOT NULL, event_type TEXT NOT NULL, summary TEXT NOT NULL, prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL, entry_hmac TEXT NOT NULL);
                CREATE TABLE security_state (id INTEGER PRIMARY KEY CHECK (id = 1), failed_attempts INTEGER NOT NULL, lockout_until_utc TEXT, total_failed INTEGER NOT NULL, pending_failed_json TEXT NOT NULL);
                INSERT INTO security_state (id, failed_attempts, lockout_until_utc, total_failed, pending_failed_json) VALUES (1, 0, NULL, 0, '[]');
                """;
            cmd.ExecuteNonQuery();
        }

        // Opening a genuine pre-patch v1 schema must migrate columns cleanly without crashing.
        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        VaultStatusDto st = vault.GetStatus();
        Assert.False(st.Exists);
        Assert.Equal(0, st.LockoutRemainingSeconds);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("about:blank")]
    [InlineData("https://harbor.app.local.evil.com/index.html")]
    [InlineData("http://harbor.app.local/index.html")]
    [InlineData("https://harbor.app.local:8443/index.html")]
    [InlineData("https://user@harbor.app.local/index.html")]
    [InlineData("file:///C:/Windows/win.ini")]
    [InlineData("javascript:alert(1)")]
    public void VirtualOriginGuard_BlocksUntrustedAndSpoofedOrigins(string? source)
    {
        Assert.False(VirtualOriginGuard.IsTrustedVirtualOrigin(source));
    }

    [Fact]
    public void VirtualOriginGuard_AllowsExactTrustedVirtualOrigin()
    {
        Assert.True(VirtualOriginGuard.IsTrustedVirtualOrigin("https://harbor.app.local/index.html"));
        Assert.True(VirtualOriginGuard.IsTrustedVirtualOrigin("https://harbor.app.local/assets/app.js"));
    }

    [Fact]
    public void BackupImport_SanitizesOversizedTagsFieldsAndNotes()
    {
        var oversizedFields = Enumerable.Range(0, 100)
            .Select(i => new RecordField { Id = Guid.NewGuid().ToString("D"), Label = new string('L', 200), Value = new string('V', 10000), IsSecret = true })
            .ToList();
        var oversizedTags = Enumerable.Range(0, 50).Select(i => $"tag-{i}-" + new string('T', 200)).ToList();

        var craftedRecord = new VaultRecord
        {
            Id = Guid.NewGuid().ToString("D"),
            Category = VaultCategory.Documents,
            Title = new string('A', 400),
            Subtitle = new string('S', 400),
            Tags = oversizedTags,
            Fields = oversizedFields,
            Notes = new string('N', 25000),
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        };

        var bundle = new HarborBackupBundle(1, DateTimeOffset.UtcNow.ToString("O"), [craftedRecord], []);
        byte[] encrypted = HarborBackupService.CreateEncryptedBackup(bundle, "Backup!Pass#2026", FastTestKdf, allowFastTestProfile: true);

        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);
        Assert.Equal(1, vault.ImportEncryptedBackup(encrypted, "Backup!Pass#2026"));

        VaultRecord imported = vault.ListRecords().Single().Record;
        Assert.Equal(160, imported.Title.Length);
        Assert.Equal(160, imported.Subtitle.Length);
        Assert.Equal(20, imported.Tags.Count);
        Assert.All(imported.Tags, t => Assert.True(t.Length <= 48));
        Assert.Equal(60, imported.Fields.Count);
        Assert.All(imported.Fields, f =>
        {
            Assert.True(f.Label.Length <= 80);
            Assert.True(f.Value.Length <= 8000);
        });
        Assert.Equal(16000, imported.Notes.Length);
    }

    [Fact]
    public void VaultLock_TruncatesWalFileCleanly()
    {
        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);
        vault.SaveRecord(new VaultRecord
        {
            Id = string.Empty,
            Title = "WAL Truncate Test",
            Notes = new string('X', 4000),
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });
        vault.Lock();

        string walPath = Path.Combine(_tempRoot, "vault.db-wal");
        long walLength = File.Exists(walPath) ? new FileInfo(walPath).Length : 0;
        Assert.Equal(0, walLength);
    }

    [Fact]
    public void PersistentLockout_SurvivesProcessRestartSimulation()
    {
        using (var v1 = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true))
        {
            v1.CreateVault("Strong!Test#Vault2026", seedSampleData: false);
            v1.Lock();

            for (int i = 0; i < 4; i++)
            {
                Assert.Throws<UnauthorizedAccessException>(() => v1.Unlock("wrong-password"));
            }

            Assert.Throws<VaultLockoutException>(() => v1.Unlock("wrong-password"));
        }

        // Brand-new VaultService instance pointing at the same SQLite DB simulates app restart
        using (var v2 = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true))
        {
            VaultStatusDto st = v2.GetStatus();
            Assert.True(st.LockoutRemainingSeconds > 0);
            Assert.Throws<VaultLockoutException>(() => v2.Unlock("Strong!Test#Vault2026"));
        }
    }

    [Fact]
    public void LockedVault_RejectsAllPrivilegedOperations()
    {
        using var vault = new VaultService(_tempRoot, FastTestKdf, allowFastTestProfile: true);
        vault.CreateVault("Strong!Test#Vault2026", seedSampleData: false);
        vault.Lock();

        Assert.Throws<VaultLockedException>(() => vault.ListRecords());
        Assert.Throws<VaultLockedException>(() => vault.GetAuditLog());
        Assert.Throws<VaultLockedException>(() => vault.VerifyIntegrity());
        Assert.Throws<VaultLockedException>(() => vault.ExportEncryptedBackup("Backup!Pass#2026"));
        Assert.Throws<VaultLockedException>(() => vault.SaveRecord(new VaultRecord
        {
            Id = string.Empty,
            Title = "Should fail",
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
            UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
        }));
    }

    [Fact]
    public void HarborBackup_RejectsTamperedWrongPasswordBadMagicAndOversizedHeader()
    {
        var bundle = new HarborBackupBundle(1, DateTimeOffset.UtcNow.ToString("O"), [], []);
        byte[] valid = HarborBackupService.CreateEncryptedBackup(bundle, "Backup!Pass#2026", FastTestKdf, allowFastTestProfile: true);

        Assert.ThrowsAny<CryptographicException>(() =>
            HarborBackupService.DecryptBackup(valid, "Wrong!Pass#2026", allowFastTestProfile: true));

        byte[] flipped = (byte[])valid.Clone();
        flipped[^1] ^= 0xFF;
        Assert.ThrowsAny<CryptographicException>(() =>
            HarborBackupService.DecryptBackup(flipped, "Backup!Pass#2026", allowFastTestProfile: true));

        byte[] badMagic = (byte[])valid.Clone();
        badMagic[0] = (byte)'X';
        Assert.Throws<InvalidDataException>(() =>
            HarborBackupService.DecryptBackup(badMagic, "Backup!Pass#2026", allowFastTestProfile: true));

        // Claim > 100 MB payload in header to test DoS guard before allocation
        byte[] giantHeader = new byte[84];
        Encoding.ASCII.GetBytes("HRBRBK01").CopyTo(giantHeader, 0);
        BitConverter.GetBytes(2048).CopyTo(giantHeader, 8);
        BitConverter.GetBytes(1).CopyTo(giantHeader, 12);
        BitConverter.GetBytes(1).CopyTo(giantHeader, 16);
        BitConverter.GetBytes(int.MaxValue).CopyTo(giantHeader, 80);
        Assert.Throws<InvalidDataException>(() =>
            HarborBackupService.DecryptBackup(giantHeader, "Backup!Pass#2026", allowFastTestProfile: true));
    }

    private static byte[] CreateTinyValidPng() =>
        Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==");

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup race
        }
    }
}
