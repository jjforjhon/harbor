using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Harbor.Core.Crypto;
using Harbor.Core.Domain;
using Harbor.Core.Redaction;
using Harbor.Core.Security;
using Harbor.Core.Storage;

namespace Harbor.Core.Services;

public sealed class VaultLockedException : UnauthorizedAccessException
{
    public VaultLockedException() : base("Vault is locked. Unlock before accessing data.") { }
}

public sealed class VaultLockoutException : UnauthorizedAccessException
{
    public int RemainingSeconds { get; }
    public VaultLockoutException(int remainingSeconds)
        : base($"Too many failed attempts. Try again in {remainingSeconds} seconds.")
    {
        RemainingSeconds = remainingSeconds;
    }
}

public sealed class VaultService : IDisposable
{
    private readonly object _gate = new();
    private readonly VaultRepository _repo;
    private readonly BlobStore _blobs;
    private readonly Argon2Parameters _kdfParams;
    private readonly bool _allowFastTestProfile;

    private byte[]? _dek;
    private string? _vaultId;
    private VaultSettings _settings = new();

    public string VaultDirectory { get; }
    public bool IsUnlocked { get { lock (_gate) return _dek is not null; } }

    public event Action? VaultLocked;

    public VaultService(
        string vaultDirectory,
        Argon2Parameters? kdfParams = null,
        bool allowFastTestProfile = false)
    {
        VaultDirectory = Path.GetFullPath(vaultDirectory);
        Directory.CreateDirectory(VaultDirectory);
        PathGuard.ApplyOwnerOnlyDirectoryAcl(VaultDirectory);

        _kdfParams = kdfParams ?? new Argon2Parameters();
        _allowFastTestProfile = allowFastTestProfile;
        CryptoPrimitives.ValidateArgon2Parameters(_kdfParams, _allowFastTestProfile);

        _repo = new VaultRepository(Path.Combine(VaultDirectory, "vault.db"));
        _blobs = new BlobStore(VaultDirectory);
    }

    public VaultStatusDto GetStatus()
    {
        lock (_gate)
        {
            VaultHeader? header = _repo.GetHeader();
            SecurityStateSnapshot sec = _repo.GetSecurityState(out bool secTampered);
            LockoutCheck lockout = RateLimiter.Evaluate(sec, DateTimeOffset.UtcNow);
            int effectiveLockout = secTampered ? Math.Max(lockout.RemainingSeconds, 300) : lockout.RemainingSeconds;

            return new VaultStatusDto(
                Exists: header is not null,
                IsUnlocked: _dek is not null,
                DpapiEnabled: header?.DpapiEnabled ?? false,
                LockoutRemainingSeconds: effectiveLockout,
                FailedAttempts: lockout.FailedAttempts,
                RecordCount: header is not null ? _repo.GetRecordCount() : 0,
                Settings: _settings);
        }
    }

    public VaultStatusDto CreateVault(string passphrase, bool seedSampleData = true)
    {
        lock (_gate)
        {
            if (_repo.HasHeader())
            {
                throw new InvalidOperationException("A vault already exists at this location.");
            }

            PassphraseAssessment assessment = CryptoPrimitives.EvaluatePassphraseStrength(passphrase);
            if (!assessment.MeetsMinimumPolicy)
            {
                throw new ArgumentException(assessment.Feedback.FirstOrDefault() ?? "Passphrase does not meet minimum strength policy.");
            }

            string vaultId = Guid.NewGuid().ToString("D");
            byte[] dek = CryptoPrimitives.GenerateRandomBytes(CryptoPrimitives.KeyLengthBytes);
            VaultHeader header = KeyEnvelope.WrapDekWithPassphrase(vaultId, dek, passphrase, _kdfParams, _allowFastTestProfile);

            _repo.SaveHeader(header);
            _dek = dek;
            _vaultId = vaultId;
            _settings = new VaultSettings();
            _repo.SaveEncryptedSettings(vaultId, dek, _settings);
            _repo.SaveSecurityState(new SecurityStateSnapshot(0, null, 0, []));

            AppendAuditInternal("VAULT_CREATED", $"Initialized encrypted vault (Argon2id {_kdfParams.MemorySizeKiB / 1024} MiB, AES-256-GCM).");

            if (seedSampleData)
            {
                SeedSamplesInternal();
            }

            return BuildUnlockedStatusInternal();
        }
    }

    public VaultStatusDto Unlock(string passphrase)
    {
        lock (_gate)
        {
            VaultHeader header = _repo.GetHeader()
                ?? throw new InvalidOperationException("No vault has been initialized yet.");

            DateTimeOffset now = DateTimeOffset.UtcNow;
            SecurityStateSnapshot sec = _repo.GetSecurityState(out bool secTampered);
            if (secTampered)
            {
                EnforceTamperLockoutInternal(sec, now);
            }

            LockoutCheck lockout = RateLimiter.Evaluate(sec, now);
            if (lockout.IsLockedOut)
            {
                throw new VaultLockoutException(lockout.RemainingSeconds);
            }

            byte[] dek;
            try
            {
                dek = KeyEnvelope.UnwrapDekWithPassphrase(header, passphrase, _allowFastTestProfile);
            }
            catch (CryptographicException)
            {
                SecurityStateSnapshot next = RateLimiter.RecordFailure(sec, now);
                _repo.SaveSecurityState(next);
                LockoutCheck newLockout = RateLimiter.Evaluate(next, now);
                if (newLockout.IsLockedOut)
                {
                    throw new VaultLockoutException(newLockout.RemainingSeconds);
                }

                throw new UnauthorizedAccessException("Incorrect master passphrase.");
            }

            FinishUnlockInternal(header, dek, sec, "VAULT_UNLOCKED", "Vault unlocked via master passphrase.");
            return BuildUnlockedStatusInternal();
        }
    }

    public VaultStatusDto UnlockWithDpapi()
    {
        lock (_gate)
        {
            VaultHeader header = _repo.GetHeader()
                ?? throw new InvalidOperationException("No vault has been initialized yet.");

            DateTimeOffset now = DateTimeOffset.UtcNow;
            SecurityStateSnapshot sec = _repo.GetSecurityState(out bool secTampered);
            if (secTampered)
            {
                EnforceTamperLockoutInternal(sec, now);
            }

            LockoutCheck lockout = RateLimiter.Evaluate(sec, now);
            if (lockout.IsLockedOut)
            {
                throw new VaultLockoutException(lockout.RemainingSeconds);
            }

            byte[] dek = KeyEnvelope.UnwrapDekWithDpapi(header);
            FinishUnlockInternal(header, dek, sec, "VAULT_UNLOCKED_DPAPI", "Vault unlocked via Windows DPAPI user-bound key.");
            return BuildUnlockedStatusInternal();
        }
    }

    private void EnforceTamperLockoutInternal(SecurityStateSnapshot current, DateTimeOffset now)
    {
        var pending = new List<string>(current.PendingFailedTimestampsUtc);
        if (pending.Count < 100)
        {
            pending.Add($"tamper:{now:O}");
        }

        var lockedState = new SecurityStateSnapshot(
            Math.Max(current.FailedAttempts, 9),
            now.AddSeconds(300),
            current.TotalFailedLifetime + 1,
            pending);
        _repo.SaveSecurityState(lockedState);
        throw new VaultLockoutException(300);
    }

    private void FinishUnlockInternal(VaultHeader header, byte[] dek, SecurityStateSnapshot previousSec, string eventType, string message)
    {
        ClearDekInternal();
        _dek = dek;
        _vaultId = header.VaultId;
        _settings = _repo.LoadEncryptedSettings(header.VaultId, dek);

        // Automatically upgrade any legacy v1 plaintext metadata/audit/blob rows and VACUUM free pages.
        MigrateLegacyMetadataInternal(header.VaultId, dek);

        if (previousSec.PendingFailedTimestampsUtc.Count > 0)
        {
            int count = previousSec.PendingFailedTimestampsUtc.Count;
            string latest = previousSec.PendingFailedTimestampsUtc[^1];
            AppendAuditInternal(
                "FAILED_UNLOCKS_OBSERVED",
                $"{count} failed unlock attempt(s) occurred while locked (latest: {latest}).");
        }

        _repo.SaveSecurityState(RateLimiter.RecordSuccess(previousSec));
        AppendAuditInternal(eventType, message);
    }

    private void MigrateLegacyMetadataInternal(string vaultId, byte[] dek)
    {
        bool migrated = false;

        // 1. Encrypt any legacy plaintext audit_log rows in place (clearing plaintext columns to SEALED).
        var auditRows = _repo.GetAllStoredAuditRows(descending: false);
        foreach (StoredAuditRow row in auditRows)
        {
            if (row.PayloadCiphertext is null)
            {
                AuditEntry plain = AuditChainService.DecryptRow(dek, vaultId, row);
                StoredAuditRow sealedRow = AuditChainService.SealEntry(dek, vaultId, plain);
                _repo.UpdateAuditRowEncrypted(sealedRow);
                migrated = true;
            }
        }

        // 2. Upgrade any legacy HB01 blobs to 64 KiB-padded HB02 and scrub plaintext size/sha256 columns.
        var attRows = _repo.GetAllAttachments();
        foreach (EncryptedAttachmentRow att in attRows)
        {
            bool needsBlobUpgrade = _blobs.IsLegacyV1Blob(att.Id);
            bool needsColumnScrub = att.SizeBytes != 0 || !string.IsNullOrEmpty(att.Sha256Hex);
            if (needsBlobUpgrade)
            {
                AttachmentMetadata meta = DecryptAttachmentMeta(vaultId, dek, att);
                byte[] plainBytes = _blobs.ReadDecryptedBlob(vaultId, dek, att.Id, meta.Sha256Hex);
                try
                {
                    _blobs.WriteEncryptedBlob(vaultId, dek, att.Id, plainBytes);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plainBytes);
                }
                migrated = true;
            }

            if (needsColumnScrub)
            {
                _repo.ScrubLegacyAttachmentColumns(att.Id);
                migrated = true;
            }
        }

        // 3. Scrub any legacy plaintext records.updated_utc timestamps.
        if (_repo.ScrubLegacyRecordTimestamps() > 0)
        {
            migrated = true;
        }

        // 4. Ensure DPAPI-protected MAC key exists for security_state.
        _repo.EnsureSecurityMacKey();

        // 5. Physically truncate WAL and VACUUM free pages so legacy plaintext bytes cannot linger on disk.
        if (migrated)
        {
            _repo.CompactAndPurgeFreePages();
            AppendAuditInternal("VAULT_PRIVACY_UPGRADED", "Migrated legacy metadata into AES-256-GCM storage, padded blobs to 64 KiB buckets, and vacuumed free pages.");
        }
    }

    public void Lock()
    {
        bool wasUnlocked;
        lock (_gate)
        {
            wasUnlocked = _dek is not null;
            if (wasUnlocked)
            {
                AppendAuditInternal("VAULT_LOCKED", "Vault locked and master key zeroed from memory.");
            }

            ClearDekInternal();
            try
            {
                _repo.CheckpointWalTruncate();
            }
            catch
            {
                // Best-effort WAL truncation on lock.
            }
        }

        if (wasUnlocked)
        {
            VaultLocked?.Invoke();
        }
    }

    private void ClearDekInternal()
    {
        if (_dek is not null)
        {
            CryptographicOperations.ZeroMemory(_dek);
            _dek = null;
        }

        _vaultId = null;
    }

    public void ChangePassphrase(string currentPassphrase, string newPassphrase)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            VaultHeader header = _repo.GetHeader() ?? throw new InvalidOperationException("Missing vault header.");

            // Verify current passphrase first
            byte[] verifyDek = KeyEnvelope.UnwrapDekWithPassphrase(header, currentPassphrase, _allowFastTestProfile);
            try
            {
                if (!CryptoPrimitives.FixedTimeEquals(verifyDek, dek))
                {
                    throw new UnauthorizedAccessException("Current passphrase verification failed.");
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(verifyDek);
            }

            PassphraseAssessment assessment = CryptoPrimitives.EvaluatePassphraseStrength(newPassphrase);
            if (!assessment.MeetsMinimumPolicy)
            {
                throw new ArgumentException(assessment.Feedback.FirstOrDefault() ?? "New passphrase does not meet strength policy.");
            }

            VaultHeader rewrapped = KeyEnvelope.WrapDekWithPassphrase(
                vaultId,
                dek,
                newPassphrase,
                _kdfParams,
                _allowFastTestProfile,
                existingCreatedUtc: header.CreatedUtc,
                preserveDpapi: header.DpapiEnabled,
                dpapiEntropyBase64: header.DpapiEntropyBase64,
                dpapiWrappedDekBase64: header.DpapiWrappedDekBase64);

            _repo.SaveHeader(rewrapped);
            AppendAuditInternal("PASSPHRASE_CHANGED", "Master passphrase rotated and vault key envelope re-wrapped.");
        }
    }

    public VaultStatusDto SetDpapiEnabled(bool enabled)
    {
        lock (_gate)
        {
            (_, byte[] dek) = RequireUnlockedInternal();
            VaultHeader header = _repo.GetHeader() ?? throw new InvalidOperationException("Missing vault header.");
            VaultHeader updated = enabled ? KeyEnvelope.EnableDpapi(header, dek) : KeyEnvelope.DisableDpapi(header);
            _repo.SaveHeader(updated);
            AppendAuditInternal(enabled ? "DPAPI_ENABLED" : "DPAPI_DISABLED",
                enabled ? "Windows DPAPI quick-unlock enabled for current user." : "Windows DPAPI quick-unlock disabled.");
            return BuildUnlockedStatusInternal();
        }
    }

    public VaultSettings UpdateSettings(VaultSettings updated)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            string theme = updated.Theme == "dark" ? "dark" : "light";
            int autoLock = updated.AutoLockMinutes is 0 or 1 or 5 or 15 or 30 ? updated.AutoLockMinutes : 5;
            int clipboardSec = updated.ClipboardClearSeconds is 10 or 20 or 30 or 60 ? updated.ClipboardClearSeconds : 20;

            _settings = new VaultSettings
            {
                Theme = theme,
                AutoLockMinutes = autoLock,
                ClipboardClearSeconds = clipboardSec,
                BlurOnFocusLoss = updated.BlurOnFocusLoss,
                BlockScreenCapture = updated.BlockScreenCapture
            };

            _repo.SaveEncryptedSettings(vaultId, dek, _settings);
            AppendAuditInternal("SETTINGS_UPDATED", $"Updated preferences (theme={theme}, autoLock={autoLock}m, clipboardClear={clipboardSec}s).");
            return _settings;
        }
    }

    public IReadOnlyList<VaultRecordView> ListRecords()
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            var rows = _repo.GetAllRecordRows();
            var result = new List<VaultRecordView>(rows.Count);
            foreach (var row in rows)
            {
                VaultRecord record = DecryptRecordRow(vaultId, dek, row);
                var attRows = _repo.GetAttachmentsForRecord(record.Id);
                var metas = attRows.Select(a => DecryptAttachmentMeta(vaultId, dek, a)).ToList();
                result.Add(new VaultRecordView(record, metas));
            }

            result.Sort((a, b) => string.Compare(b.Record.UpdatedUtc, a.Record.UpdatedUtc, StringComparison.Ordinal));
            return result;
        }
    }

    public VaultRecordView SaveRecord(VaultRecord input)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            string id = string.IsNullOrWhiteSpace(input.Id)
                ? Guid.NewGuid().ToString("D")
                : PathGuard.RequireValidUuid(input.Id, nameof(input.Id));

            string now = DateTimeOffset.UtcNow.ToString("O");
            EncryptedRecordRow? existingRow = _repo.GetRecordRow(id);
            string createdUtc = existingRow is not null
                ? DecryptRecordRow(vaultId, dek, existingRow).CreatedUtc
                : now;

            VaultRecord record = SanitizeRecord(input, id, createdUtc, now, _repo.GetAttachmentsForRecord(id).Select(a => a.Id).ToList());

            UpsertEncryptedRecord(vaultId, dek, record);
            AppendAuditInternal(existingRow is null ? "RECORD_CREATED" : "RECORD_UPDATED",
                $"{(existingRow is null ? "Created" : "Updated")} {record.Category} record ({record.Id[..8]}).");

            var metas = _repo.GetAttachmentsForRecord(id).Select(a => DecryptAttachmentMeta(vaultId, dek, a)).ToList();
            return new VaultRecordView(record, metas);
        }
    }

    private static VaultRecord SanitizeRecord(VaultRecord input, string id, string createdUtc, string now, List<string> attachmentIds)
    {
        string title = (input.Title ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(title))
        {
            throw new ArgumentException("Record title is required.");
        }

        if (title.Length > 160)
        {
            title = title[..160];
        }

        var sanitizedFields = (input.Fields ?? []).Take(60).Select(f =>
        {
            string label = (f.Label ?? "Field").Trim();
            string value = f.Value ?? string.Empty;
            return new RecordField
            {
                Id = PathGuard.IsValidUuid(f.Id) ? Guid.Parse(f.Id).ToString("D") : Guid.NewGuid().ToString("D"),
                Label = label.Length > 80 ? label[..80] : label,
                Value = value.Length > 8000 ? value[..8000] : value,
                IsSecret = f.IsSecret,
                FieldType = f.FieldType
            };
        }).ToList();

        string? normalizedExpiry = null;
        if (!string.IsNullOrWhiteSpace(input.ExpiryDate))
        {
            if (ExpiryRadarEngine.TryParseIsoDate(input.ExpiryDate, out DateOnly parsedDate))
            {
                normalizedExpiry = parsedDate.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            }
            else
            {
                throw new ArgumentException("Expiry date must be formatted as YYYY-MM-DD.");
            }
        }

        string subtitle = (input.Subtitle ?? string.Empty).Trim();
        string currency = string.IsNullOrWhiteSpace(input.Currency) ? "USD" : input.Currency.Trim().ToUpperInvariant();
        string notes = input.Notes ?? string.Empty;

        var tags = (input.Tags ?? [])
            .Select(t => (t ?? string.Empty).Trim())
            .Where(t => t.Length > 0)
            .Select(t => t.Length > 48 ? t[..48] : t)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(20)
            .ToList();

        return new VaultRecord
        {
            Id = id,
            Category = input.Category,
            Title = title,
            Subtitle = subtitle.Length > 160 ? subtitle[..160] : subtitle,
            Favorite = input.Favorite,
            Tags = tags,
            Fields = sanitizedFields,
            ExpiryDate = normalizedExpiry,
            RenewalCycle = input.RenewalCycle,
            RenewalAmount = input.RenewalAmount is >= 0 and <= 1_000_000m ? Math.Round(input.RenewalAmount.Value, 2) : null,
            Currency = currency.Length > 6 ? currency[..6] : currency,
            Notes = notes.Length > 16000 ? notes[..16000] : notes,
            AttachmentIds = attachmentIds,
            CreatedUtc = createdUtc,
            UpdatedUtc = now
        };
    }

    public bool DeleteRecord(string recordId)
    {
        lock (_gate)
        {
            RequireUnlockedInternal();
            string id = PathGuard.RequireValidUuid(recordId, nameof(recordId));
            var attachments = _repo.GetAttachmentsForRecord(id);
            foreach (var att in attachments)
            {
                _blobs.DeleteBlob(att.Id);
            }

            bool deleted = _repo.DeleteRecord(id);
            if (deleted)
            {
                AppendAuditInternal("RECORD_DELETED", $"Deleted record ({id[..8]}) and {attachments.Count} attachment blob(s).");
            }

            return deleted;
        }
    }

    public VaultRecordView MarkRenewed(string recordId)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            string id = PathGuard.RequireValidUuid(recordId, nameof(recordId));
            EncryptedRecordRow row = _repo.GetRecordRow(id) ?? throw new KeyNotFoundException("Record not found.");
            VaultRecord rec = DecryptRecordRow(vaultId, dek, row);
            string nextDate = ExpiryRadarEngine.AdvanceRenewalDate(rec.ExpiryDate ?? DateTime.Today.ToString("yyyy-MM-dd"), rec.RenewalCycle);
            VaultRecord updated = rec with
            {
                ExpiryDate = nextDate,
                UpdatedUtc = DateTimeOffset.UtcNow.ToString("O")
            };
            UpsertEncryptedRecord(vaultId, dek, updated);
            AppendAuditInternal("RECORD_RENEWED", $"Advanced renewal date for record ({id[..8]}) to {nextDate}.");
            var metas = _repo.GetAttachmentsForRecord(id).Select(a => DecryptAttachmentMeta(vaultId, dek, a)).ToList();
            return new VaultRecordView(updated, metas);
        }
    }

    public AttachmentMetadata AddAttachment(string recordId, string originalFileName, byte[] content)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            string recId = PathGuard.RequireValidUuid(recordId, nameof(recordId));
            EncryptedRecordRow row = _repo.GetRecordRow(recId) ?? throw new KeyNotFoundException("Target record not found.");

            ValidatedFileInfo validated = MagicByteValidator.ValidateAttachment(content, originalFileName);
            string safeName = PathGuard.SanitizeDisplayFileName(originalFileName);
            string attachmentId = Guid.NewGuid().ToString("D");

            string sha256Hex = _blobs.WriteEncryptedBlob(vaultId, dek, attachmentId, content);

            var meta = new AttachmentMetadata
            {
                Id = attachmentId,
                RecordId = recId,
                OriginalFileName = safeName,
                MimeType = validated.MimeType,
                Format = validated.DetectedFormat,
                IsImage = validated.IsImage,
                SizeBytes = content.Length,
                Sha256Hex = sha256Hex,
                CreatedUtc = DateTimeOffset.UtcNow.ToString("O")
            };

            InsertEncryptedAttachmentMeta(vaultId, dek, meta);

            // Sync AttachmentIds inside the encrypted record
            VaultRecord rec = DecryptRecordRow(vaultId, dek, row);
            if (!rec.AttachmentIds.Contains(attachmentId))
            {
                rec.AttachmentIds.Add(attachmentId);
                UpsertEncryptedRecord(vaultId, dek, rec with { UpdatedUtc = DateTimeOffset.UtcNow.ToString("O") });
            }

            AppendAuditInternal("ATTACHMENT_ADDED", $"Encrypted {validated.DetectedFormat} attachment ({content.Length} bytes) for record ({recId[..8]}).");
            return meta;
        }
    }

    public (AttachmentMetadata Meta, byte[] Bytes) GetAttachmentDecrypted(string attachmentId)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            string id = PathGuard.RequireValidUuid(attachmentId, nameof(attachmentId));
            EncryptedAttachmentRow row = _repo.GetAttachmentRow(id) ?? throw new KeyNotFoundException("Attachment not found.");
            AttachmentMetadata meta = DecryptAttachmentMeta(vaultId, dek, row);
            byte[] bytes = _blobs.ReadDecryptedBlob(vaultId, dek, id, meta.Sha256Hex);
            return (meta, bytes);
        }
    }

    public bool DeleteAttachment(string attachmentId)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            string id = PathGuard.RequireValidUuid(attachmentId, nameof(attachmentId));
            EncryptedAttachmentRow? row = _repo.GetAttachmentRow(id);
            if (row is null)
            {
                return false;
            }

            _blobs.DeleteBlob(id);
            bool deleted = _repo.DeleteAttachment(id);

            EncryptedRecordRow? recRow = _repo.GetRecordRow(row.RecordId);
            if (recRow is not null)
            {
                VaultRecord rec = DecryptRecordRow(vaultId, dek, recRow);
                rec.AttachmentIds.Remove(id);
                UpsertEncryptedRecord(vaultId, dek, rec with { UpdatedUtc = DateTimeOffset.UtcNow.ToString("O") });
            }

            AppendAuditInternal("ATTACHMENT_DELETED", $"Deleted encrypted attachment ({id[..8]}).");
            return deleted;
        }
    }

    public IReadOnlyList<AuditEntry> GetAuditLog(bool descending = true)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            var rows = _repo.GetAllStoredAuditRows(descending);
            return rows.Select(r => AuditChainService.DecryptRow(dek, vaultId, r)).ToList();
        }
    }

    public IntegrityReport VerifyIntegrity()
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            var storedRows = _repo.GetAllStoredAuditRows(descending: false);
            var auditEntries = new List<AuditEntry>(storedRows.Count);
            foreach (StoredAuditRow row in storedRows)
            {
                try
                {
                    auditEntries.Add(AuditChainService.DecryptRow(dek, vaultId, row));
                }
                catch (CryptographicException)
                {
                    return new IntegrityReport(false, auditEntries.Count, 0, $"Encrypted audit log payload tampered at entry #{row.Seq}.", DateTimeOffset.UtcNow.ToString("O"));
                }
            }

            var (chainValid, verifiedEntries, chainError) = AuditChainService.VerifyChain(dek, vaultId, auditEntries);
            if (!chainValid)
            {
                return new IntegrityReport(false, verifiedEntries, 0, chainError, DateTimeOffset.UtcNow.ToString("O"));
            }

            var records = _repo.GetAllRecordRows();
            foreach (var r in records)
            {
                try
                {
                    _ = DecryptRecordRow(vaultId, dek, r);
                }
                catch (CryptographicException)
                {
                    return new IntegrityReport(false, verifiedEntries, 0, $"Record decryption/AAD check failed for record ({r.Id[..8]}).", DateTimeOffset.UtcNow.ToString("O"));
                }
            }

            var attachments = _repo.GetAllAttachments();
            int verifiedBlobs = 0;
            foreach (var a in attachments)
            {
                try
                {
                    AttachmentMetadata meta = DecryptAttachmentMeta(vaultId, dek, a);
                    byte[] data = _blobs.ReadDecryptedBlob(vaultId, dek, a.Id, meta.Sha256Hex);
                    CryptographicOperations.ZeroMemory(data);
                    verifiedBlobs++;
                }
                catch (Exception ex) when (ex is CryptographicException or FileNotFoundException)
                {
                    return new IntegrityReport(false, verifiedEntries, verifiedBlobs, $"Attachment integrity check failed ({a.Id[..8]}): {ex.Message}", DateTimeOffset.UtcNow.ToString("O"));
                }
            }

            return new IntegrityReport(true, verifiedEntries, verifiedBlobs, null, DateTimeOffset.UtcNow.ToString("O"));
        }
    }

    public byte[] ExportEncryptedBackup(string backupPassword)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            var records = _repo.GetAllRecordRows().Select(r => DecryptRecordRow(vaultId, dek, r)).ToList();
            var attachmentEntries = new List<BackupAttachmentEntry>();
            foreach (var row in _repo.GetAllAttachments())
            {
                AttachmentMetadata meta = DecryptAttachmentMeta(vaultId, dek, row);
                byte[] bytes = _blobs.ReadDecryptedBlob(vaultId, dek, row.Id, meta.Sha256Hex);
                attachmentEntries.Add(new BackupAttachmentEntry(meta, Convert.ToBase64String(bytes)));
                CryptographicOperations.ZeroMemory(bytes);
            }

            var bundle = new HarborBackupBundle(1, DateTimeOffset.UtcNow.ToString("O"), records, attachmentEntries);
            byte[] encrypted = HarborBackupService.CreateEncryptedBackup(bundle, backupPassword, _kdfParams, _allowFastTestProfile);
            AppendAuditInternal("BACKUP_EXPORTED", $"Exported AEAD backup ({records.Count} record(s), {attachmentEntries.Count} attachment(s)).");
            return encrypted;
        }
    }

    public int ImportEncryptedBackup(byte[] backupBytes, string backupPassword)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            // Decrypt and authenticate the ENTIRE backup before touching the live vault!
            HarborBackupBundle bundle = HarborBackupService.DecryptBackup(backupBytes, backupPassword, _allowFastTestProfile);

            int importedRecords = 0;
            string now = DateTimeOffset.UtcNow.ToString("O");
            foreach (VaultRecord rec in bundle.Records)
            {
                string id = PathGuard.IsValidUuid(rec.Id) ? Guid.Parse(rec.Id).ToString("D") : Guid.NewGuid().ToString("D");
                string created = string.IsNullOrWhiteSpace(rec.CreatedUtc) ? now : rec.CreatedUtc;
                string updated = string.IsNullOrWhiteSpace(rec.UpdatedUtc) ? now : rec.UpdatedUtc;
                VaultRecord sanitized = SanitizeRecord(rec, id, created, updated, rec.AttachmentIds ?? []);
                UpsertEncryptedRecord(vaultId, dek, sanitized);
                importedRecords++;
            }

            int importedAttachments = 0;
            foreach (BackupAttachmentEntry entry in bundle.Attachments)
            {
                string recId = PathGuard.RequireValidUuid(entry.Meta.RecordId);
                if (_repo.GetRecordRow(recId) is null)
                {
                    continue;
                }

                byte[] bytes = Convert.FromBase64String(entry.DataBase64);
                try
                {
                    MagicByteValidator.ValidateAttachment(bytes, entry.Meta.OriginalFileName);
                    string attId = PathGuard.IsValidUuid(entry.Meta.Id) ? Guid.Parse(entry.Meta.Id).ToString("D") : Guid.NewGuid().ToString("D");
                    if (_repo.GetAttachmentRow(attId) is not null)
                    {
                        continue;
                    }

                    string shaHex = _blobs.WriteEncryptedBlob(vaultId, dek, attId, bytes);
                    InsertEncryptedAttachmentMeta(vaultId, dek, entry.Meta with
                    {
                        Id = attId,
                        RecordId = recId,
                        OriginalFileName = PathGuard.SanitizeDisplayFileName(entry.Meta.OriginalFileName),
                        SizeBytes = bytes.Length,
                        Sha256Hex = shaHex
                    });
                    importedAttachments++;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(bytes);
                }
            }

            AppendAuditInternal("BACKUP_RESTORED", $"Restored {importedRecords} record(s) and {importedAttachments} attachment(s) from AEAD backup.");
            return importedRecords;
        }
    }

    public void RecordRedactionAudit(int boxesApplied, int metadataStripped, string destination)
    {
        lock (_gate)
        {
            RequireUnlockedInternal();
            string safeDest = destination == "vault" ? "encrypted vault" : "clean PNG export";
            AppendAuditInternal("IMAGE_REDACTED", $"Applied {boxesApplied} redaction region(s), stripped {metadataStripped} metadata block(s) -> {safeDest}.");
        }
    }

    public void RecordClipboardAudit(string label)
    {
        lock (_gate)
        {
            RequireUnlockedInternal();
            string safe = label.Length > 48 ? label[..48] : label;
            AppendAuditInternal("SECRET_COPIED", $"Copied field '{safe}' to privacy-excluded clipboard.");
        }
    }

    public string? GetRawSecretFieldValue(string recordId, string fieldId)
    {
        lock (_gate)
        {
            (string vaultId, byte[] dek) = RequireUnlockedInternal();
            string recId = PathGuard.RequireValidUuid(recordId, nameof(recordId));
            EncryptedRecordRow? row = _repo.GetRecordRow(recId);
            if (row is null)
            {
                return null;
            }

            VaultRecord rec = DecryptRecordRow(vaultId, dek, row);
            return rec.Fields.FirstOrDefault(f => string.Equals(f.Id, fieldId, StringComparison.OrdinalIgnoreCase))?.Value;
        }
    }

    private void SeedSamplesInternal()
    {
        (string vaultId, byte[] dek) = RequireUnlockedInternal();
        var samples = SampleDataFactory.CreateSampleRecords();
        foreach (VaultRecord rec in samples)
        {
            UpsertEncryptedRecord(vaultId, dek, rec);
        }

        // Attach synthetic receipt PNG with metadata to the Sample Passport record so Redact & Share works out of the box!
        VaultRecord passport = samples[1];
        byte[] samplePng = PixelRedactionEngine.GenerateSampleReceiptPngWithMetadata();
        string attId = Guid.NewGuid().ToString("D");
        string shaHex = _blobs.WriteEncryptedBlob(vaultId, dek, attId, samplePng);
        InsertEncryptedAttachmentMeta(vaultId, dek, new AttachmentMetadata
        {
            Id = attId,
            RecordId = passport.Id,
            OriginalFileName = "sample-verification-receipt.png",
            MimeType = "image/png",
            Format = "PNG",
            IsImage = true,
            SizeBytes = samplePng.Length,
            Sha256Hex = shaHex,
            CreatedUtc = DateTimeOffset.UtcNow.ToString("O")
        });

        passport.AttachmentIds.Add(attId);
        UpsertEncryptedRecord(vaultId, dek, passport);
        AppendAuditInternal("SAMPLES_SEEDED", $"Added {samples.Count} clearly labeled sample records and 1 demo receipt PNG.");
    }

    private (string VaultId, byte[] Dek) RequireUnlockedInternal()
    {
        if (_dek is null || _vaultId is null)
        {
            throw new VaultLockedException();
        }

        return (_vaultId, _dek);
    }

    private VaultStatusDto BuildUnlockedStatusInternal()
    {
        VaultHeader? header = _repo.GetHeader();
        return new VaultStatusDto(
            Exists: header is not null,
            IsUnlocked: _dek is not null,
            DpapiEnabled: header?.DpapiEnabled ?? false,
            LockoutRemainingSeconds: 0,
            FailedAttempts: 0,
            RecordCount: _repo.GetRecordCount(),
            Settings: _settings);
    }

    private void UpsertEncryptedRecord(string vaultId, ReadOnlySpan<byte> dek, VaultRecord record)
    {
        byte[] key = KeyEnvelope.DeriveRecordKey(dek, record.Id);
        byte[] plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(record));
        try
        {
            CipherBlob enc = CryptoPrimitives.EncryptAesGcm(key, plaintext, KeyEnvelope.BuildRecordAad(vaultId, record.Id));
            _repo.UpsertRecord(new EncryptedRecordRow
            {
                Id = record.Id,
                UpdatedUtc = record.UpdatedUtc,
                Nonce = enc.Nonce,
                Ciphertext = enc.Ciphertext,
                Tag = enc.Tag
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static VaultRecord DecryptRecordRow(string vaultId, ReadOnlySpan<byte> dek, EncryptedRecordRow row)
    {
        byte[] key = KeyEnvelope.DeriveRecordKey(dek, row.Id);
        byte[]? plaintext = null;
        try
        {
            plaintext = CryptoPrimitives.DecryptAesGcm(key, row.Nonce, row.Ciphertext, row.Tag, KeyEnvelope.BuildRecordAad(vaultId, row.Id));
            return JsonSerializer.Deserialize<VaultRecord>(plaintext)
                ?? throw new CryptographicException("Failed to deserialize decrypted vault record.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void InsertEncryptedAttachmentMeta(string vaultId, ReadOnlySpan<byte> dek, AttachmentMetadata meta)
    {
        byte[] key = KeyEnvelope.DeriveAttachmentMetaKey(dek, meta.Id);
        byte[] plaintext = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(meta));
        try
        {
            CipherBlob enc = CryptoPrimitives.EncryptAesGcm(key, plaintext, KeyEnvelope.BuildAttachmentMetaAad(vaultId, meta.Id));
            _repo.InsertAttachment(new EncryptedAttachmentRow
            {
                Id = meta.Id,
                RecordId = meta.RecordId,
                SizeBytes = meta.SizeBytes,
                Sha256Hex = meta.Sha256Hex,
                MetaNonce = enc.Nonce,
                MetaCiphertext = enc.Ciphertext,
                MetaTag = enc.Tag
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static AttachmentMetadata DecryptAttachmentMeta(string vaultId, ReadOnlySpan<byte> dek, EncryptedAttachmentRow row)
    {
        byte[] key = KeyEnvelope.DeriveAttachmentMetaKey(dek, row.Id);
        byte[]? plaintext = null;
        try
        {
            plaintext = CryptoPrimitives.DecryptAesGcm(key, row.MetaNonce, row.MetaCiphertext, row.MetaTag, KeyEnvelope.BuildAttachmentMetaAad(vaultId, row.Id));
            return JsonSerializer.Deserialize<AttachmentMetadata>(plaintext)
                ?? throw new CryptographicException("Failed to deserialize attachment metadata.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private void AppendAuditInternal(string eventType, string summary)
    {
        (string vaultId, byte[] dek) = RequireUnlockedInternal();
        var (lastSeq, lastHash) = _repo.GetAuditTip();
        AuditEntry entry = AuditChainService.CreateEntry(dek, vaultId, lastSeq + 1, lastHash, eventType, summary);
        StoredAuditRow sealedRow = AuditChainService.SealEntry(dek, vaultId, entry);
        _repo.AppendEncryptedAuditRow(sealedRow);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            ClearDekInternal();
        }
    }
}
