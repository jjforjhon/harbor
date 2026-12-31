using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using Harbor.Core.Crypto;
using Harbor.Core.Domain;
using Harbor.Core.Redaction;
using Harbor.Core.Security;
using Harbor.Core.Services;
using Harbor.Desktop.Native;
using Microsoft.Win32;

namespace Harbor.Desktop.Bridge;

public sealed class RpcDispatcher : IDisposable
{
    public const int MaxMessageBytes = 1_048_576; // 1 MB RPC cap (files go through native OS dialogs)

    private readonly VaultService _vault;
    private readonly SecureClipboardService _clipboard;
    private readonly Window _ownerWindow;
    private readonly Action<string> _applyTheme;
    private readonly Action<bool> _applyScreenCapture;
    private readonly object _redactorLock = new();

    private string? _sessionImageId;
    private byte[]? _sessionImageBytes;
    private string? _sessionImageFileName;
    private string? _sessionImageFormat;
    private ImageMetadataReport? _sessionMetadata;

    public RpcDispatcher(
        VaultService vault,
        SecureClipboardService clipboard,
        Window ownerWindow,
        Action<string> applyTheme,
        Action<bool> applyScreenCapture)
    {
        _vault = vault;
        _clipboard = clipboard;
        _ownerWindow = ownerWindow;
        _applyTheme = applyTheme;
        _applyScreenCapture = applyScreenCapture;

        _vault.VaultLocked += OnVaultLocked;
    }

    private void OnVaultLocked()
    {
        ClearRedactorSession();
        _clipboard.ClearNowIfMatching(force: false);
    }

    public async Task<RpcResponse> DispatchAsync(string rawJson)
    {
        if (string.IsNullOrEmpty(rawJson))
        {
            return new RpcResponse(string.Empty, false, Error: new RpcError("INVALID_REQUEST", "Empty message payload."));
        }

        if (Encoding.UTF8.GetByteCount(rawJson) > MaxMessageBytes)
        {
            return new RpcResponse(string.Empty, false, Error: new RpcError("PAYLOAD_TOO_LARGE", "Message exceeds 1 MB IPC limit."));
        }

        string id = string.Empty;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(rawJson, new JsonDocumentOptions { MaxDepth = 16 });
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return new RpcResponse(string.Empty, false, Error: new RpcError("INVALID_REQUEST", "Message must be a JSON object."));
            }

            id = root.TryGetProperty("id", out JsonElement idEl) && idEl.ValueKind == JsonValueKind.String
                ? idEl.GetString() ?? string.Empty
                : string.Empty;

            string action = root.TryGetProperty("action", out JsonElement actionEl) && actionEl.ValueKind == JsonValueKind.String
                ? actionEl.GetString() ?? string.Empty
                : string.Empty;

            JsonElement payload = root.TryGetProperty("payload", out JsonElement pEl) ? pEl.Clone() : default;

            if (string.IsNullOrEmpty(id) || id.Length > 64 || string.IsNullOrEmpty(action))
            {
                return new RpcResponse(id, false, Error: new RpcError("INVALID_REQUEST", "Missing request id or action."));
            }

            object? data = await ExecuteAllowlistedActionAsync(action, payload);
            return new RpcResponse(id, true, Data: data);
        }
        catch (VaultLockoutException ex)
        {
            return new RpcResponse(id, false, Error: new RpcError("LOCKED_OUT", ex.Message));
        }
        catch (VaultLockedException)
        {
            return new RpcResponse(id, false, Error: new RpcError("VAULT_LOCKED", "Vault is locked. Please unlock first."));
        }
        catch (UnauthorizedAccessException ex)
        {
            return new RpcResponse(id, false, Error: new RpcError("UNAUTHORIZED", SanitizeMessage(ex.Message)));
        }
        catch (ArgumentException ex)
        {
            return new RpcResponse(id, false, Error: new RpcError("VALIDATION_ERROR", SanitizeMessage(ex.Message)));
        }
        catch (InvalidDataException ex)
        {
            return new RpcResponse(id, false, Error: new RpcError("INVALID_DATA", SanitizeMessage(ex.Message)));
        }
        catch (CryptographicException)
        {
            return new RpcResponse(id, false, Error: new RpcError("CRYPTO_ERROR", "Authentication failed or data integrity check rejected this operation."));
        }
        catch (KeyNotFoundException ex)
        {
            return new RpcResponse(id, false, Error: new RpcError("NOT_FOUND", SanitizeMessage(ex.Message)));
        }
        catch (InvalidOperationException ex)
        {
            return new RpcResponse(id, false, Error: new RpcError("INVALID_OPERATION", SanitizeMessage(ex.Message)));
        }
        catch (JsonException)
        {
            return new RpcResponse(id, false, Error: new RpcError("BAD_JSON", "Malformed request payload."));
        }
        catch (Exception)
        {
            // Never expose internal stack traces, OS file paths, or exception internals to WebView.
            return new RpcResponse(id, false, Error: new RpcError("INTERNAL_ERROR", "The operation could not be completed safely."));
        }
    }

    private async Task<object?> ExecuteAllowlistedActionAsync(string action, JsonElement payload)
    {
        return action switch
        {
            "app.ping" => new { status = "ok", engine = ".NET 10", version = "1.0.0" },

            "app.setTheme" => HandleSetTheme(payload),

            "passphrase.evaluate" => CryptoPrimitives.EvaluatePassphraseStrength(GetString(payload, "passphrase")),

            "vault.status" => _vault.GetStatus(),

            "vault.create" => await Task.Run(() =>
            {
                string pass = GetString(payload, "passphrase");
                bool seed = !payload.TryGetProperty("seedSampleData", out JsonElement s) || s.GetBoolean();
                VaultStatusDto status = _vault.CreateVault(pass, seed);
                _ownerWindow.Dispatcher.Invoke(() =>
                {
                    _applyTheme(status.Settings.Theme);
                    _applyScreenCapture(status.Settings.BlockScreenCapture);
                });
                return status;
            }),

            "vault.unlock" => await Task.Run(() =>
            {
                string pass = GetString(payload, "passphrase");
                VaultStatusDto status = _vault.Unlock(pass);
                _ownerWindow.Dispatcher.Invoke(() =>
                {
                    _applyTheme(status.Settings.Theme);
                    _applyScreenCapture(status.Settings.BlockScreenCapture);
                });
                return status;
            }),

            "vault.unlockDpapi" => await Task.Run(() =>
            {
                VaultStatusDto status = _vault.UnlockWithDpapi();
                _ownerWindow.Dispatcher.Invoke(() =>
                {
                    _applyTheme(status.Settings.Theme);
                    _applyScreenCapture(status.Settings.BlockScreenCapture);
                });
                return status;
            }),

            "vault.lock" => LockAndReturn(),

            "vault.changePassphrase" => await Task.Run(() =>
            {
                string current = GetString(payload, "currentPassphrase");
                string next = GetString(payload, "newPassphrase");
                _vault.ChangePassphrase(current, next);
                return new { changed = true };
            }),

            "vault.setDpapi" => _vault.SetDpapiEnabled(GetBool(payload, "enabled")),

            "vault.updateSettings" => HandleUpdateSettings(payload),

            "records.list" => _vault.ListRecords(),

            "records.save" => _vault.SaveRecord(DeserializePayload<VaultRecord>(payload)),

            "records.delete" => new { deleted = _vault.DeleteRecord(GetString(payload, "recordId")) },

            "records.markRenewed" => _vault.MarkRenewed(GetString(payload, "recordId")),

            "records.copySecret" => HandleCopySecret(payload),

            "clipboard.clear" => ClearClipboardAndReturn(),

            "radar.summary" => ExpiryRadarEngine.BuildSummary(_vault.ListRecords().Select(v => v.Record).ToList()),

            "attachments.pickAndAdd" => HandlePickAndAddAttachment(payload),

            "attachments.getPreview" => HandleGetAttachmentPreview(payload),

            "attachments.export" => HandleExportAttachment(payload),

            "attachments.delete" => new { deleted = _vault.DeleteAttachment(GetString(payload, "attachmentId")) },

            "redactor.pickImage" => HandleRedactorPickImage(),

            "redactor.loadFromAttachment" => HandleRedactorLoadFromAttachment(payload),

            "redactor.loadSample" => HandleRedactorLoadSample(),

            "redactor.exportPng" => HandleRedactorExportPng(payload),

            "redactor.saveToVault" => HandleRedactorSaveToVault(payload),

            "security.getSummary" => BuildSecuritySummary(),

            "security.getAuditLog" => _vault.GetAuditLog(descending: true),

            "security.verifyIntegrity" => await Task.Run(() => _vault.VerifyIntegrity()),

            "backup.export" => await HandleExportBackupAsync(payload),

            "backup.import" => await HandleImportBackupAsync(payload),

            _ => throw new InvalidOperationException($"Unsupported action '{action}'.")
        };
    }

    private object HandleSetTheme(JsonElement payload)
    {
        string theme = GetString(payload, "theme") == "dark" ? "dark" : "light";
        _applyTheme(theme);
        return new { theme };
    }

    private object LockAndReturn()
    {
        _vault.Lock();
        return new { locked = true };
    }

    private object ClearClipboardAndReturn()
    {
        _clipboard.ClearNowIfMatching(force: true);
        return new { cleared = true };
    }

    private VaultSettings HandleUpdateSettings(JsonElement payload)
    {
        var updated = DeserializePayload<VaultSettings>(payload);
        VaultSettings saved = _vault.UpdateSettings(updated);
        _applyTheme(saved.Theme);
        _applyScreenCapture(saved.BlockScreenCapture);
        return saved;
    }

    private ClipboardStatus HandleCopySecret(JsonElement payload)
    {
        string recordId = GetString(payload, "recordId");
        string fieldId = GetString(payload, "fieldId");
        string label = payload.TryGetProperty("label", out JsonElement lEl) && lEl.ValueKind == JsonValueKind.String
            ? lEl.GetString() ?? "Secret"
            : "Secret";

        string? value = _vault.GetRawSecretFieldValue(recordId, fieldId)
            ?? throw new KeyNotFoundException("Field not found.");

        int clearSec = _vault.GetStatus().Settings.ClipboardClearSeconds;
        ClipboardStatus status = _clipboard.CopySecret(value, label, clearSec);
        _vault.RecordClipboardAudit(label);
        return status;
    }

    private object? HandlePickAndAddAttachment(JsonElement payload)
    {
        string recordId = GetString(payload, "recordId");
        var dialog = new OpenFileDialog
        {
            Title = "Attach Encrypted File to Record",
            Filter = "Supported Files (*.png;*.jpg;*.jpeg;*.bmp;*.webp;*.pdf)|*.png;*.jpg;*.jpeg;*.bmp;*.webp;*.pdf",
            Multiselect = false,
            CheckFileExists = true
        };

        if (dialog.ShowDialog(_ownerWindow) != true)
        {
            return null;
        }

        byte[] content = ReadFileWithSizeLimit(dialog.FileName, MagicByteValidator.MaxAttachmentBytes);
        try
        {
            AttachmentMetadata meta = _vault.AddAttachment(recordId, Path.GetFileName(dialog.FileName), content);
            return meta;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
        }
    }

    private object HandleGetAttachmentPreview(JsonElement payload)
    {
        string attachmentId = GetString(payload, "attachmentId");
        var (meta, bytes) = _vault.GetAttachmentDecrypted(attachmentId);
        if (!meta.IsImage)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new InvalidOperationException("Inline preview is only supported for raster images.");
        }

        try
        {
            string base64 = Convert.ToBase64String(bytes);
            return new { meta, mimeType = meta.MimeType, base64 };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private object HandleExportAttachment(JsonElement payload)
    {
        string attachmentId = GetString(payload, "attachmentId");
        var (meta, bytes) = _vault.GetAttachmentDecrypted(attachmentId);
        try
        {
            var dialog = new SaveFileDialog
            {
                Title = "Export Decrypted Attachment",
                FileName = PathGuard.SanitizeDisplayFileName(meta.OriginalFileName),
                Filter = $"{meta.Format} File (*{Path.GetExtension(meta.OriginalFileName)})|*{Path.GetExtension(meta.OriginalFileName)}",
                OverwritePrompt = true
            };

            if (dialog.ShowDialog(_ownerWindow) != true)
            {
                return new { exported = false };
            }

            File.WriteAllBytes(dialog.FileName, bytes);
            return new { exported = true, fileName = Path.GetFileName(dialog.FileName) };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private void RequireUnlockedForRedactor()
    {
        if (!_vault.IsUnlocked)
        {
            throw new VaultLockedException();
        }
    }

    private object? HandleRedactorPickImage()
    {
        RequireUnlockedForRedactor();
        var dialog = new OpenFileDialog
        {
            Title = "Open Image in Privacy Redactor",
            Filter = "Images (*.png;*.jpg;*.jpeg;*.bmp;*.webp)|*.png;*.jpg;*.jpeg;*.bmp;*.webp",
            Multiselect = false,
            CheckFileExists = true
        };

        if (dialog.ShowDialog(_ownerWindow) != true)
        {
            return null;
        }

        byte[] content = ReadFileWithSizeLimit(dialog.FileName, MagicByteValidator.MaxRedactorImageBytes);
        return LoadRedactorSessionInternal(content, Path.GetFileName(dialog.FileName));
    }

    private object HandleRedactorLoadFromAttachment(JsonElement payload)
    {
        string attachmentId = GetString(payload, "attachmentId");
        var (meta, bytes) = _vault.GetAttachmentDecrypted(attachmentId);
        if (!meta.IsImage)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new InvalidOperationException("Only image attachments can be opened in the Privacy Redactor.");
        }

        return LoadRedactorSessionInternal(bytes, meta.OriginalFileName);
    }

    private object HandleRedactorLoadSample()
    {
        RequireUnlockedForRedactor();
        byte[] samplePng = PixelRedactionEngine.GenerateSampleReceiptPngWithMetadata();
        return LoadRedactorSessionInternal(samplePng, "sample-verification-receipt.png");
    }

    private object LoadRedactorSessionInternal(byte[] bytes, string fileName)
    {
        ValidatedFileInfo validated = MagicByteValidator.ValidateImage(bytes, fileName);
        (int width, int height) = PixelRedactionEngine.GetDimensions(bytes, fileName);
        ImageMetadataReport metadata = ImageMetadataInspector.Inspect(bytes, validated.DetectedFormat);

        string sessionId = Guid.NewGuid().ToString("D");
        lock (_redactorLock)
        {
            ClearRedactorSessionLocked();
            _sessionImageId = sessionId;
            _sessionImageBytes = bytes;
            _sessionImageFileName = PathGuard.SanitizeDisplayFileName(fileName);
            _sessionImageFormat = validated.DetectedFormat;
            _sessionMetadata = metadata;
        }

        string base64 = Convert.ToBase64String(bytes);
        return new
        {
            sessionImageId = sessionId,
            fileName = PathGuard.SanitizeDisplayFileName(fileName),
            format = validated.DetectedFormat,
            width,
            height,
            sizeBytes = bytes.Length,
            mimeType = validated.MimeType,
            base64,
            metadata
        };
    }

    private object HandleRedactorExportPng(JsonElement payload)
    {
        RequireUnlockedForRedactor();
        RedactionResult result = ExecuteRedactionFromPayload(payload, out string baseName);
        try
        {
            string suggestedName = Path.GetFileNameWithoutExtension(baseName) + "-redacted.png";

            var dialog = new SaveFileDialog
            {
                Title = "Export Clean Redacted PNG",
                FileName = PathGuard.SanitizeDisplayFileName(suggestedName),
                Filter = "PNG Image (*.png)|*.png",
                DefaultExt = ".png",
                OverwritePrompt = true
            };

            if (dialog.ShowDialog(_ownerWindow) != true)
            {
                return new { exported = false };
            }

            File.WriteAllBytes(dialog.FileName, result.PngBytes);
            _vault.RecordRedactionAudit(result.BoxesApplied, result.MetadataChunksBefore, "export");

            return new
            {
                exported = true,
                fileName = Path.GetFileName(dialog.FileName),
                boxesApplied = result.BoxesApplied,
                metadataChunksBefore = result.MetadataChunksBefore,
                metadataChunksAfter = result.MetadataChunksAfter
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(result.PngBytes);
        }
    }

    private object HandleRedactorSaveToVault(JsonElement payload)
    {
        RequireUnlockedForRedactor();
        string recordId = GetString(payload, "recordId");
        RedactionResult result = ExecuteRedactionFromPayload(payload, out string baseName);
        try
        {
            string cleanName = Path.GetFileNameWithoutExtension(baseName) + "-redacted.png";
            AttachmentMetadata meta = _vault.AddAttachment(recordId, cleanName, result.PngBytes);
            _vault.RecordRedactionAudit(result.BoxesApplied, result.MetadataChunksBefore, "vault");
            return new
            {
                attachment = meta,
                boxesApplied = result.BoxesApplied,
                metadataChunksBefore = result.MetadataChunksBefore,
                metadataChunksAfter = result.MetadataChunksAfter
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(result.PngBytes);
        }
    }

    private RedactionResult ExecuteRedactionFromPayload(JsonElement payload, out string baseName)
    {
        string sessionId = GetString(payload, "sessionImageId");
        byte[] imageCopy;
        lock (_redactorLock)
        {
            if (_sessionImageBytes is null || !string.Equals(_sessionImageId, sessionId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("No active image loaded in Privacy Redactor.");
            }

            imageCopy = (byte[])_sessionImageBytes.Clone();
            baseName = _sessionImageFileName ?? "image.png";
        }

        try
        {
            var boxes = payload.TryGetProperty("boxes", out JsonElement bEl)
                ? JsonSerializer.Deserialize<List<RedactionBox>>(bEl.GetRawText(), RpcJson.SerializerOptions) ?? []
                : [];

            WatermarkOptions? watermark = payload.TryGetProperty("watermark", out JsonElement wEl) && wEl.ValueKind == JsonValueKind.Object
                ? JsonSerializer.Deserialize<WatermarkOptions>(wEl.GetRawText(), RpcJson.SerializerOptions)
                : null;

            return PixelRedactionEngine.ApplyRedactionsAndStripMetadata(imageCopy, baseName, boxes, watermark);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(imageCopy);
        }
    }

    private object BuildSecuritySummary()
    {
        VaultStatusDto status = _vault.GetStatus();
        IntegrityReport integrity = _vault.VerifyIntegrity();
        return new
        {
            kdf = "Argon2id (64 MiB · 3 passes · 2 lanes)",
            cipher = "AES-256-GCM AEAD + HKDF-SHA256",
            networkExposure = "Zero open ports · connect-src 'none'",
            clipboardDefense = "Win32 History & Cloud-Sync Excluded",
            screenShield = status.Settings.BlockScreenCapture ? "WDA_EXCLUDEFROMCAPTURE Active" : "Disabled by user",
            dpapiEnabled = status.DpapiEnabled,
            settings = status.Settings,
            integrity
        };
    }

    private async Task<object> HandleExportBackupAsync(JsonElement payload)
    {
        string password = GetString(payload, "backupPassword");
        if (password.Length < CryptoPrimitives.MinPassphraseLength)
        {
            throw new ArgumentException($"Backup password must be at least {CryptoPrimitives.MinPassphraseLength} characters.");
        }

        var dialog = new SaveFileDialog
        {
            Title = "Export Encrypted Harbor Backup",
            FileName = $"harbor-backup-{DateTime.Now:yyyy-MM-dd}.harbor",
            Filter = "Harbor Encrypted Backup (*.harbor)|*.harbor",
            DefaultExt = ".harbor",
            OverwritePrompt = true
        };

        if (dialog.ShowDialog(_ownerWindow) != true)
        {
            return new { exported = false };
        }

        byte[] encrypted = await Task.Run(() => _vault.ExportEncryptedBackup(password));
        await File.WriteAllBytesAsync(dialog.FileName, encrypted);
        return new { exported = true, fileName = Path.GetFileName(dialog.FileName), sizeBytes = encrypted.Length };
    }

    private async Task<object> HandleImportBackupAsync(JsonElement payload)
    {
        string password = GetString(payload, "backupPassword");
        var dialog = new OpenFileDialog
        {
            Title = "Restore Encrypted Harbor Backup",
            Filter = "Harbor Encrypted Backup (*.harbor)|*.harbor",
            Multiselect = false,
            CheckFileExists = true
        };

        if (dialog.ShowDialog(_ownerWindow) != true)
        {
            return new { restored = false };
        }

        byte[] backupBytes = ReadFileWithSizeLimit(dialog.FileName, 100 * 1024 * 1024);
        int count = await Task.Run(() => _vault.ImportEncryptedBackup(backupBytes, password));
        return new { restored = true, importedRecords = count };
    }

    private static byte[] ReadFileWithSizeLimit(string filePath, int maxBytes)
    {
        var fi = new FileInfo(filePath);
        if (!fi.Exists)
        {
            throw new FileNotFoundException("Selected file does not exist.");
        }

        if (fi.Length == 0 || fi.Length > maxBytes)
        {
            throw new InvalidDataException($"File size must be between 1 byte and {maxBytes / (1024 * 1024)} MB.");
        }

        return File.ReadAllBytes(filePath);
    }

    private static string GetString(JsonElement obj, string prop)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out JsonElement el) || el.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"Missing required text field '{prop}'.");
        }

        return el.GetString() ?? string.Empty;
    }

    private static bool GetBool(JsonElement obj, string prop)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(prop, out JsonElement el) ||
            (el.ValueKind != JsonValueKind.True && el.ValueKind != JsonValueKind.False))
        {
            throw new ArgumentException($"Missing required boolean field '{prop}'.");
        }

        return el.GetBoolean();
    }

    private static T DeserializePayload<T>(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("Invalid request payload.");
        }

        T? value = JsonSerializer.Deserialize<T>(payload.GetRawText(), RpcJson.SerializerOptions);
        return value ?? throw new ArgumentException("Invalid request payload.");
    }

    private static string SanitizeMessage(string msg) =>
        string.IsNullOrWhiteSpace(msg) ? "Request could not be processed." : msg.Replace('\r', ' ').Replace('\n', ' ').Trim();

    private void ClearRedactorSession()
    {
        lock (_redactorLock)
        {
            ClearRedactorSessionLocked();
        }
    }

    private void ClearRedactorSessionLocked()
    {
        if (_sessionImageBytes is not null)
        {
            CryptographicOperations.ZeroMemory(_sessionImageBytes);
            _sessionImageBytes = null;
        }

        _sessionImageId = null;
        _sessionImageFileName = null;
        _sessionImageFormat = null;
        _sessionMetadata = null;
    }

    public void Dispose()
    {
        _vault.VaultLocked -= OnVaultLocked;
        ClearRedactorSession();
    }
}
