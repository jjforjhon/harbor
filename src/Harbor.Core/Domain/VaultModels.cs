using System.Text.Json.Serialization;

namespace Harbor.Core.Domain;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum VaultCategory
{
    Identity,
    Warranties,
    Finance,
    Medical,
    Licenses,
    Documents
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RenewalCycle
{
    None,
    Monthly,
    Quarterly,
    Yearly
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum FieldType
{
    Text,
    Secret,
    Date,
    Url,
    Email,
    Phone,
    Code
}

public sealed record RecordField
{
    public required string Id { get; init; }
    public required string Label { get; init; }
    public string Value { get; init; } = string.Empty;
    public bool IsSecret { get; init; }
    public FieldType FieldType { get; init; } = FieldType.Text;
}

public sealed record VaultRecord
{
    public required string Id { get; init; }
    public VaultCategory Category { get; init; } = VaultCategory.Documents;
    public required string Title { get; init; }
    public string Subtitle { get; init; } = string.Empty;
    public bool Favorite { get; init; }
    public List<string> Tags { get; init; } = [];
    public List<RecordField> Fields { get; init; } = [];
    public string? ExpiryDate { get; init; } // YYYY-MM-DD
    public RenewalCycle RenewalCycle { get; init; } = RenewalCycle.None;
    public decimal? RenewalAmount { get; init; }
    public string Currency { get; init; } = "USD";
    public string Notes { get; init; } = string.Empty;
    public List<string> AttachmentIds { get; init; } = [];
    public required string CreatedUtc { get; init; }
    public required string UpdatedUtc { get; init; }
}

public sealed record AttachmentMetadata
{
    public required string Id { get; init; }
    public required string RecordId { get; init; }
    public required string OriginalFileName { get; init; }
    public required string MimeType { get; init; }
    public required string Format { get; init; }
    public bool IsImage { get; init; }
    public long SizeBytes { get; init; }
    public required string Sha256Hex { get; init; }
    public required string CreatedUtc { get; init; }
}

public sealed record VaultRecordView(
    VaultRecord Record,
    IReadOnlyList<AttachmentMetadata> Attachments);

public sealed record VaultSettings
{
    public string Theme { get; init; } = "light"; // light | dark
    public int AutoLockMinutes { get; init; } = 5; // 0 = never
    public int ClipboardClearSeconds { get; init; } = 20;
    public bool BlurOnFocusLoss { get; init; } = true;
    public bool BlockScreenCapture { get; init; } = true;
}

public sealed record VaultStatusDto(
    bool Exists,
    bool IsUnlocked,
    bool DpapiEnabled,
    int LockoutRemainingSeconds,
    int FailedAttempts,
    int RecordCount,
    VaultSettings Settings);
