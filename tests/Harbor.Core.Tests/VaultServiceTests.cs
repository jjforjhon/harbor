using System.IO;
using Harbor.Core.Crypto;
using Harbor.Core.Domain;
using Harbor.Core.Services;
using Xunit;

namespace Harbor.Core.Tests;

public sealed class VaultServiceTests : IDisposable
{
    private readonly string _dirA;
    private readonly string _dirB;
    private static readonly Argon2Parameters FastKdf = new(2048, 1, 1);

    public VaultServiceTests()
    {
        _dirA = Path.Combine(Path.GetTempPath(), $"harbor-va-{Guid.NewGuid():N}");
        _dirB = Path.Combine(Path.GetTempPath(), $"harbor-vb-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_dirA);
        Directory.CreateDirectory(_dirB);
    }

    [Fact]
    public void FullLifecycle_CreateSamplesRenewDpapiChangePassBackupRestore()
    {
        using var v1 = new VaultService(_dirA, FastKdf, allowFastTestProfile: true);
        VaultStatusDto created = v1.CreateVault("Cedar!Harbor#2026", seedSampleData: true);
        Assert.True(created.Exists);
        Assert.True(created.IsUnlocked);
        Assert.Equal(6, created.RecordCount);

        var records = v1.ListRecords();
        Assert.Contains(records, r => r.Attachments.Count == 1);

        // Verify Expiry Radar computes spend and urgent items
        RadarSummary radar = ExpiryRadarEngine.BuildSummary(records.Select(r => r.Record).ToList());
        Assert.True(radar.ActionNeededCount >= 2);
        Assert.True(radar.AnnualBurn > 0);

        // Renew monthly cloud subscription and ensure expiry date moves forward
        var monthly = records.First(r => r.Record.RenewalCycle == RenewalCycle.Monthly).Record;
        string oldDate = monthly.ExpiryDate!;
        VaultRecordView renewed = v1.MarkRenewed(monthly.Id);
        Assert.NotEqual(oldDate, renewed.Record.ExpiryDate);

        // Enable Windows DPAPI quick unlock, lock, unlock with DPAPI
        v1.SetDpapiEnabled(true);
        v1.Lock();
        Assert.False(v1.IsUnlocked);
        VaultStatusDto dpapiUnlocked = v1.UnlockWithDpapi();
        Assert.True(dpapiUnlocked.IsUnlocked);

        // Change master passphrase and verify old fails / new works
        v1.ChangePassphrase("Cedar!Harbor#2026", "Ocean!Lantern#991");
        v1.Lock();
        Assert.Throws<UnauthorizedAccessException>(() => v1.Unlock("Cedar!Harbor#2026"));
        v1.Unlock("Ocean!Lantern#991");

        // Export encrypted backup and restore into a completely fresh vault
        byte[] backupBytes = v1.ExportEncryptedBackup("Backup!Key#7788");
        using var v2 = new VaultService(_dirB, FastKdf, allowFastTestProfile: true);
        v2.CreateVault("Second!Vault#2026", seedSampleData: false);
        int imported = v2.ImportEncryptedBackup(backupBytes, "Backup!Key#7788");
        Assert.Equal(6, imported);
        Assert.Equal(6, v2.ListRecords().Count);
        Assert.True(v2.VerifyIntegrity().IsValid);
    }

    [Fact]
    public void ExpiryRadarEngine_AdvancesRenewalDatesCorrectly()
    {
        Assert.Equal("2026-06-15", ExpiryRadarEngine.AdvanceRenewalDate("2026-05-15", RenewalCycle.Monthly));
        Assert.Equal("2026-08-15", ExpiryRadarEngine.AdvanceRenewalDate("2026-05-15", RenewalCycle.Quarterly));
        Assert.Equal("2027-05-15", ExpiryRadarEngine.AdvanceRenewalDate("2026-05-15", RenewalCycle.Yearly));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_dirA)) Directory.Delete(_dirA, true); } catch { }
        try { if (Directory.Exists(_dirB)) Directory.Delete(_dirB, true); } catch { }
    }
}
