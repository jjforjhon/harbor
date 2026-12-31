using System.Globalization;

namespace Harbor.Core.Domain;

public static class SampleDataFactory
{
    public static IReadOnlyList<VaultRecord> CreateSampleRecords(DateOnly? todayOverride = null)
    {
        DateOnly today = todayOverride ?? DateOnly.FromDateTime(DateTime.Today);
        string now = DateTimeOffset.UtcNow.ToString("O");
        string Fmt(int offsetDays) => today.AddDays(offsetDays).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);

        return
        [
            new VaultRecord
            {
                Id = Guid.NewGuid().ToString("D"),
                Category = VaultCategory.Warranties,
                Title = "Sample ThinkPad X1 Carbon Warranty",
                Subtitle = "Lenovo Premier Support · Serial Demo",
                Favorite = true,
                Tags = ["sample", "laptop", "hardware"],
                ExpiryDate = Fmt(9),
                RenewalCycle = RenewalCycle.Yearly,
                RenewalAmount = 149.00m,
                Currency = "USD",
                Notes = "Sample record for exploring Expiry Radar. Replace or delete anytime. Includes accidental damage coverage.",
                Fields =
                [
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Serial Number", Value = "PF4DEMO8X2", IsSecret = true, FieldType = FieldType.Secret },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Order Number", Value = "LN-2024-88412", IsSecret = false, FieldType = FieldType.Text },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Purchase Date", Value = Fmt(-356), IsSecret = false, FieldType = FieldType.Date },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Support Line", Value = "+1-800-555-0194", IsSecret = false, FieldType = FieldType.Phone }
                ],
                CreatedUtc = now,
                UpdatedUtc = now
            },
            new VaultRecord
            {
                Id = Guid.NewGuid().ToString("D"),
                Category = VaultCategory.Identity,
                Title = "Sample Passport (International)",
                Subtitle = "Department of State · Demo Copy",
                Favorite = true,
                Tags = ["sample", "travel", "id"],
                ExpiryDate = Fmt(24),
                RenewalCycle = RenewalCycle.None,
                Notes = "Always redact passport number, MRZ lines, and barcode before sending a scan to hotels or airlines.",
                Fields =
                [
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Document Number", Value = "X49281736", IsSecret = true, FieldType = FieldType.Secret },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Holder Name", Value = "A. Rahman (Sample)", IsSecret = false, FieldType = FieldType.Text },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Issuing Authority", Value = "National Passport Center", IsSecret = false, FieldType = FieldType.Text },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Issued On", Value = Fmt(-3628), IsSecret = false, FieldType = FieldType.Date }
                ],
                CreatedUtc = now,
                UpdatedUtc = now
            },
            new VaultRecord
            {
                Id = Guid.NewGuid().ToString("D"),
                Category = VaultCategory.Finance,
                Title = "Sample Cloud Backup Subscription",
                Subtitle = "2 TB Personal Plan · Auto-renew",
                Favorite = false,
                Tags = ["sample", "subscription", "cloud"],
                ExpiryDate = Fmt(6),
                RenewalCycle = RenewalCycle.Monthly,
                RenewalAmount = 9.99m,
                Currency = "USD",
                Notes = "Tracks recurring monthly cost in Expiry Radar. Try clicking Mark Renewed to advance the billing cycle.",
                Fields =
                [
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Account Email", Value = "alex.sample@example.com", IsSecret = false, FieldType = FieldType.Email },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Billing Reference", Value = "INV-2026-00419", IsSecret = false, FieldType = FieldType.Text },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Card Ending", Value = "4821", IsSecret = true, FieldType = FieldType.Secret }
                ],
                CreatedUtc = now,
                UpdatedUtc = now
            },
            new VaultRecord
            {
                Id = Guid.NewGuid().ToString("D"),
                Category = VaultCategory.Finance,
                Title = "Sample Domain & DNS Renewal",
                Subtitle = "Personal Portfolio Domain",
                Favorite = false,
                Tags = ["sample", "domain", "annual"],
                ExpiryDate = Fmt(64),
                RenewalCycle = RenewalCycle.Yearly,
                RenewalAmount = 14.00m,
                Currency = "USD",
                Notes = "Registrar lock enabled. Verify WHOIS privacy stays active upon renewal.",
                Fields =
                [
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Domain", Value = "example-portfolio.dev", IsSecret = false, FieldType = FieldType.Url },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Transfer Auth Code", Value = "EPP-DEMO-7F9A-22C1", IsSecret = true, FieldType = FieldType.Secret }
                ],
                CreatedUtc = now,
                UpdatedUtc = now
            },
            new VaultRecord
            {
                Id = Guid.NewGuid().ToString("D"),
                Category = VaultCategory.Medical,
                Title = "Sample Medical Emergency Card",
                Subtitle = "Insurance & Allergy Summary",
                Favorite = true,
                Tags = ["sample", "health", "emergency"],
                ExpiryDate = Fmt(182),
                RenewalCycle = RenewalCycle.Yearly,
                RenewalAmount = 180.00m,
                Currency = "USD",
                Notes = "Keep an encrypted offline reference for policy numbers and emergency contact details.",
                Fields =
                [
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Policy ID", Value = "HLTH-9023-4481-D", IsSecret = true, FieldType = FieldType.Secret },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Blood Group", Value = "O Positive", IsSecret = false, FieldType = FieldType.Text },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Known Allergies", Value = "Penicillin (Sample)", IsSecret = false, FieldType = FieldType.Text },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Emergency Contact", Value = "+1-555-0148", IsSecret = false, FieldType = FieldType.Phone }
                ],
                CreatedUtc = now,
                UpdatedUtc = now
            },
            new VaultRecord
            {
                Id = Guid.NewGuid().ToString("D"),
                Category = VaultCategory.Licenses,
                Title = "Sample GitHub 2FA Recovery Codes",
                Subtitle = "Offline Emergency Backup",
                Favorite = false,
                Tags = ["sample", "security", "recovery"],
                ExpiryDate = null,
                RenewalCycle = RenewalCycle.None,
                Notes = "Recovery codes are masked at rest and excluded from Windows Clipboard History when copied.",
                Fields =
                [
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Recovery Code Set", Value = "DEMO-9A4K-71P2\nDEMO-3M8V-62Q9\nDEMO-5T1R-88Z4\nDEMO-2C7N-45W1", IsSecret = true, FieldType = FieldType.Code },
                    new RecordField { Id = Guid.NewGuid().ToString("D"), Label = "Account Handle", Value = "@sample-user", IsSecret = false, FieldType = FieldType.Text }
                ],
                CreatedUtc = now,
                UpdatedUtc = now
            }
        ];
    }
}
