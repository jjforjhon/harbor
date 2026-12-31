using System.Globalization;

namespace Harbor.Core.Domain;

public enum UrgencyTier
{
    Overdue,
    Urgent14,
    Soon30,
    Upcoming90,
    Healthy,
    NoDate
}

public sealed record RadarItem(
    string RecordId,
    string Title,
    string Subtitle,
    VaultCategory Category,
    string ExpiryDate,
    int DaysRemaining,
    UrgencyTier Tier,
    RenewalCycle RenewalCycle,
    decimal? RenewalAmount,
    string Currency,
    decimal MonthlyEquivalent);

public sealed record CategorySpend(
    VaultCategory Category,
    decimal MonthlyAmount,
    decimal AnnualAmount,
    int ActiveSubscriptions);

public sealed record RadarSummary(
    int ActionNeededCount,
    int OverdueCount,
    int Urgent14Count,
    int Soon30Count,
    decimal MonthlyBurn,
    decimal AnnualBurn,
    IReadOnlyList<CategorySpend> SpendByCategory,
    IReadOnlyList<RadarItem> Timeline);

public static class ExpiryRadarEngine
{
    public static RadarSummary BuildSummary(IReadOnlyList<VaultRecord> records, DateOnly? todayOverride = null)
    {
        DateOnly today = todayOverride ?? DateOnly.FromDateTime(DateTime.Today);
        var items = new List<RadarItem>();
        var spendMap = new Dictionary<VaultCategory, (decimal Monthly, decimal Annual, int Count)>();

        decimal totalMonthly = 0m;
        decimal totalAnnual = 0m;
        int overdue = 0, urgent14 = 0, soon30 = 0;

        foreach (VaultRecord r in records)
        {
            decimal monthly = ComputeMonthlyEquivalent(r.RenewalAmount, r.RenewalCycle);
            decimal annual = monthly * 12m;

            if (monthly > 0m)
            {
                totalMonthly += monthly;
                totalAnnual += annual;
                if (spendMap.TryGetValue(r.Category, out var existing))
                {
                    spendMap[r.Category] = (existing.Monthly + monthly, existing.Annual + annual, existing.Count + 1);
                }
                else
                {
                    spendMap[r.Category] = (monthly, annual, 1);
                }
            }

            if (!TryParseIsoDate(r.ExpiryDate, out DateOnly expiry))
            {
                continue;
            }

            int days = expiry.DayNumber - today.DayNumber;
            UrgencyTier tier = ClassifyDays(days);
            switch (tier)
            {
                case UrgencyTier.Overdue:
                    overdue++;
                    break;
                case UrgencyTier.Urgent14:
                    urgent14++;
                    break;
                case UrgencyTier.Soon30:
                    soon30++;
                    break;
            }

            items.Add(new RadarItem(
                r.Id,
                r.Title,
                r.Subtitle,
                r.Category,
                expiry.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                days,
                tier,
                r.RenewalCycle,
                r.RenewalAmount,
                r.Currency,
                Math.Round(monthly, 2)));
        }

        items.Sort((a, b) => a.DaysRemaining.CompareTo(b.DaysRemaining));

        var spendList = spendMap
            .Select(kvp => new CategorySpend(
                kvp.Key,
                Math.Round(kvp.Value.Monthly, 2),
                Math.Round(kvp.Value.Annual, 2),
                kvp.Value.Count))
            .OrderByDescending(s => s.AnnualAmount)
            .ToList();

        return new RadarSummary(
            overdue + urgent14 + soon30,
            overdue,
            urgent14,
            soon30,
            Math.Round(totalMonthly, 2),
            Math.Round(totalAnnual, 2),
            spendList,
            items);
    }

    public static UrgencyTier ClassifyDays(int daysRemaining) => daysRemaining switch
    {
        < 0 => UrgencyTier.Overdue,
        <= 14 => UrgencyTier.Urgent14,
        <= 30 => UrgencyTier.Soon30,
        <= 90 => UrgencyTier.Upcoming90,
        _ => UrgencyTier.Healthy
    };

    public static decimal ComputeMonthlyEquivalent(decimal? amount, RenewalCycle cycle)
    {
        if (amount is null || amount.Value <= 0m)
        {
            return 0m;
        }

        return cycle switch
        {
            RenewalCycle.Monthly => amount.Value,
            RenewalCycle.Quarterly => amount.Value / 3m,
            RenewalCycle.Yearly => amount.Value / 12m,
            _ => 0m
        };
    }

    public static string AdvanceRenewalDate(string currentIsoDate, RenewalCycle cycle)
    {
        if (!TryParseIsoDate(currentIsoDate, out DateOnly current))
        {
            current = DateOnly.FromDateTime(DateTime.Today);
        }

        DateOnly next = cycle switch
        {
            RenewalCycle.Monthly => current.AddMonths(1),
            RenewalCycle.Quarterly => current.AddMonths(3),
            RenewalCycle.Yearly => current.AddYears(1),
            _ => current.AddYears(1)
        };

        return next.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
    }

    public static bool TryParseIsoDate(string? value, out DateOnly date)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            date = default;
            return false;
        }

        return DateOnly.TryParseExact(
            value.Trim(),
            "yyyy-MM-dd",
            CultureInfo.InvariantCulture,
            DateTimeStyles.None,
            out date);
    }
}
