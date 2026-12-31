namespace Harbor.Core.Security;

public sealed record SecurityStateSnapshot(
    int FailedAttempts,
    DateTimeOffset? LockoutUntilUtc,
    long TotalFailedLifetime,
    IReadOnlyList<string> PendingFailedTimestampsUtc);

public sealed record LockoutCheck(bool IsLockedOut, int RemainingSeconds, int FailedAttempts);

public static class RateLimiter
{
    public const int FailureThreshold = 5;

    public static int ComputeLockoutSeconds(int consecutiveFailures)
    {
        if (consecutiveFailures < FailureThreshold)
        {
            return 0;
        }

        return consecutiveFailures switch
        {
            5 => 15,
            6 => 30,
            7 => 60,
            8 => 120,
            _ => 300
        };
    }

    public static LockoutCheck Evaluate(SecurityStateSnapshot state, DateTimeOffset nowUtc)
    {
        if (state.LockoutUntilUtc is null)
        {
            return new LockoutCheck(false, 0, state.FailedAttempts);
        }

        TimeSpan remaining = state.LockoutUntilUtc.Value - nowUtc;
        if (remaining <= TimeSpan.Zero)
        {
            return new LockoutCheck(false, 0, state.FailedAttempts);
        }

        int seconds = Math.Max(1, (int)Math.Ceiling(remaining.TotalSeconds));
        return new LockoutCheck(true, seconds, state.FailedAttempts);
    }

    public static SecurityStateSnapshot RecordFailure(SecurityStateSnapshot current, DateTimeOffset nowUtc)
    {
        int nextAttempts = current.FailedAttempts + 1;
        int lockoutSeconds = ComputeLockoutSeconds(nextAttempts);
        DateTimeOffset? lockoutUntil = lockoutSeconds > 0
            ? nowUtc.AddSeconds(lockoutSeconds)
            : null;

        var pending = new List<string>(current.PendingFailedTimestampsUtc);
        if (pending.Count < 100)
        {
            pending.Add(nowUtc.ToString("O"));
        }

        return new SecurityStateSnapshot(
            nextAttempts,
            lockoutUntil,
            current.TotalFailedLifetime + 1,
            pending);
    }

    public static SecurityStateSnapshot RecordSuccess(SecurityStateSnapshot current)
    {
        return new SecurityStateSnapshot(0, null, current.TotalFailedLifetime, []);
    }
}
