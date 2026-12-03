namespace SecurePassword.Security;

internal enum AccessDisplay { Valid, ExpiresSoon, Expired, Recheck }

internal sealed class TemporaryAccessClock(TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
    // Start the monotonic timer BEFORE asking the authenticated server. Counting the complete
    // round-trip can only shorten the displayed validity, not prolong it.
    internal long BeginRead() => clock.GetTimestamp();

    internal AccessDisplay Evaluate(long requestStarted, DateTimeOffset serverTime, DateTimeOffset expiresAt)
    {
        var elapsed = clock.GetElapsedTime(requestStarted,clock.GetTimestamp());
        if (elapsed < TimeSpan.Zero) return AccessDisplay.Recheck;
        var remaining = expiresAt - serverTime;
        if (remaining <= TimeSpan.Zero || elapsed >= remaining) return AccessDisplay.Expired;
        return remaining - elapsed <= TimeSpan.FromDays(1) ? AccessDisplay.ExpiresSoon : AccessDisplay.Valid;
    }
}
