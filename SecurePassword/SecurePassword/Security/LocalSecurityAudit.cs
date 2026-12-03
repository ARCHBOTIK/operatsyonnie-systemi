namespace SecurePassword.Security;

internal enum AuditAction { DeviceRegistered, DeviceRevoked, Login, AccessDenied, Invitation, RightsChanged, KeyRotated, Deleted, Exported }
internal enum AuditResult { Accepted, Denied, Failed }
internal readonly record struct AuditEvent(DateTimeOffset Timestamp, AuditAction Action, AuditResult Result);

// Local audit is session-process only: no file, console, identifier or secret fields.
internal sealed class LocalSecurityAudit(TimeProvider? timeProvider = null)
{
    internal static LocalSecurityAudit Current { get; } = new();
    private readonly object gate = new();
    private readonly Queue<AuditEvent> events = new();
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
    private DateTimeOffset? lastSeen;
    internal void Record(AuditAction action, AuditResult result)
    {
        if (!Enum.IsDefined(action) || !Enum.IsDefined(result)) return;
        lock (gate)
        {
            var now = clock.GetUtcNow();
            Prune(now);
            while (events.Count >= 256) events.Dequeue();
            events.Enqueue(new(now,action,result));
        }
    }

    private void Prune(DateTimeOffset now)
    {
        // A backward clock jump does not prolong retention.
        if (lastSeen.HasValue && now < lastSeen.Value) events.Clear();
        lastSeen = now;
        while (events.TryPeek(out var oldest) && now-oldest.Timestamp >= TimeSpan.FromHours(24))
            events.Dequeue();
    }

    // Consumer must authorize the local vault user before showing the result.
    internal AuditEvent[] ReadSnapshot()
    {
        lock (gate) { Prune(clock.GetUtcNow()); return events.ToArray(); }
    }
}
