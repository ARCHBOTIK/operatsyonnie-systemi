using SecurePassword;

var clock = new ManualClock();
var session = new VaultSessionService(clock);
try
{
    var locks = 0;
    session.VaultLocked += () => locks++;
    session.MarkAuthenticated();
    var initial = session.SessionGeneration;
    clock.Advance(TimeSpan.FromMinutes(4));
    session.RecordActivity(initial);
    clock.JumpWall(TimeSpan.FromDays(7));
    clock.Advance(TimeSpan.FromMinutes(4));
    Check(!session.ShouldLockForInactivity() && !session.TryLockForInactivity(initial),
        "foreground input extends the deadline; wall clock does not");

    clock.JumpWall(TimeSpan.FromDays(-30));
    clock.Advance(TimeSpan.FromMinutes(1));
    session.RecordActivity(initial);
    Check(session.TryLockForInactivity(initial) && !session.IsAuthenticated && locks == 1,
        "an exact-deadline input cannot resurrect an expired session");

    session.MarkAuthenticated();
    var current = session.SessionGeneration;
    clock.Advance(TimeSpan.FromMinutes(4));
    session.RecordActivity(initial);
    clock.Advance(TimeSpan.FromMinutes(1));
    Check(!session.TryLockForInactivity(initial) && session.IsAuthenticated
        && session.TryLockForInactivity(current) && locks == 2,
        "old-generation activity and monitor cannot alter the new session");

    session.MarkAuthenticated();
    current = session.SessionGeneration;
    session.LockOnTimer = false;
    clock.Advance(TimeSpan.FromMinutes(12));
    Check(!session.TryLockForInactivity(current) && session.IsAuthenticated,
        "user-disabled idle lock does not disable explicit locking");
    session.Lock();
    Check(!session.IsAuthenticated && locks == 3, "explicit lock still invalidates the session");
}
finally { session.Dispose(); }

static void Check(bool success, string message)
{
    if (!success) throw new InvalidOperationException(message);
    Console.WriteLine("PASS " + message);
}

// Decisions are evaluated explicitly with the captured generation; OS scheduling is not under test.
internal sealed class ManualClock : TimeProvider
{
    private long _stamp;
    private DateTimeOffset _wall = DateTimeOffset.UnixEpoch;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override long GetTimestamp() => _stamp;
    public override DateTimeOffset GetUtcNow() => _wall;
    public void Advance(TimeSpan by) => _stamp += by.Ticks;
    public void JumpWall(TimeSpan by) => _wall += by;

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) => new InertTimer();
    private sealed class InertTimer : ITimer
    {
        public bool Change(TimeSpan dueTime, TimeSpan period) => true;
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
