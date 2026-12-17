namespace SecurePassword.Views.Sync;

internal enum WakeOrigin { WindowResume, NetworkChanged, LocalEdit, Manual }
internal enum LinkStatus { Offline, VerifiedLan, Internet }
internal sealed record WakeContext(bool Configured, long? UnlockedGeneration, bool Paused, bool Barrier,
    bool BackgroundAllowed, bool Foreground, bool EnergySaver, bool Metered, bool AllowMetered, bool StrictLan,
    LinkStatus Link, int Pending, bool PullDue);
internal readonly record struct WakeLease(long Ticket, long Session);

internal sealed class SyncWakeGate(TimeProvider? timeProvider = null)
{
    private readonly object gate = new();
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
    private static readonly TimeSpan AutomaticInterval = TimeSpan.FromMinutes(2);
    private long next;
    private long? lastAutomaticStart;
    private WakeLease? current;
    private bool canApply;

    internal TimeSpan AutomaticDelay
    {
        get
        {
            lock (gate)
                return lastAutomaticStart is long prev
                    ? TimeSpan.FromTicks(Math.Max(0, (AutomaticInterval - clock.GetElapsedTime(prev)).Ticks))
                    : TimeSpan.Zero;
        }
    }

    // All origins including Manual use this gate; SP-017's durable retry policy still
    // controls whether queued operations are due. There is deliberately no timer.
    internal WakeLease? TryStart(WakeOrigin reason, WakeContext state)
    {
        if (!Enum.IsDefined(reason)) return null;
        bool manual = reason == WakeOrigin.Manual;
        lock (gate)
        {
            if (current.HasValue || !state.Configured || state.UnlockedGeneration is not long session
                || session < 0 || state.Paused || state.Barrier || state.Pending < 0
                || state.Link is not (LinkStatus.VerifiedLan or LinkStatus.Internet) || state.StrictLan && state.Link != LinkStatus.VerifiedLan
                || !state.AllowMetered && state.Metered
                || (!manual && state.Pending <= 0 && !state.PullDue)
                || (manual && !state.Foreground)) return null;
            var now = clock.GetTimestamp();
            if (!manual && (!state.BackgroundAllowed || !state.Foreground || state.EnergySaver
                || lastAutomaticStart is long prev && clock.GetElapsedTime(prev,now) < AutomaticInterval)) return null;
            var lease = new WakeLease(checked(++next),session);
            current = lease;
            canApply = true;
            if (!manual) lastAutomaticStart = now;
            return lease;
        }
    }

    // Adapter invalidates immediately on lock, suspend, provider change, pause or loss of allowed link.
    // The old lease stays occupied until the operation drains.
    internal void Invalidate() { lock (gate) canApply = false; }

    internal bool IsCurrent(WakeLease lease,long activeSession)
    {
        lock (gate) return canApply && current == lease && lease.Session == activeSession;
    }

    internal bool Finish(WakeLease lease)
    {
        lock (gate)
        {
            if (current != lease) return false;
            current = null;
            var valid = canApply;
            canApply = false;
            return valid;
        }
    }
}
