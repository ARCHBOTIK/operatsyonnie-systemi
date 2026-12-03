using System.Collections.Concurrent;
using SecurePassword.SyncPrototype;
using SecurePassword.Views.Sync;

var s = new SyncState();
Check(s.Current.Phase == Phase.Idle && s.Begin(true) is null, "idle without work");
s.ObservePending(2);
Check(s.Current.Phase == Phase.Queued && s.Begin(false) is null && s.Current.Phase == Phase.Degraded,
    "offline cannot start or show completion");
var ids = new ConcurrentBag<long>();
Parallel.For(0,32,_ => { if (s.Begin(true) is long id) ids.Add(id); });
long g = ids.Single();
Check(s.Current.Phase == Phase.Connecting && s.Connected(g) && s.Current.Phase == Phase.Syncing,
    "parallel starts share one admitted worker");
Check(s.Cancel(g,offline:true) && s.Begin(true) is null && !s.Finish(g,Outcome.Accepted,2,7,true)
    && s.Current.Pending == 2 && s.Current.Phase == Phase.Degraded,
    "disconnect fences late success until underlying worker drains");

foreach (var (outcome,phase) in new[] {
    (Outcome.Conflict,Phase.Conflict),(Outcome.Unauthorized,Phase.Unauthorized),
    (Outcome.Blocked,Phase.Blocked),(Outcome.TimedOut,Phase.Degraded),(Outcome.Cancelled,Phase.Queued)
})
{
    g = s.Begin(true)!.Value;
    Check(s.Finish(g,outcome) && s.Current.Phase == phase && s.Current.Pending == 2,
        $"maps {outcome} without losing queued work");
    if (phase is Phase.Conflict or Phase.Unauthorized or Phase.Blocked)
        Check(s.Begin(true) is null && !s.ClearBarrier(Phase.Idle) && s.ClearBarrier(phase),
            $"requires explicit clearing of the {phase} barrier");
}
g = s.Begin(true)!.Value;
s.Connected(g);
Check(!s.Finish(g,Outcome.Accepted,2,appliedCursor:7) && s.Current.Phase == Phase.Blocked
    && s.ClearBarrier(Phase.Blocked),"transport success alone is not committed success");
g = s.Begin(true)!.Value;
s.Connected(g);
Check(s.Finish(g,Outcome.Accepted,1,7,true) && s.Current.Phase == Phase.Queued
    && s.Current.Pending == 1 && s.Current.Confirmed == 1,"partial committed progress leaves work queued");
g = s.Begin(true)!.Value;
s.Connected(g);
Check(s.Finish(g,Outcome.Accepted,1,8,true) && s.Current.Phase == Phase.Completed
    && s.Current.AppliedCursor == 8,"full committed progress earns completion");
g = s.Begin(true,allowPull:true)!.Value;
s.Connected(g);
Check(!s.Finish(g,Outcome.Accepted,0,7,true) && s.Current.Phase == Phase.Blocked,
    "stale cursor cannot report success");
var clock = new FixedClock(new DateTimeOffset(2026,1,1,0,0,0,TimeSpan.Zero));
var ui = new SyncState(clock);
var initial = SyncStatusText.Present(null,false);
Check(initial.Pending is null && initial.LastConfirmed is null && !initial.CanRetry,"no fake queue when sync is not configured");
ui.ObservePending(1);
var pending = SyncStatusText.Present(ui.Current,false);
Check(pending.CanRetry && pending.Pending == 1 && pending.DiagnosticCode is null,"pending is not a network error");
Check(ui.Begin(false) is null && SyncStatusText.Present(ui.Current,false).DiagnosticCode=="OFFLINE","offline distinct from queue");
var ticket = ui.Begin(true)!.Value;
Check(SyncStatusText.Present(ui.Current,false).CanPause && !SyncStatusText.Present(ui.Current,false).CanRetry,"active operation allows pause not retry");
ui.Connected(ticket);
Check(ui.Finish(ticket,Outcome.TlsFailure) && SyncStatusText.Present(ui.Current,false).DiagnosticCode=="TLS"
    && ui.Begin(true) is null && ui.Current.LastSuccess is null,"TLS blocks retry without clearing barrier");
ui.ClearBarrier(Phase.Blocked);
ticket = ui.Begin(true)!.Value;
ui.Connected(ticket);
Check(ui.Finish(ticket,Outcome.ServerFailure) && SyncStatusText.Present(ui.Current,false) is { DiagnosticCode:"SERVER",CanRetry:true }
    && ui.Current.LastSuccess is null,"server failure is retryable without fake timestamps");
ticket = ui.Begin(true)!.Value;
ui.Connected(ticket);
Check(!ui.Finish(ticket,Outcome.Accepted,1,1,false) && ui.Current.LastSuccess is null,"a response alone does not publish success");
ui.ClearBarrier(Phase.Blocked);
ticket = ui.Begin(true)!.Value;
ui.Connected(ticket);
Check(ui.Finish(ticket,Outcome.Accepted,1,1,true) && SyncStatusText.Present(ui.Current,false).LastConfirmed == clock.GetUtcNow(),
    "reconciled server receipt sets the confirmation time");
var paused = SyncStatusText.Present(ui.Current,true);
Check(paused.Headline == "На паузе" && paused.LastConfirmed.HasValue,"pause keeps last successful confirmation");
var diagnostic = SyncStatusText.Present(ui.Current with { Phase=Phase.Blocked,Reason="fixture private URL or token" },false);
Check(!diagnostic.ToString().Contains("fixture"),"unknown reason is replaced by a fixed diagnostic");
static void Check(bool success, string label)
{
    if (!success) throw new InvalidOperationException(label);
    Console.WriteLine("PASS " + label);
}

sealed class FixedClock(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}
