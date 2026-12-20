using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecurePassword.SyncPrototype;
using SecurePassword.SyncStorage;
using SecurePassword.Views.History;

namespace SecurePassword.Views.Sync;

internal sealed record DispatchPolicy(bool Paused = false, int Failures = 0, DateTimeOffset? Due = null,
    DateTimeOffset? LastSuccess = null, string? Barrier = null);

[JsonSerializable(typeof(DispatchPolicy))]
internal sealed partial class DispatchJson : JsonSerializerContext { }

internal delegate Task<VaultSyncResult> SyncWorker(Action guard, Action connected, ReviewPlan? review, CancellationToken ct);

internal sealed class SyncScheduler : ISyncStatusSource, IConflictReviewSource, IDisposable
{
    private readonly SyncWakeGate gate = new();
    private readonly SyncState state = new();
    private readonly object mutex = new();
    private readonly VaultSessionService session;
    private readonly Func<WakeContext> context;
    private readonly Func<int> pending;
    private readonly SyncWorker run;
    private readonly string path;
    private DispatchPolicy policy;
    private CancellationTokenSource? active, delay;
    private bool disposed, requested;
    private long generation, edits;
    private ReviewSnapshot? review;
    public event Action? Changed;

    internal SyncScheduler(VaultSessionService session, Func<WakeContext> context, Func<int> pending,
        SyncWorker run, string path)
    {
        (this.session, this.context, this.pending, this.run, this.path) = (session, context, pending, run, path);
        generation = session.Generation;
        try
        {
            policy = File.Exists(path) ? JsonSerializer.Deserialize(FileWorker.readFile(path),
                DispatchJson.Default.DispatchPolicy) ?? throw new InvalidDataException() : new();
        }
        catch { policy = new(Paused: true, Barrier: "storage"); }
        state.Restore(policy.LastSuccess, policy.Barrier);
        session.StateChanged += SessionChanged;
    }

    private void Save(DispatchPolicy next)
    {
        policy = next;
        try { FileWorker.writeFile(JsonSerializer.SerializeToUtf8Bytes(next, DispatchJson.Default.DispatchPolicy), path); }
        catch { policy = next with { Paused = true, Barrier = "storage" }; }
    }

    public (Snapshot Snapshot, bool Paused) Read()
    {
        lock (mutex) return (state.Current, policy.Paused);
    }

    private void SessionChanged()
    {
        if (generation == session.Generation) return;
        generation = session.Generation;
        Invalidate();
        lock (mutex) review = null;
        if (session.IsAuthenticated) Request(WakeOrigin.WindowResume);
    }

    internal void Invalidate()
    {
        lock (mutex)
        {
            gate.Invalidate();
            requested = false;
            delay?.Cancel();
            active?.Cancel();
        }
    }

    internal void Request(WakeOrigin reason)
    {
        if (reason == WakeOrigin.LocalEdit)
        {
            lock (mutex)
            {
                edits++;
                state.ObservePending(Math.Max(1, state.Current.Pending));
            }
            Changed?.Invoke();
        }
        _ = Task.Run(() => Start(reason, null, default));
    }

    private void Schedule(TimeSpan wait)
    {
        delay?.Cancel();
        var timer = delay = new();
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(wait, timer.Token);
                if (!timer.IsCancellationRequested) Request(WakeOrigin.WindowResume);
            }
            catch (OperationCanceledException) { }
            finally
            {
                lock (mutex) { if (delay == timer) delay = null; timer.Dispose(); }
            }
        });
    }

    private async Task<bool> Start(WakeOrigin reason, ReviewPlan? plan, CancellationToken cancel)
    {
        WakeLease lease;
        long ticket, before;
        CancellationTokenSource worker;
        try
        {
            lock (mutex)
            {
                if (disposed || !session.IsAuthenticated || cancel.IsCancellationRequested) return false;
                if (active is not null) { requested = true; return false; }
                var cfg = context();
                if (!cfg.Foreground || !cfg.Configured || cfg.UnlockedGeneration != session.Generation) return false;
                var total = pending();
                state.ObservePending(total);
                if (policy.Paused || cfg.Barrier) return false;
                bool manual = reason == WakeOrigin.Manual;
                if (!manual && (policy.Barrier is not null || policy.Failures >= 5 || review is not null)) return false;
                if (cfg.Link == LinkStatus.Offline)
                {
                    state.Begin(false, true);
                    return false;
                }
                var wait = policy.Due.GetValueOrDefault() - DateTimeOffset.UtcNow;
                var remaining = gate.AutomaticDelay;
                if (!manual && remaining > wait) wait = remaining;
                if (wait > TimeSpan.Zero)
                {
                    if (wait <= TimeSpan.FromDays(1)) Schedule(wait);
                    return false;
                }
                if (gate.TryStart(reason, cfg with { Pending = total, PullDue = true }) is not { } allowed)
                {
                    if (state.Current.Phase != Phase.Conflict) state.Restore(policy.LastSuccess, "policy");
                    return false;
                }
                lease = allowed;
                // Manual recheck still performs complete proof, rotation and scope verification.
                state.ClearBarrier(state.Current.Phase);
                ticket = state.Begin(true, true)!.Value;
                before = edits;
                delay?.Cancel();
                worker = active = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            }
        }
        catch
        {
            lock (mutex) if (active is null) state.Restore(policy.LastSuccess, "storage");
            return false;
        }
        finally { Changed?.Invoke(); }

        var ct = worker.Token;
        void Guard()
        {
            ct.ThrowIfCancellationRequested();
            if (!session.IsAuthenticated || !gate.IsCurrent(lease, session.Generation))
                throw new OperationCanceledException();
        }
        VaultSyncResult? result = null;
        var outcome = Outcome.Blocked;
        string? detail = null;
        DateTimeOffset? retry = null;
        try
        {
            Guard();
            result = await run(Guard, () => { Guard(); state.Connected(ticket); Changed?.Invoke(); }, plan, ct);
            Guard();
            detail = result.Viewer ? "viewer" : result.Oversized > 0 ? "oversized" : null;
            outcome = !result.Viewer && result.Review is not null ? Outcome.Conflict :
                detail is not null ? Outcome.Partial : result.Pending == 0 ? Outcome.Accepted : Outcome.Cancelled;
        }
        catch (OperationCanceledException) { outcome = ct.IsCancellationRequested ? Outcome.Cancelled : Outcome.TimedOut; }
        catch (NonceReservationUnavailableException) { detail = "nonce"; }
        catch (EpochChangedException) { detail = "rotation"; }
        catch (JournalRecoveryException) { detail = "journal"; }
        catch (ResolutionSizeException) { outcome = Outcome.Conflict; detail = "resolution-size"; }
        catch (UnauthorizedAccessException) { outcome = Outcome.Unauthorized; }
        catch (HttpRequestException e) when (e.HttpRequestError == HttpRequestError.SecureConnectionError)
        { outcome = Outcome.TlsFailure; }
        catch (Exception e) when (e is HttpRequestException or PairingHttpException)
        {
            var code = e is PairingHttpException pair ? pair.Status : ((HttpRequestException)e).StatusCode;
            (outcome, detail) = code switch
            {
                HttpStatusCode.Unauthorized => (Outcome.Unauthorized, null),
                HttpStatusCode.Forbidden or HttpStatusCode.NotFound => (Outcome.Blocked, "denied"),
                null or HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests or >= HttpStatusCode.InternalServerError
                    => (Outcome.ServerFailure, null),
                _ => (Outcome.Blocked, null)
            };
            retry = e.Data["RetryAfter"] as DateTimeOffset?;
            if (retry > DateTimeOffset.UtcNow.AddDays(1)) outcome = Outcome.Blocked;
        }
        catch (TimeoutException) { outcome = Outcome.TimedOut; }
        catch (IOException) { outcome = Outcome.ServerFailure; }
        catch (Exception) { outcome = Outcome.Blocked; }

        bool success = false;
        bool reviewed = false;
        lock (mutex)
        {
            if (!gate.Finish(lease) || worker.IsCancellationRequested || session.Generation != lease.Session)
            {
                state.Cancel(ticket);
                state.Finish(ticket, Outcome.Cancelled);
            }
            else
            {
                try
                {
                    var total = pending();
                    if (result is not null) review = result.Viewer ? null : result.Review;
                    reviewed = result is not null && outcome is Outcome.Conflict or Outcome.Partial && plan is not null;
                    if (outcome == Outcome.Accepted && (before != edits || total != 0)) outcome = Outcome.Cancelled;
                    var sent = result?.Confirmed ?? 0;
                    bool applied = outcome is Outcome.Accepted or Outcome.Partial;
                    state.ObservePending(total + (applied ? sent : 0));
                    success = state.Finish(ticket, outcome, sent, result?.Applied, applied, detail)
                        && state.Current.Phase == Phase.Completed;
                    int failures = outcome is Outcome.ServerFailure or Outcome.TimedOut ? policy.Failures + 1 : 0;
                    if (failures > 0)
                    {
                        var due = DateTimeOffset.UtcNow.AddSeconds(Math.Min(900, 120 << Math.Min(3, failures - 1)) + Random.Shared.Next(1, 21));
                        if (retry is null || retry < due) retry = due;
                    }
                    var barrier = state.Current.Phase is Phase.Blocked or Phase.Unauthorized ? state.Current.Reason : null;
                    Save(new(policy.Paused, failures, retry, state.Current.LastSuccess, barrier));
                    if (failures is > 0 and < 5 && !policy.Paused) Schedule(retry!.Value - DateTimeOffset.UtcNow);
                }
                catch { state.Finish(ticket, Outcome.Blocked); success = false; }
            }
            worker.Dispose();
            active = null;
            if (requested && !disposed) Request(WakeOrigin.WindowResume);
            requested = false;
        }
        Changed?.Invoke();
        return success || reviewed;
    }

    public Task RetryAsync(CancellationToken ct) => Task.Run(() => Start(WakeOrigin.Manual, null, ct), ct);
    public Task PauseAsync(CancellationToken ct)
    {
        lock (mutex) { Invalidate(); Save(policy with { Paused = true }); }
        Changed?.Invoke();
        return Task.CompletedTask;
    }

    public Task ResumeAsync(CancellationToken ct)
    {
        lock (mutex) Save(policy with { Paused = false });
        Changed?.Invoke();
        return RetryAsync(ct);
    }

    public Task<ReviewSnapshot> ReadAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (mutex)
            return Task.FromResult(session.IsAuthenticated && session.Generation == generation && review is not null
                ? review : throw new InvalidOperationException());
    }

    public Task<bool> TryAppendReviewedRevisionAsync(ReviewPlan plan, CancellationToken ct) =>
        Task.Run(() => Start(WakeOrigin.Manual, plan, ct), ct);

    public void Dispose()
    {
        lock (mutex) { disposed = true; Invalidate(); }
        session.StateChanged -= SessionChanged;
    }
}

internal sealed class EpochChangedException : InvalidOperationException;
