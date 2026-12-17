using System.Net;
using SecurePassword.SyncPrototype;
using SecurePassword.Views.Sync;
using Xunit;

namespace SecurePassword.Tests;

public sealed class SyncSchedulerTests : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("sp057-dispatch-");
    private readonly VaultSessionService session = new();
    private LinkStatus link = LinkStatus.Internet;

    public SyncSchedulerTests() => session.MarkAuthenticated();

    private SyncScheduler Create(SyncWorker worker) => new(session,
        () => new(true, session.Generation, false, false, true, true, false, false, false, false, link, 0, true),
        () => 0, worker, Path.Combine(root.FullName, "policy.json"));

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GenerationChangeCancelsTransportAndFencesLateSuccess(bool lockVault)
    {
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        int concurrent = 0, calls = 0;
        using var scheduler = Create(async (check, connected, _, ct) =>
        {
            Assert.Equal(1, Interlocked.Increment(ref concurrent));
            try
            {
                connected();
                if (Interlocked.Increment(ref calls) == 1)
                {
                    entered.SetResult();
                    await release.Task;
                    Assert.True(ct.IsCancellationRequested);
                    check();
                }
                return new(0, 1, 0, null);
            }
            finally { Interlocked.Decrement(ref concurrent); }
        });
        var first = scheduler.RetryAsync(default);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => scheduler.RetryAsync(default)));
        Assert.Equal(1, calls);
        if (lockVault) session.Lock(); else session.MarkAuthenticated();
        await scheduler.PauseAsync(default);
        release.SetResult();
        await first;
        Assert.False(scheduler.Read().Snapshot.WorkerActive);
        Assert.Null(scheduler.Read().Snapshot.LastSuccess);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task PauseAndRetryDeadlineSurviveRestart()
    {
        int calls = 0;
        Task<VaultSyncResult> Worker(Action check, Action connected, SecurePassword.Views.History.ReviewPlan? plan, CancellationToken ct)
        {
            connected();
            calls++;
            throw new HttpRequestException(null, null, HttpStatusCode.TooManyRequests)
                { Data = { ["RetryAfter"] = DateTimeOffset.UtcNow.AddMinutes(30) } };
        }
        using (var scheduler = Create(Worker))
        {
            await scheduler.PauseAsync(default);
            await scheduler.RetryAsync(default);
            Assert.Equal(0, calls);
        }
        using (var scheduler = Create(Worker))
        {
            Assert.True(scheduler.Read().Paused);
            await scheduler.ResumeAsync(default);
            Assert.Equal(Phase.Degraded, scheduler.Read().Snapshot.Phase);
        }
        using var restarted = Create(Worker);
        await restarted.RetryAsync(default);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task OfflineThenManualRetryReportsOnlyCommittedSuccess()
    {
        int calls = 0;
        using var scheduler = Create((check, connected, plan, ct) =>
        {
            check();
            connected();
            return Task.FromResult(new VaultSyncResult(0, ++calls, 0, null));
        });
        link = LinkStatus.Offline;
        await scheduler.RetryAsync(default);
        Assert.Equal("offline", scheduler.Read().Snapshot.Reason);
        Assert.Equal(0, calls);
        link = LinkStatus.Internet;
        await scheduler.RetryAsync(default);
        Assert.Equal(Phase.Completed, scheduler.Read().Snapshot.Phase);
        Assert.NotNull(scheduler.Read().Snapshot.LastSuccess);
    }

    public void Dispose()
    {
        session.Lock();
        session.Dispose();
        root.Delete(true);
    }
}
