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

    private SyncScheduler Create(SyncWorker worker, int pending = 0) => new(session,
        () => new(true, session.Generation, false, false, true, true, false, false, false, false, link, 0, true),
        () => pending, worker, Path.Combine(root.FullName, "policy.json"));

    [Theory]
    [InlineData(true, "VIEWER")]
    [InlineData(false, "SIZE")]
    public async Task RemediationPartialProgressIsVisibleWithoutFullSuccess(bool viewer, string code)
    {
        using var scheduler = Create((check, connected, plan, ct) =>
        {
            connected();
            return Task.FromResult(new VaultSyncResult(viewer ? 0 : 1, 2, 1, null, viewer, viewer ? 0 : 1));
        }, pending: 1);
        await scheduler.RetryAsync(default);
        var state = scheduler.Read().Snapshot;
        Assert.Equal(Phase.Queued, state.Phase);
        Assert.Equal(1, state.Pending);
        Assert.Equal(2, state.AppliedCursor);
        Assert.Null(state.LastSuccess);
        Assert.Equal(code, SyncStatusText.Present(state, false).DiagnosticCode);
    }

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

    private sealed class ProbeHandler(string path, string retry) : HttpMessageHandler
    {
        internal int Calls;
        internal bool Limited = true;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ++Calls;
            var target = request.RequestUri!.Segments.Last();
            if (Limited && target == path)
            {
                var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests)
                {
                    Content = new StringContent(Environment.GetEnvironmentVariable($"SP057_PROBE_{target}") ??
                        """{"type":"about:blank","status":429,"code":"rate_limited","title":"rate_limited"}""",
                        System.Text.Encoding.UTF8, "application/problem+json")
                };
                response.Headers.TryAddWithoutValidation("Retry-After", retry);
                return Task.FromResult(response);
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(target == "readiness" ? """{"ok":true}""" :
                    """{"protocolVersion":1,"schemaVersion":1,"minimumClientVersion":"1.2.0"}""",
                    System.Text.Encoding.UTF8, "application/json")
            });
        }
    }

    [Theory]
    [InlineData("readiness")]
    [InlineData("capabilities")]
    public async Task RemediationRateLimitedProbe(string path)
    {
        var handler = new ProbeHandler(path, "40");
        using var http = new HttpClient(handler);
        var probe = new SyncServerProbe(http);
        var start = DateTimeOffset.UtcNow;
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => probe.CheckAsync("https://sync.example", default));
        Assert.Equal(HttpStatusCode.TooManyRequests, error.StatusCode);
        Assert.InRange(Assert.IsType<DateTimeOffset>(error.Data["RetryAfter"]), start.AddSeconds(40), DateTimeOffset.UtcNow.AddSeconds(40));
        async Task<VaultSyncResult> Worker(Action check, Action connected, SecurePassword.Views.History.ReviewPlan? plan, CancellationToken ct)
        {
            if ((await probe.CheckAsync("https://sync.example", ct)).Status != ServerProbeStatus.Ready)
                throw new InvalidDataException();
            connected();
            return new(0, 1, 0, null);
        }
        using (var scheduler = Create(Worker))
        {
            await scheduler.RetryAsync(default);
            Assert.Equal(Phase.Degraded, scheduler.Read().Snapshot.Phase);
        }
        handler.Limited = false;
        int calls = handler.Calls;
        using (var restarted = Create(Worker)) await restarted.RetryAsync(default);
        Assert.Equal(calls, handler.Calls);
        var file = Path.Combine(root.FullName, "policy.json");
        var policy = System.Text.Json.JsonSerializer.Deserialize(File.ReadAllBytes(file), DispatchJson.Default.DispatchPolicy)!;
        Assert.True(policy.Due >= start.AddSeconds(40));
        File.WriteAllBytes(file, System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
            policy with { Due = DateTimeOffset.UtcNow.AddSeconds(-1) }, DispatchJson.Default.DispatchPolicy));
        using var resumed = Create(Worker);
        await resumed.RetryAsync(default);
        Assert.Equal(Phase.Completed, resumed.Read().Snapshot.Phase);
        using var invalid = new HttpClient(new ProbeHandler(path, "0"));
        await Assert.ThrowsAsync<InvalidDataException>(() => new SyncServerProbe(invalid).CheckAsync("https://sync.example", default));
    }

    public void Dispose()
    {
        session.Lock();
        session.Dispose();
        root.Delete(true);
    }
}
