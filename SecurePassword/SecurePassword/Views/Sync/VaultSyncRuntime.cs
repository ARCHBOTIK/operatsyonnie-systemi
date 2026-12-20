using System.Security.Cryptography;
using System.Text.Json;
using SecurePassword.SyncStorage;
using SecurePassword.Views.History;

namespace SecurePassword.Views.Sync;

// Composition root for the isolated acceptance application. The presence of
// pairing credentials alone never opts a vault into recurring data transfer.
internal sealed class VaultSyncRuntime : IDisposable
{
    private const string Consent = "securepassword.sync-consent.v1";
    private readonly string journalPath = FileWorker.ResolvePath("sync-events.sqlite");
    private readonly SyncActivation activation;
    private readonly VaultSessionService session;
    private readonly keyManager keys;
    private readonly VaultProjection vault;
    private readonly SyncWakeEvents events;
    private readonly SecureRepository<PasswordEntry> passwords;
    private readonly SecureRepository<CardEntry> cards;
    private readonly SecureRepository<NoteEntry> notes;
    internal SyncScheduler Scheduler { get; }
    internal bool Configured => File.Exists(journalPath);

    internal VaultSyncRuntime(Window window, VaultSessionService session, keyManager keys,
        SecureRepository<PasswordEntry> passwords, SecureRepository<CardEntry> cards, SecureRepository<NoteEntry> notes)
    {
        (this.session, this.keys, this.passwords, this.cards, this.notes) = (session, keys, passwords, cards, notes);
        vault = new(passwords, cards, notes);
        activation = new(journalPath, () => SecureStorage.Default.GetAsync(Consent),
            value => SyncProtectedStorage.WriteAsync(Consent, value));
        passwords.TrackChanges = cards.TrackChanges = notes.TrackChanges = true;
        Scheduler = new(session, Context, Pending, Run, FileWorker.ResolvePath("sync-dispatch.json"));
        events = new(window, Scheduler.Request, Scheduler.Invalidate);
        passwords.LocalChanged += Edited;
        cards.LocalChanged += Edited;
        notes.LocalChanged += Edited;
    }

    private void Edited() => Scheduler.Request(WakeOrigin.LocalEdit);

    private int management;
    internal void BeginManagement()
    {
        Interlocked.Increment(ref management);
        Scheduler.Invalidate();
    }

    internal void EndManagement()
    {
        if (Interlocked.Decrement(ref management) == 0) Scheduler.Request(WakeOrigin.WindowResume);
    }

    private int Pending() => vault.Dirty + (Configured ? SyncJournal.CountWaiting(journalPath) : 0);

    private WakeContext Context()
    {
        var access = Connectivity.Current.NetworkAccess;
        bool mobile = Connectivity.Current.ConnectionProfiles.Contains(ConnectionProfile.Cellular);
        return new(Configured, session.IsAuthenticated ? session.Generation : null, false, Volatile.Read(ref management) > 0,
            true, events.Foreground, Battery.Default.EnergySaverStatus == EnergySaverStatus.On, mobile,
            false, false, access == NetworkAccess.Internet ? LinkStatus.Internet : LinkStatus.Offline, 0, true);
    }

    private static async Task<(SyncBootstrapProfile Profile, ProtectedEnrollmentState State)> Protected()
    {
        var profile = await SyncProtectedStorage.ReadProfileAsync() ?? throw new InvalidDataException();
        profile.Validate();
        var raw = await SyncProtectedStorage.ReadEnrollmentAsync() ?? throw new InvalidDataException();
        var state = JsonSerializer.Deserialize(raw, EnrollmentJson.Default.ProtectedEnrollmentState)
            ?? throw new InvalidDataException();
        if (!state.ReceiptConfirmed || state.NeedsDeviceReceipt || state.EpochKey is null ||
            state.TrustBinding != DeviceEnrollmentWorkflow.TrustBinding(profile) || state.Device == Guid.Empty)
            throw new InvalidDataException();
        return (profile, state);
    }

    private string Binding(ProtectedEnrollmentState state)
    {
        var key = DeviceEnrollmentWorkflow.Decode(state.EpochKey!, 32);
        try
        {
            return string.Join("/", state.Device, state.TrustBinding, Convert.ToHexString(SHA256.HashData(key)),
                Convert.ToHexString(SHA256.HashData(keys.GetDEK())));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private async Task<string> CurrentBinding() => Binding((await Protected()).State);

    internal async Task<(string Binding, string Prompt)> ActivationPromptAsync()
    {
        var (p, state) = await Protected();
        var saved = await SecureStorage.Default.GetAsync(Consent);
        if (!Configured && saved is not null && !saved.StartsWith("preparing:", StringComparison.Ordinal))
            throw new JournalRecoveryException();
        var prefix = saved is null ? "Только для синтетических данных." : "Продолжить прерванное подключение?";
        var prompt = p.Role == "viewer"
            ? $"Изменений на устройстве — {vault.Dirty}. Сохранить их отдельно и получать записи только для чтения?"
            : "Передавать изменения этого хранилища в подтверждённый профиль?";
        return (Binding(state), $"{prefix} {prompt}");
    }

    internal async Task EnableAsync(long generation, CancellationToken ct, string? expectedBinding = null)
    {
        var version = keys.KeyVersion;
        void Current()
        {
            ct.ThrowIfCancellationRequested();
            if (!session.IsAuthenticated || session.Generation != generation || !keys.IsDekLoaded() ||
                keys.KeyVersion != version || Volatile.Read(ref management) != 0) throw new OperationCanceledException();
        }
        Current();
        var (p, state) = await Protected();
        Current();
        var binding = Binding(state);
        if (expectedBinding is not null && expectedBinding != binding) throw new EpochChangedException();
        var journal = await activation.OpenAsync(new(new(p.Origin), p.Vault, state.Device), binding, true, CurrentBinding, Current, ct);
        journal.RequireFresh();
        Current();
        await Scheduler.RetryAsync(ct);
    }

    private async Task<VaultSyncResult> Run(Action guard, Action connected, ReviewPlan? review, CancellationToken ct)
    {
        var version = keys.KeyVersion;
        void Current()
        {
            guard();
            if (!keys.IsDekLoaded() || keys.KeyVersion != version) throw new OperationCanceledException();
        }
        var (p, state) = await Protected();
        Current();
        var journal = await activation.OpenAsync(new(new(p.Origin), p.Vault, state.Device),
            Binding(state), false, CurrentBinding, Current, ct);
        Current();
        journal.RequireFresh();
        var http = DevicePairingPage.SharedHttp;
        var hpke = DevicePairingPage.SharedHpke ?? throw new InvalidOperationException();
        string client = typeof(DevicePairingClient).Assembly.GetName().Version!.ToString(3);
        var probe = await SyncServerProbe.Default.CheckAsync(p.Origin, ct);
        if (probe.Status == ServerProbeStatus.TlsRejected) throw new HttpRequestException(HttpRequestError.SecureConnectionError);
        if (probe.Status == ServerProbeStatus.TimedOut) throw new OperationCanceledException();
        if (probe.Status == ServerProbeStatus.Unavailable) throw new HttpRequestException();
        if (probe.Status != ServerProbeStatus.Ready || probe.MinimumClientVersion is null ||
            Version.Parse(client) < probe.MinimumClientVersion) throw new InvalidDataException();
        Current();
        long? Lease() => session.IsAuthenticated && keys.KeyVersion == version && !ct.IsCancellationRequested ? session.Generation : null;
        using var engine = new DeviceEnrollmentWorkflow(http, client, hpke, SyncProtectedStorage.ReadIdentityAsync,
            SyncProtectedStorage.ReadEnrollmentAsync, SyncProtectedStorage.SaveEnrollmentAsync, Lease);
        var rotation = new DeviceRotationWorkflow(http, client, hpke, SyncProtectedStorage.ReadIdentityAsync,
            () => SecureStorage.Default.GetAsync(SyncProtectedStorage.Rotation),
            value => SyncProtectedStorage.WriteAsync(SyncProtectedStorage.Rotation, value),
            (profile, token) => engine.CredentialAsync(profile, token), Lease);
        if (p.Role == "owner" && await rotation.ResumeOwnerAsync(p, state.Device, engine, ct) ||
            await rotation.CheckDeviceAsync(p, state.Device, engine, ct) ||
            await SyncProtectedStorage.ReadProfileAsync() != p)
            throw new EpochChangedException();

        var rights = await engine.EnrollAsync(p, ct);
        var epoch = engine.Active ?? throw new InvalidDataException();
        if (rights.Device != state.Device || rights.Epoch != p.Epoch) throw new InvalidDataException();
        Current();
        connected();
        async Task<string> Bearer(CancellationToken token)
        {
            Current();
            if (await SyncProtectedStorage.ReadProfileAsync() != p ||
                await SecureStorage.Default.GetAsync(SyncProtectedStorage.Rotation) is not (null or "null"))
                throw new EpochChangedException();
            var value = await engine.CredentialAsync(p, token) ?? throw new UnauthorizedAccessException();
            Current();
            return value;
        }
        NonceWriterSession? writer = null;
        async Task<byte[]> Reserve(CancellationToken token)
        {
            Current();
            if (writer is null)
            {
                writer = DevicePairingPage.CreateWriter(p, rights.Device, epoch);
                await writer.OpenAsync(p, rights.Device, epoch, async t => await Bearer(t), token);
            }
            return await writer.ReserveAsync(token);
        }

        using var channel = new HttpSyncChannel(journal.Scope, epoch.Epoch, client, Bearer);
        var sync = new VaultSync(journal, channel, vault, epoch, rights.Rights.Contains("write") ? Reserve : null, Current);
        return await sync.RunAsync(ct, review);
    }

    public void Dispose()
    {
        passwords.LocalChanged -= Edited;
        cards.LocalChanged -= Edited;
        notes.LocalChanged -= Edited;
        events.Dispose();
        Scheduler.Dispose();
    }
}
