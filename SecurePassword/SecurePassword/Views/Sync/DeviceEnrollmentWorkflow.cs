using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecurePassword.SyncStorage;

namespace SecurePassword.Views.Sync;

// Provisioned out of band and explicitly confirmed locally. Never learned from
// an offer, API approval, ordinary preferences, backup or redirect.
internal sealed record SyncBootstrapProfile(string Origin, Guid Vault, Guid OwnerDevice, string OwnerRecipientKey,
    uint Epoch, string Role, string NonceOrigin, string AuthorityId, uint KeyBudget)
{
    internal PairingOrigin Validate()
    {
        var scope = PairingOrigin.Parse(Origin, Vault);
        if (scope.Origin != Origin || OwnerDevice == Guid.Empty || Epoch is 0 or > int.MaxValue ||
            Role is not ("viewer" or "editor" or "owner") || KeyBudget == 0 ||
            !Guid.TryParseExact(AuthorityId, "D", out var authority) || authority == Guid.Empty || authority.ToString("D") != AuthorityId)
            throw new InvalidDataException("Invalid trusted bootstrap profile.");
        DeviceEnrollmentWorkflow.Decode(OwnerRecipientKey, 32);
        if (PairingOrigin.Parse(NonceOrigin, Vault).Origin != NonceOrigin) throw new InvalidDataException("Invalid authority origin.");
        return scope;
    }
}
internal sealed record EnrollmentPacket(Guid RequestId, Guid Device, uint Epoch, string Packet);
internal sealed record ReceiptProof(string Origin, Guid Vault, Guid RequestId, uint Epoch, string Secret, string EnrollmentToken, string Signature);
internal sealed record ReceiptAccepted(Guid RequestId, Guid DeviceId, long ExpiresAt);
internal sealed record EnrollDeviceBody(Guid DeviceId, string DeviceBinding, int SchemaVersion = 1);
internal sealed record EnrollDeviceResult(Guid DeviceId, Guid EnrollmentId);
internal sealed record CredentialRequest(string Origin, Guid Vault, Guid Device, uint Epoch, Guid RequestId, string TokenHash);
internal sealed record CredentialChallenge(string Origin, Guid Vault, Guid Device, uint Epoch, Guid RequestId,
    string TokenHash, Guid ChallengeId, string Challenge, long ExpiresAt);
internal sealed record CredentialProof(string Origin, Guid Vault, Guid Device, uint Epoch, Guid RequestId,
    string TokenHash, Guid ChallengeId, string Challenge, long ExpiresAt, string Token, string Signature);
internal sealed record CredentialAccepted(Guid Device, Guid Vault, uint Epoch, string[] Rights, long ExpiresAt);
internal sealed class EnrollmentExpiredException : Exception { }
internal sealed record ProtectedEnrollmentState(Guid RequestId, Guid Device, uint Epoch, string Packet,
    string EnrollmentToken, Guid EnrollmentIdempotency, Guid? EnrollmentId, string CandidateToken,
    Guid CredentialRequestId, string? ActiveToken = null, CredentialAccepted? Credential = null)
{
    public string? EpochKey { get; init; }
    public bool ReceiptConfirmed { get; init; }
    public bool ExpiredWithoutGrant { get; init; }
    public long ChallengeExpiresAt { get; init; }
    public string? TrustBinding { get; init; }
    public SyncBootstrapProfile? ActiveProfile { get; init; }
    public string? BootstrapBinding { get; init; }
    public AuthorityRecovery? ConfirmedRecovery { get; init; }
    public string? PendingRotationToken { get; init; }
    public string? PendingRotationKeyId { get; init; }
    public bool TrustedGenesis { get; init; }
    // A committed devices response may have been lost. Obtain its exact
    // idempotent receipt before trying to authenticate any control request.
    [JsonIgnore] internal bool NeedsDeviceReceipt => !TrustedGenesis && EnrollmentId is null;
    public override string ToString() => "[protected enrollment state]";
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow)]
[JsonSerializable(typeof(SyncBootstrapProfile))]
[JsonSerializable(typeof(EnrollmentPacket))]
[JsonSerializable(typeof(ReceiptProof))]
[JsonSerializable(typeof(ReceiptAccepted))]
[JsonSerializable(typeof(EnrollDeviceBody))]
[JsonSerializable(typeof(EnrollDeviceResult))]
[JsonSerializable(typeof(CredentialRequest))]
[JsonSerializable(typeof(CredentialChallenge))]
[JsonSerializable(typeof(CredentialProof))]
[JsonSerializable(typeof(CredentialAccepted))]
[JsonSerializable(typeof(ProtectedEnrollmentState))]
internal sealed partial class EnrollmentJson : JsonSerializerContext { }

// Owns unwrapped material for ONE unlocked generation. This array is never
// persisted. Recovery material is handled only by the protected-store adapter.
internal sealed class ActiveSyncEpoch : IDisposable
{
    private readonly object gate = new();
    private byte[]? key;
    internal uint Epoch { get; }
    internal string KeyCommitment { get; }
    private readonly Func<long?> generation;
    private readonly long lease;
    internal ActiveSyncEpoch(byte[] value, uint epoch, Func<long?> generation, long lease)
    {
        if (value.Length != 32 || epoch == 0) throw new ArgumentException();
        key = value.ToArray(); Epoch = epoch; this.generation = generation; this.lease = lease;
        KeyCommitment = Convert.ToHexStringLower(SHA256.HashData(key));
    }
    internal void RequireCurrent()
    {
        lock (gate) if (key is null || generation() != lease) { Dispose(); throw new InvalidOperationException("Vault session changed."); }
    }
    internal void WithKey(EpochKeyAction action)
    {
        lock (gate) { RequireCurrent(); action(key!); RequireCurrent(); }
    }
    public void Dispose() { lock (gate) { if (key is not null) CryptographicOperations.ZeroMemory(key); key = null; } }
}
internal delegate void EpochKeyAction(ReadOnlySpan<byte> key);

internal sealed class DeviceEnrollmentWorkflow(HttpClient http, string clientVersion, IAuthenticatedHpke hpke,
    Func<Task<string?>> readIdentity, Func<Task<string?>> readState, Func<string, Task> saveState,
    Func<long?> generation) : IDisposable
{
    private static readonly SemaphoreSlim gate = new(1, 1);
    private ActiveSyncEpoch? active;
    internal ActiveSyncEpoch? Active => active;
    internal async Task<string?> CredentialAsync(SyncBootstrapProfile p, CancellationToken ct)
    {
        var lease = generation() ?? throw new InvalidOperationException("Vault is locked.");
        var local = await Identity(p, lease, ct).ConfigureAwait(false);
        var json = await readState().ConfigureAwait(false) ?? throw new InvalidDataException("Credential unavailable.");
        Check(lease, ct);
        var state = JsonSerializer.Deserialize(json, EnrollmentJson.Default.ProtectedEnrollmentState) ?? throw new InvalidDataException();
        ValidateState(state, local, p);
        if (state.Credential is null || state.Credential.ExpiresAt <= Now + 30_000)
        {
            await RefreshAsync(p, ct).ConfigureAwait(false);
            json = await readState().ConfigureAwait(false) ?? throw new InvalidDataException();
            state = JsonSerializer.Deserialize(json, EnrollmentJson.Default.ProtectedEnrollmentState) ?? throw new InvalidDataException();
        }
        Check(lease, ct); ValidateState(state, local, p);
        if (state.ActiveToken is null || state.Credential?.Epoch != p.Epoch || state.Credential.ExpiresAt <= Now)
            throw new InvalidDataException("Credential expired or unavailable.");
        Decode(state.ActiveToken, 32);
        return state.ActiveToken;
    }
    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    internal static byte[] Decode(string value, int bytes)
    {
        if (!Base64Url.IsValid(value, out var length) || length != bytes) throw new InvalidDataException("Invalid key encoding.");
        var decoded = Base64Url.DecodeFromChars(value);
        if (Base64Url.EncodeToString(decoded) != value) throw new InvalidDataException("Noncanonical key encoding.");
        return decoded;
    }
    private static string Token() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
    internal static string TrustBinding(SyncBootstrapProfile p) => Convert.ToHexStringLower(SHA256.HashData(
        JsonSerializer.SerializeToUtf8Bytes(p, EnrollmentJson.Default.SyncBootstrapProfile)));
    internal static SyncBootstrapProfile ResolveProfile(SyncBootstrapProfile bootstrap, string? json)
    {
        bootstrap.Validate();
        if (json is null) return bootstrap;
        var state = JsonSerializer.Deserialize(json, EnrollmentJson.Default.ProtectedEnrollmentState) ?? throw new InvalidDataException();
        if (state.ActiveProfile is not { } next) return bootstrap;
        next.Validate();
        var trusted=bootstrap;
        if(state.ConfirmedRecovery is {} recovery)
        {
            recovery.Validate(bootstrap with {Epoch=recovery.Previous.Epoch,AuthorityId=recovery.PreviousAuthorityId,
                KeyBudget=recovery.Previous.Budget},state.Device,recovery.Previous.KeyId);
            if(recovery.Previous.Epoch<bootstrap.Epoch||recovery.Next.Epoch>next.Epoch)throw new InvalidDataException();
            trusted=bootstrap with {AuthorityId=recovery.AuthorityId};
        }
        if (state.BootstrapBinding != TrustBinding(bootstrap) || !SameTrust(trusted,next) || next.Epoch < bootstrap.Epoch ||
            state.Epoch != next.Epoch || state.TrustBinding != TrustBinding(next)) throw new InvalidDataException("Invalid protected epoch adoption.");
        return next;
    }
    private static bool SameTrust(SyncBootstrapProfile a, SyncBootstrapProfile b) =>
        a.Origin==b.Origin && a.Vault==b.Vault && a.OwnerDevice==b.OwnerDevice && a.OwnerRecipientKey==b.OwnerRecipientKey &&
        a.Role==b.Role && a.NonceOrigin==b.NonceOrigin && a.AuthorityId==b.AuthorityId;
    internal async Task AdoptRotationAsync(SyncBootstrapProfile previous, SyncBootstrapProfile next, byte[] key, string commitment,
        CancellationToken ct,AuthorityRecovery? recovery=null)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var lease=generation() ?? throw new InvalidOperationException("Vault is locked.");
            if (!SameTrust(previous,next) || next.Epoch!=previous.Epoch+1 || key.Length!=32 ||
                Convert.ToHexStringLower(SHA256.HashData(key))!=commitment) throw new InvalidDataException("Rotation key mismatch.");
            var local=await Identity(previous,lease,ct).ConfigureAwait(false);
            using var signing=SigningKey(local);
            var json=await readState().ConfigureAwait(false) ?? throw new InvalidDataException(); Check(lease,ct);
            var state=JsonSerializer.Deserialize(json,EnrollmentJson.Default.ProtectedEnrollmentState) ?? throw new InvalidDataException();
            ValidateState(state,local,previous);
            var old=Decode(state.EpochKey??throw new InvalidDataException(),32);
            string prior;
            try {prior=Convert.ToHexStringLower(SHA256.HashData(old));}
            finally {CryptographicOperations.ZeroMemory(old);}
            if(prior==commitment)throw new InvalidDataException("A new epoch requires an independent key.");
            if(recovery is not null)
            {
                recovery.Validate(previous,state.Device,prior);
                if(recovery.Next!=new EpochBinding(next.Vault,next.Epoch,commitment,next.KeyBudget))throw new InvalidDataException();
                next=next with {AuthorityId=recovery.AuthorityId};
            }
            // A 403 on the old control channel alone is not activation proof.
            // Keep the old control state intact until the new epoch accepts a
            // fresh device proof. The candidate survives a lost register reply.
            if(state.PendingRotationKeyId is not null&&state.PendingRotationKeyId!=commitment)throw new InvalidDataException();
            state=state with {PendingRotationToken=state.PendingRotationToken??Token(),PendingRotationKeyId=commitment};
            await Save(state,lease,ct).ConfigureAwait(false);
            state=state with {Epoch=next.Epoch,EpochKey=Base64Url.EncodeToString(key),TrustBinding=TrustBinding(next),
                BootstrapBinding=state.BootstrapBinding??TrustBinding(previous),ActiveProfile=next,CandidateToken=state.PendingRotationToken!,
                PendingRotationToken=null,PendingRotationKeyId=null,ConfirmedRecovery=recovery??state.ConfirmedRecovery,
                CredentialRequestId=Guid.NewGuid(),ActiveToken=null,Credential=null,ChallengeExpiresAt=0};
            await Register(next,state,signing,lease,ct,adopting:true).ConfigureAwait(false);
            Check(lease,ct);active?.Dispose();active=new ActiveSyncEpoch(key,next.Epoch,generation,lease);
        }
        catch {Dispose();throw;}
        finally {gate.Release();}
    }
    private static string HashToken(string token) => Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(token)));
    private void Check(long lease, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (generation() != lease) { Dispose(); throw new InvalidOperationException("Vault session changed."); }
    }
    private async Task Save(ProtectedEnrollmentState state, long lease, CancellationToken ct)
    {
        Check(lease, ct);
        await saveState(JsonSerializer.Serialize(state, EnrollmentJson.Default.ProtectedEnrollmentState)).ConfigureAwait(false);
        Check(lease, ct);
    }
    private async Task<LocalPairingRequest> Identity(SyncBootstrapProfile profile, long lease, CancellationToken ct)
    {
        Check(lease, ct);
        var json = await readIdentity().ConfigureAwait(false) ?? throw new InvalidDataException("Protected identity is unavailable.");
        Check(lease, ct);
        var local = JsonSerializer.Deserialize(json, PairingJson.Default.LocalPairingRequest) ?? throw new InvalidDataException();
        if (local.Origin != profile.Origin || local.Vault != profile.Vault || local.Id == Guid.Empty ||
            local.RecipientKey is null || local.RecipientPrivateKey is null || local.Challenge?.Version != 2)
            throw new InvalidDataException("Protected identity scope mismatch.");
        return local;
    }
    internal static ECDsa SigningKey(LocalPairingRequest local)
    {
        var bytes = Convert.FromBase64String(local.PrivateKey);
        var key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(bytes, out var consumed);
            if (consumed != bytes.Length || key.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value ||
                DevicePairingClient.PublicKey(key) != local.Challenge!.PublicKey) throw new InvalidDataException("Device key mismatch.");
            return key;
        }
        catch { key.Dispose(); throw; }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
    internal static string Sign(ECDsa key, params string[] fields) => Base64Url.EncodeToString(key.SignData(
        Encoding.ASCII.GetBytes(string.Join('\n', fields)), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    internal async Task<bool> FinishExpiredAsync(SyncBootstrapProfile profile, Func<Task<bool>> confirm,
        Func<Task> removeIdentity, Func<Task> removeEnrollment, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var lease = generation() ?? throw new InvalidOperationException("Vault is locked.");
            var saved = await readState().ConfigureAwait(false) ?? throw new InvalidDataException();
            var state = JsonSerializer.Deserialize(saved, EnrollmentJson.Default.ProtectedEnrollmentState)
                ?? throw new InvalidDataException();
            if (!state.ExpiredWithoutGrant || !state.NeedsDeviceReceipt || !state.ReceiptConfirmed ||
                state.TrustBinding != TrustBinding(profile) || state.EpochKey is not null ||
                state.Credential is not null || state.ActiveToken is not null || profile.Role == "owner")
                throw new InvalidDataException();
            var identity = await readIdentity().ConfigureAwait(false);
            if (identity is not null) ValidateState(state, await Identity(profile, lease, ct).ConfigureAwait(false), profile);
            Check(lease, ct);
            if (!await confirm().ConfigureAwait(false)) return false;
            if (await readState().ConfigureAwait(false) != saved || await readIdentity().ConfigureAwait(false) != identity)
                throw new InvalidDataException();
            Check(lease, ct);
            // Keep the terminal marker until the identity is gone. An interrupted
            // cleanup can be explicitly resumed even if identity is already absent.
            if (identity is not null) await removeIdentity().ConfigureAwait(false);
            if (await readIdentity().ConfigureAwait(false) is not null || await readState().ConfigureAwait(false) != saved)
                throw new InvalidDataException();
            Check(lease, ct);
            await removeEnrollment().ConfigureAwait(false);
            if (await readState().ConfigureAwait(false) is not null) throw new InvalidDataException();
            Check(lease, ct);
            return true;
        }
        finally { gate.Release(); }
    }

    internal async Task<CredentialAccepted> EnrollAsync(SyncBootstrapProfile profile, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var scope = profile.Validate(); var lease = generation() ?? throw new InvalidOperationException("Vault is locked.");
            var local = await Identity(profile, lease, ct).ConfigureAwait(false);
            using var signing = SigningKey(local);
            var existing = await readState().ConfigureAwait(false);
            Check(lease, ct);
            var recovery = existing is null ? null : JsonSerializer.Deserialize(existing, EnrollmentJson.Default.ProtectedEnrollmentState);
            if (recovery?.ExpiredWithoutGrant == true) throw new EnrollmentExpiredException();
            if (recovery is { ReceiptConfirmed: true, EpochKey: not null })
            {
                ValidateState(recovery, local, profile);
                var protectedKey = Decode(recovery.EpochKey, 32);
                try { return await Complete(profile, recovery, local.Challenge!.PublicKey, signing, protectedKey, lease, ct).ConfigureAwait(false); }
                finally { CryptographicOperations.ZeroMemory(protectedKey); }
            }
            var challenge = local.Challenge!;
            var recipient = Convert.FromBase64String(local.RecipientPrivateKey!);
            byte[]? clear = null;
            try
            {
                if (Base64Url.EncodeToString(hpke.PublicKey(recipient)) != local.RecipientKey || challenge.RecipientKey != local.RecipientKey)
                    throw new InvalidDataException("Recipient identity mismatch.");
                var pairing = new DevicePairingClient(http, clientVersion);
                var status = await pairing.ProveAsync(scope, challenge, signing, ct, local.RecipientKey).ConfigureAwait(false);
                Check(lease, ct);
                if (status.State != "approval_recorded") throw new InvalidDataException("Owner approval unavailable.");
                var proofSignature = DevicePairingClient.Sign(signing, "receiver-proof", challenge);
                var packet = await Send<EnrollmentPacket>(profile, "pairing/packet",
                    new PairingProofRequest(2, profile.Origin, profile.Vault, local.Id, proofSignature), null, lease, ct).ConfigureAwait(false);
                if (packet.RequestId != local.Id || packet.Device == Guid.Empty || packet.Epoch != profile.Epoch)
                    throw new InvalidDataException("Epoch offer scope mismatch.");
                var context = new PairingEpochScope(profile.Origin, profile.Vault, local.Id, challenge.Challenge,
                    challenge.ExpiresAt, profile.OwnerDevice, profile.Epoch, DevicePairingClient.Fingerprint(challenge.PublicKey, local.RecipientKey));
                clear = new PairingEpochBox(hpke).OpenWithReceipt(context, Decode(profile.OwnerRecipientKey, 32), recipient, Decode(packet.Packet, 112));
                if (clear.Length != 64) throw new CryptographicException("Invalid epoch receipt.");
                Check(lease, ct);
                var saved = await readState().ConfigureAwait(false);
                Check(lease, ct);
                var state = saved is null ? new ProtectedEnrollmentState(local.Id, packet.Device, packet.Epoch, packet.Packet,
                    Token(), Guid.NewGuid(), null, Token(), Guid.NewGuid()) { TrustBinding = TrustBinding(profile) } :
                    JsonSerializer.Deserialize(saved, EnrollmentJson.Default.ProtectedEnrollmentState) ?? throw new InvalidDataException();
                ValidateState(state, local, profile);
                if (state.RequestId != local.Id || state.Device != packet.Device || state.Epoch != profile.Epoch || state.Packet != packet.Packet)
                    throw new InvalidDataException("Protected enrollment state mismatch; explicit new enrollment required.");
                Decode(state.EnrollmentToken, 32); Decode(state.CandidateToken, 32);
                await Save(state, lease, ct).ConfigureAwait(false); // Tokens/idempotency survive a lost first response.
                var secret = Base64Url.EncodeToString(clear.AsSpan(32));
                var receipt = await Send<ReceiptAccepted>(profile, "pairing/receipt", new ReceiptProof(profile.Origin, profile.Vault,
                    local.Id, profile.Epoch, secret, state.EnrollmentToken, Sign(signing, "SecurePassword pairing receipt", "2", profile.Origin,
                    profile.Vault.ToString("D"), local.Id.ToString("D"), profile.Epoch.ToString(CultureInfo.InvariantCulture), secret, HashToken(state.EnrollmentToken))),
                    null, lease, ct).ConfigureAwait(false);
                if (receipt.RequestId != local.Id || receipt.DeviceId != state.Device || receipt.ExpiresAt <= Now || receipt.ExpiresAt > challenge.ExpiresAt)
                    throw new InvalidDataException("Enrollment receipt mismatch.");
                // This entire object is written only through the protected-store
                // adapter. An unwrapped key is never written to ordinary files/settings.
                state = state with { EpochKey = Base64Url.EncodeToString(clear.AsSpan(0, 32)), ReceiptConfirmed = true };
                await Save(state, lease, ct).ConfigureAwait(false);
                return await Complete(profile, state, challenge.PublicKey, signing, clear.AsMemory(0, 32), lease, ct).ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(recipient); if (clear is not null) CryptographicOperations.ZeroMemory(clear); }
        }
        catch { Dispose(); throw; }
        finally { gate.Release(); }
    }
    internal async Task<CredentialAccepted> RefreshAsync(SyncBootstrapProfile profile, CancellationToken ct)
    {
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            profile.Validate(); var lease = generation() ?? throw new InvalidOperationException("Vault is locked.");
            var local = await Identity(profile, lease, ct).ConfigureAwait(false);
            using var signing = SigningKey(local);
            var json = await readState().ConfigureAwait(false) ?? throw new InvalidDataException("No protected enrollment.");
            Check(lease, ct);
            var state = JsonSerializer.Deserialize(json, EnrollmentJson.Default.ProtectedEnrollmentState) ?? throw new InvalidDataException();
            ValidateState(state, local, profile);
            if ((state.EnrollmentId is null&&!state.TrustedGenesis) || state.Epoch != profile.Epoch || state.RequestId != local.Id || state.Device == Guid.Empty)
                throw new InvalidDataException("Enrollment or epoch unavailable.");
            // Preserve previous active credential until the new proof succeeds.
            if (state.CandidateToken == state.ActiveToken)
                state = state with { CandidateToken = Token(), CredentialRequestId = Guid.NewGuid(), ChallengeExpiresAt = 0 };
            else if (state.ChallengeExpiresAt > 0 && state.ChallengeExpiresAt <= Now)
                state = state with { CandidateToken = Token(), CredentialRequestId = Guid.NewGuid(), ChallengeExpiresAt = 0 };
            await Save(state, lease, ct).ConfigureAwait(false);
            return await Register(profile, state, signing, lease, ct).ConfigureAwait(false);
        }
        catch { Dispose(); throw; }
        finally { gate.Release(); }
    }
    private static void ValidateState(ProtectedEnrollmentState state, LocalPairingRequest local, SyncBootstrapProfile profile)
    {
        if (state.RequestId != local.Id || state.Device == Guid.Empty || state.Epoch != profile.Epoch ||
            state.EnrollmentIdempotency == Guid.Empty || state.CredentialRequestId == Guid.Empty || state.TrustBinding != TrustBinding(profile))
            throw new InvalidDataException("Protected state mismatch.");
        if(state.TrustedGenesis&&(profile.Role!="owner"||state.Device!=profile.OwnerDevice))throw new InvalidDataException("Invalid trusted genesis state.");
        Decode(state.EnrollmentToken, 32); Decode(state.CandidateToken, 32);
    }
    private async Task<CredentialAccepted> Complete(SyncBootstrapProfile p, ProtectedEnrollmentState state, string publicKey,
        ECDsa signing, ReadOnlyMemory<byte> epochKey, long lease, CancellationToken ct)
    {
        if(state.NeedsDeviceReceipt)
        {
            EnrollDeviceResult enrolled;
            try
            {
                enrolled = await Send<EnrollDeviceResult>(p, $"vaults/{p.Vault:D}/devices", new EnrollDeviceBody(state.Device, publicKey),
                    state.EnrollmentToken, lease, ct, state.EnrollmentIdempotency).ConfigureAwait(false);
            }
            catch (EnrollmentExpiredException)
            {
                await Save(state with { ExpiredWithoutGrant = true, EpochKey = null }, lease, ct).ConfigureAwait(false);
                throw;
            }
            if (enrolled.DeviceId != state.Device || enrolled.EnrollmentId == Guid.Empty) throw new InvalidDataException("Enrollment identity changed.");
            state = state with { EnrollmentId = enrolled.EnrollmentId };
        }
        // A restart never trusts the cached expiry/rights as current authorization.
        if (state.ChallengeExpiresAt > 0 && state.ChallengeExpiresAt <= Now &&
            (state.CandidateToken != state.ActiveToken || state.Credential is null || state.Credential.ExpiresAt <= Now + 30_000))
            state = state with { CandidateToken = Token(), CredentialRequestId = Guid.NewGuid(), ChallengeExpiresAt = 0 };
        else if (state.CandidateToken == state.ActiveToken)
            state = state with { CredentialRequestId = Guid.NewGuid(), ChallengeExpiresAt = 0 };
        await Save(state, lease, ct).ConfigureAwait(false);
        var accepted = await Register(p, state, signing, lease, ct).ConfigureAwait(false);
        Check(lease, ct);
        var owned = epochKey.ToArray();
        try { active?.Dispose(); active = new ActiveSyncEpoch(owned, p.Epoch, generation, lease); }
        finally { CryptographicOperations.ZeroMemory(owned); }
        Check(lease, ct);
        return accepted;
    }
    private async Task<CredentialAccepted> Register(SyncBootstrapProfile p, ProtectedEnrollmentState state, ECDsa key, long lease, CancellationToken ct,bool adopting=false)
    {
        var tokenHash = HashToken(state.CandidateToken);
        var challenge = await Send<CredentialChallenge>(p, "credentials/challenge", new CredentialRequest(p.Origin, p.Vault,
            state.Device, p.Epoch, state.CredentialRequestId, tokenHash), null, lease, ct).ConfigureAwait(false);
        if (challenge.Origin != p.Origin || challenge.Vault != p.Vault || challenge.Device != state.Device || challenge.Epoch != p.Epoch ||
            challenge.RequestId != state.CredentialRequestId || challenge.TokenHash != tokenHash || challenge.ChallengeId == Guid.Empty ||
            challenge.ExpiresAt <= Now || challenge.ExpiresAt > Now + 60_000) throw new InvalidDataException("Credential challenge mismatch.");
        Decode(challenge.Challenge, 32);
        state = state with { ChallengeExpiresAt = challenge.ExpiresAt };
        if(!adopting)await Save(state, lease, ct).ConfigureAwait(false);
        var signature = Sign(key, "SecurePassword device credential", "1", p.Origin, p.Vault.ToString("D"), state.Device.ToString("D"),
            p.Epoch.ToString(CultureInfo.InvariantCulture), challenge.ChallengeId.ToString("D"), challenge.Challenge,
            challenge.ExpiresAt.ToString(CultureInfo.InvariantCulture), tokenHash, state.CredentialRequestId.ToString("D"));
        var accepted = await Send<CredentialAccepted>(p, "credentials/register", new CredentialProof(p.Origin, p.Vault, state.Device, p.Epoch,
            state.CredentialRequestId, tokenHash, challenge.ChallengeId, challenge.Challenge, challenge.ExpiresAt, state.CandidateToken, signature),
            null, lease, ct).ConfigureAwait(false);
        var allowed = p.Role == "viewer" ? new[] { "ack", "read" } : new[] { "ack", "read", "write" };
        if (accepted.Device != state.Device || accepted.Vault != p.Vault || accepted.Epoch != p.Epoch || accepted.ExpiresAt <= Now ||
            accepted.ExpiresAt > Now + 5 * 60_000 || accepted.Rights is null || !accepted.Rights.Order().SequenceEqual(allowed))
            throw new InvalidDataException("Credential scope mismatch.");
        await Save(state with { ActiveToken = state.CandidateToken, Credential = accepted }, lease, ct).ConfigureAwait(false);
        return accepted;
    }
    private async Task<T> Send<T>(SyncBootstrapProfile p, string route, object body, string? token, long lease, CancellationToken ct, Guid? idempotency = null) where T : class
    {
        Check(lease, ct);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct); timeout.CancelAfter(TimeSpan.FromSeconds(12));
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(new Uri(p.Origin), "/sync/v1/" + route));
        var metadata = EnrollmentJson.Default.GetTypeInfo(body.GetType()) ?? PairingJson.Default.GetTypeInfo(body.GetType()) ?? throw new InvalidOperationException();
        request.Content = JsonContent.Create(body, metadata);
        request.Headers.Add("X-SecurePassword-Client-Version", clientVersion);
        if (token is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (idempotency is not null) request.Headers.Add("Idempotency-Key", idempotency.Value.ToString("D"));
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
        Check(lease, ct);
        if (response.StatusCode == HttpStatusCode.Gone && body is EnrollDeviceBody && idempotency is not null &&
            (await HttpSyncChannel.ReadProblemAsync(response, timeout.Token).ConfigureAwait(false)).Code == "enrollment_expired")
            throw new EnrollmentExpiredException();
        if (response.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.Created)) throw await PairingHttpException.FromAsync(response,timeout.Token).ConfigureAwait(false);
        // Existing bounded JSON parser expects 200; 201 has the identical bounded representation.
        response.StatusCode = HttpStatusCode.OK;
        using var json = await SyncServerProbe.ReadBoundedJsonAsync(response, timeout.Token).ConfigureAwait(false);
        Check(lease, ct);
        return json?.RootElement.Deserialize(typeof(T), EnrollmentJson.Default) as T ?? throw new InvalidDataException("Invalid enrollment response.");
    }
    public void Dispose() { active?.Dispose(); active = null; }
}
