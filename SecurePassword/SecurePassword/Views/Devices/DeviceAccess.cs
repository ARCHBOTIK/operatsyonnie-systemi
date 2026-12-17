namespace SecurePassword.Views.Devices;

internal enum DeviceState { Active, Revoked }
internal enum DevicePlatform { Android, Windows, Other }
internal enum RetireStatus { Accepted, Stale, Rejected }
internal sealed record DeviceRow(string Handle, string DisplayName, DevicePlatform Platform, DateTimeOffset? LastSync, DeviceState State,
    string? Role = null, string? SigningFingerprint = null, string? RecipientFingerprint = null);
internal sealed record RecipientReview(Guid Vault, uint Epoch, long Generation, string SnapshotDigest, string? OwnerDigest = null)
{
    internal RecipientReview? Confirm(string? input) => input is {Length:64} && input.All(char.IsAsciiHexDigit)
        ? this with {OwnerDigest=input.ToLowerInvariant()} : null;
}
internal sealed record DeviceSnapshot(long Generation, IReadOnlyList<DeviceRow> Devices, RecipientReview? Review = null);
internal sealed record RetirePlan(long ReviewedGeneration, string Handle, string DisplayName, bool RequiresRecovery, RecipientReview? Review = null);

internal static class DeviceAccess
{
    internal static RetirePlan? Plan(DeviceSnapshot snapshot, string handle)
    {
        if (snapshot.Generation < 0 || string.IsNullOrEmpty(handle)
            || snapshot.Devices.Select(x => x.Handle).Distinct(StringComparer.Ordinal).Count() != snapshot.Devices.Count)
            return null;
        var target = snapshot.Devices.SingleOrDefault(x => x.Handle == handle);
        return target is not { State: DeviceState.Active } ? null
            : new(snapshot.Generation, target.Handle, SafeName(target.DisplayName),
                  snapshot.Devices.Count(x => x.State == DeviceState.Active) == 1, snapshot.Review);
    }

    internal static bool MaySubmit(RetirePlan plan, DeviceSnapshot latest, bool confirmed) =>
        confirmed && !plan.RequiresRecovery && Plan(latest,plan.Handle) ==
            (plan.Review is null ? plan : plan with {Review=plan.Review with {OwnerDigest=null}});

    internal static string SafeName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "Устройство без имени";
        var safe = string.Concat(value.Where(c => !char.IsControl(c)
            && char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format).Take(64)).Trim();
        return safe.Length > 0 ? safe : "Устройство без имени";
    }
}

// A per-vault adapter must use an authenticated channel and compare the reviewed
// generation on the server in the same transaction as the revoke/rotation decision.
internal interface IDeviceAccessSource
{
    Task<DeviceSnapshot> ReadAsync(CancellationToken ct);
    Task<RetireStatus> RetireAsync(RetirePlan plan, CancellationToken ct);
}
internal interface IKeyRotationSource
{
    Task<RetireStatus> RotateAsync(RecipientReview review,CancellationToken ct);
}
