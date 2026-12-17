using System.Collections.ObjectModel;

namespace SecurePassword.Views.History;

internal enum RecordKind { Password, Card, Note }
internal enum VersionSource { ThisDevice, Android, Windows, Other }
internal enum RecordField { Title, Login, Password, Website, CardNumber, Cardholder, Expiry, SecurityCode, Note, BankName, SecretSchedule }
internal enum ReviewAction { KeepVersion, MergeFields, RestoreVersion }
internal sealed record RedactedVersion(Guid Revision, VersionSource Source, DateTimeOffset? DeviceTime, bool Deleted,
    IReadOnlyList<RecordField> ProvidedFields, IReadOnlyList<RecordField>? DiffFromFirstCurrent = null);
internal sealed record ReviewSnapshot(Guid Record, RecordKind Kind, IReadOnlyList<Guid> Heads, IReadOnlyList<RedactedVersion> Versions);
internal sealed record ReviewPlan(Guid Record, RecordKind Kind, IReadOnlyList<Guid> ReviewedHeads, ReviewAction Action,
    Guid? Version, IReadOnlyDictionary<RecordField,Guid> FieldOrigins);

internal static class ConflictReview
{
    internal static IReadOnlyList<RecordField> Fields(RecordKind kind) => kind switch
    {
        RecordKind.Password => [RecordField.Title,RecordField.Login,RecordField.Password,RecordField.Website,RecordField.SecretSchedule],
        RecordKind.Card => [RecordField.Title,RecordField.CardNumber,RecordField.Cardholder,RecordField.Expiry,RecordField.SecurityCode,RecordField.BankName,RecordField.SecretSchedule],
        RecordKind.Note => [RecordField.Title,RecordField.Note,RecordField.SecretSchedule],
        _ => []
    };

    internal static ReviewPlan Make(ReviewSnapshot snapshot, ReviewAction action, Guid? version = null,
        IReadOnlyDictionary<RecordField,Guid>? selected = null)
    {
        if (snapshot.Record == Guid.Empty || !Enum.IsDefined(action) || !Enum.IsDefined(snapshot.Kind)
            || snapshot.Heads.Count == 0 || snapshot.Heads.Distinct().Count() != snapshot.Heads.Count
            || snapshot.Versions.Any(x => x.Revision == Guid.Empty)
            || snapshot.Versions.Select(x => x.Revision).Distinct().Count() != snapshot.Versions.Count)
            throw new InvalidOperationException("Список версий недействителен.");
        var revisions = snapshot.Versions.ToDictionary(x => x.Revision);
        if (!snapshot.Heads.All(revisions.ContainsKey)) throw new InvalidOperationException("Не все версии загружены.");
        var heads = snapshot.Heads.Select(h => revisions[h]).ToArray();
        if (action == ReviewAction.MergeFields)
        {
            if (version.HasValue || selected is null || heads.Length < 2 || heads.Any(x => x.Deleted)
                || !selected.Keys.SequenceEqual(selected.Keys.Distinct())
                || !selected.Keys.ToHashSet().SetEquals(Fields(snapshot.Kind))
                || selected.Any(x => !snapshot.Heads.Contains(x.Value)
                    || !revisions[x.Value].ProvidedFields.Contains(x.Key)))
                throw new InvalidOperationException("Нужно явно выбрать источник каждого поля среди текущих версий без удаления.");
        }
        else
        {
            if (selected is {Count: >0} || !version.HasValue || !revisions.TryGetValue(version.Value,out var choice)
                || action == ReviewAction.KeepVersion && (!snapshot.Heads.Contains(version.Value) || heads.Length < 2)
                || action == ReviewAction.RestoreVersion && (choice.Deleted || snapshot.Heads.Contains(version.Value)
                    || heads.Length != 1 || heads[0].Deleted))
                throw new InvalidOperationException("Сначала разрешите конфликт. Восстановление требует существующей записи и доступной прошлой версии.");
        }
        return new(snapshot.Record,snapshot.Kind,Array.AsReadOnly(snapshot.Heads.ToArray()),action,version,
            new ReadOnlyDictionary<RecordField,Guid>(selected?.ToDictionary() ?? new Dictionary<RecordField,Guid>()));
    }

    internal static bool StillCurrent(ReviewPlan plan, ReviewSnapshot fresh) =>
        plan.Record == fresh.Record && plan.Kind == fresh.Kind && plan.ReviewedHeads.Count == fresh.Heads.Count
        && fresh.Heads.Distinct().Count() == fresh.Heads.Count
        && plan.ReviewedHeads.ToHashSet().SetEquals(fresh.Heads);
}

// All writes require a fresh authenticated vault lease and atomic compare-and-append.
// No title, value, note, number, secret or plaintext is present in UI-facing rows or requests.
internal interface IConflictReviewSource
{
    Task<ReviewSnapshot> ReadAsync(CancellationToken ct);
    Task<bool> TryAppendReviewedRevisionAsync(ReviewPlan plan, CancellationToken ct);
}
