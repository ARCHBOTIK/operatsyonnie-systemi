

public interface IHasID
{
    int Id { get; set; }
    VaultRevision? Sync { get; set; }
}

// Kept inside the same encrypted list as the value. The local integer never
// identifies a record on another device. A deleted row contains no old fields.
public sealed record VaultRevision(Guid Record, Guid Revision, Guid? Parent, bool Deleted, bool Dirty)
{
    // Older files omit this flag even for received rows. Fail closed before
    // the first network read, but retain editable local intent.
    [System.Text.Json.Serialization.JsonInclude]
    internal bool ReadOnly { get; init; } = !Dirty;

    // If a second offline edit beats crash recovery, its predecessor may
    // already be durable in SQLite. No old values are copied.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public Guid[]? Superseded { get; init; }
}
