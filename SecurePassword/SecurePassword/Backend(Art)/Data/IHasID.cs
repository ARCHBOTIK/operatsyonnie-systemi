

public interface IHasID
{
    int Id { get; set; }
    VaultRevision? Sync { get; set; }
}

// Kept inside the same encrypted list as the value. The local integer never
// identifies a record on another device. A deleted row contains no old fields.
public sealed record VaultRevision(Guid Record, Guid Revision, Guid? Parent, bool Deleted, bool Dirty)
{
    [System.Text.Json.Serialization.JsonInclude]
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    internal bool ReadOnly { get; init; }

    // If a second offline edit beats crash recovery, its predecessor may
    // already be durable in SQLite. No old values are copied.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public Guid[]? Superseded { get; init; }
}
