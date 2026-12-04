using System.Text.Json;

sealed record QueuedBatch(Guid BatchId, byte[] WireBody, Guid[] Operations);

// A narrowly scoped test spool, not a local vault database or nonce journal.
static class RecoverySpool
{
    internal static void Save(string path, QueuedBatch batch, JsonSerializerOptions options)
        => SaveAtomic(path, batch, options);

    internal static void SavePage(string path, PullPage page, JsonSerializerOptions options)
        => SaveAtomic(path, page, options);

    internal static PullPage LoadPage(string path, JsonSerializerOptions options)
    {
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length is <= 0 or > 4 * 1024 * 1024) throw new InvalidDataException("Invalid fixture page.");
        return JsonSerializer.Deserialize<PullPage>(input, options) ?? throw new InvalidDataException("Missing fixture page.");
    }

    private static void SaveAtomic<T>(string path, T batch, JsonSerializerOptions options)
    {
        var staging = path + ".staging";
        using (var file = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            JsonSerializer.Serialize(file, batch, options);
            file.Flush(flushToDisk: true);
        }
        // Do not replace an earlier unacknowledged queue.
        File.Move(staging, path, overwrite: false);
    }

    internal static QueuedBatch Load(string path, JsonSerializerOptions options)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length is <= 0 or > 6 * 1024 * 1024) throw new InvalidDataException("Invalid fixture spool.");
        var batch = JsonSerializer.Deserialize<QueuedBatch>(file, options);
        if (batch is null || batch.BatchId == Guid.Empty || batch.WireBody is null ||
            batch.WireBody.Length is <= 0 or > 4 * 1024 * 1024 || batch.Operations is null ||
            batch.Operations.Length is < 1 or > 100)
            throw new InvalidDataException("Invalid fixture batch.");
        return batch;
    }
}
