using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

namespace SecurePassword;

public class SecureRepository<T> where T : class, IHasID, new()
{
    private readonly object _gate = new();
    private readonly string _fileName;
    private readonly keyManager _keyManager;
    private List<T> _items;
    internal bool TrackChanges { get; set; }
    internal event Action? LocalChanged;
    internal event Action? Projected;
    private bool _isLoaded;
    private byte[]? loadedFileHash;
    private int _loadedKeyVersion = -1;

    public SecureRepository(string filename, keyManager keymanager)
    {
        _fileName = filename;
        _keyManager = keymanager;
        _items = [];
    }

    private void Load()
    {
        byte[] fileBytes;

        try
        {
            fileBytes = FileWorker.readFile(_fileName);
        }
        catch (FileNotFoundException)
        {
            loadedFileHash = null;
            _items = [];
            return;
        }

        byte[] dek = _keyManager.GetDEK();

        try
        {
            byte[] plaintext = EncryptionFunctions.DecryptData(dek, fileBytes);
            try
            {
                _items = JsonSerializer.Deserialize<List<T>>(plaintext) ?? [];
                loadedFileHash = SHA256.HashData(fileBytes);
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        catch (CryptographicException)
        {
            throw new InvalidOperationException($"Data decryption error. Either file {_fileName} is corrupted or using wrong data encryption key.");
        }
        catch (JsonException)
        {
            throw new InvalidOperationException($"Deserialization error in file {_fileName}!");
        }
    }

    private bool EnsureLoaded()
    {
        if (_isLoaded && _loadedKeyVersion == _keyManager.KeyVersion && _keyManager.IsDekLoaded())
            return true;

        if (!_keyManager.IsDekLoaded())
        {
            _items = [];
            _isLoaded = false;
            _loadedKeyVersion = -1;
            return false;
        }

        Load();
        _isLoaded = true;
        _loadedKeyVersion = _keyManager.KeyVersion;
        return true;
    }

    private void EnsureUnlocked()
    {
        if (!EnsureLoaded())
            throw new InvalidOperationException("Vault is locked. Call LoadKeyFile first.");
    }

    // The models contain mutable byte arrays as well as writable metadata.
    private static T Copy(T item)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(item);
        try { return JsonSerializer.Deserialize<T>(bytes) ?? throw new InvalidDataException(); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private void CheckFile()
    {
        // Called under FileWorker's per-file lock. A stale repository must
        // never overwrite a newer projection with its previously loaded list.
        var path = FileWorker.ResolvePath(_fileName);
        if (loadedFileHash is null && !File.Exists(path)) return;
        using var file = File.OpenRead(path);
        if (loadedFileHash is null || !SHA256.HashData(file).AsSpan().SequenceEqual(loadedFileHash))
            throw new InvalidOperationException("The vault file changed. Reopen it before saving.");
    }

    public void Save()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            Write(_items);
        }
    }

    private void Write(List<T> items, Action? guard = null)
    {
        using var prepared = PrepareWrite(items);
        guard?.Invoke();
        CheckReplacement();
        prepared.Commit();
    }

    internal void CheckReplacement()
    {
        CheckFile();
        if (!_keyManager.IsDekLoaded() || _keyManager.KeyVersion != _loadedKeyVersion)
            throw new InvalidOperationException("Vault session changed during commit.");
    }

    private FileWorker.PreparedFile PrepareWrite(List<T> items)
    {
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(items);
        try
        {
            byte[] encryptedData = EncryptionFunctions.EncryptData(_keyManager.GetDEK(), plaintext);
            var hash = SHA256.HashData(encryptedData);
            return FileWorker.PrepareWrite(encryptedData, _fileName, () =>
            {
                loadedFileHash = hash;
                _items = items;
            });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public T? GetItemById(int id)
    {
        lock (_gate)
            return EnsureLoaded() && _items.FirstOrDefault(x => x.Id == id && x.Sync?.Deleted != true) is { } row
                ? Copy(row) : default;
    }

    public IEnumerable<T> getAll()
    {
        lock (_gate)
            return !EnsureLoaded() ? [] : _items.Where(x => x.Sync?.Deleted != true).Select(Copy).ToArray();
    }

    public void Add(T newItem)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            var local = Copy(newItem);
            if (local.Sync is not null) throw new InvalidOperationException("Cannot import sync metadata.");
            AddTo(_items, local);
        }
    }

    public bool Remove(int id)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            RequireUntracked(id);
            return RemoveFrom(_items, id);
        }
    }

    private void RequireUntracked(int id)
    {
        if (_items.Any(x => x.Id == id && x.Sync is not null))
            throw new InvalidOperationException("Tracked records require a versioned edit.");
    }

    public void Update(T newItem)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            var local = Copy(newItem);
            RequireUntracked(local.Id);
            if (local.Sync is not null) throw new InvalidOperationException("Cannot import sync metadata.");
            UpdateIn(_items, local);
        }
    }

    internal void AddAndSave(T item) => Commit(items =>
    {
        item.Sync = TrackChanges ? new(Guid.NewGuid(), Guid.NewGuid(), null, false, true) : null;
        AddTo(items, item);
        return true;
    });

    internal int NextId()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return checked(_items.Select(x => x.Id).DefaultIfEmpty().Max() + 1);
        }
    }

    private VaultRevision? Edit(T current, bool deleted, Guid? expected)
    {
        if (current.Sync is { Deleted: true } or { ReadOnly: true } || expected != current.Sync?.Revision)
            throw new InvalidOperationException("The displayed version changed.");
        if (!TrackChanges && current.Sync is null) return null;
        var old = current.Sync;
        return new(old?.Record ?? Guid.NewGuid(), Guid.NewGuid(),
            old is { Dirty: true } ? old.Parent : old?.Revision, deleted, true)
        {
            Superseded = old is { Dirty: true } ? [old.Revision, .. old.Superseded ?? []] : null
        };
    }

    internal void UpdateAndSave(T item, Guid? expected = null) => Commit(items =>
    {
        var current = items.FirstOrDefault(x => x.Id == item.Id) ?? throw new KeyNotFoundException();
        item.Sync = Edit(current, false, expected);
        UpdateIn(items, item);
        return true;
    });

    internal bool RemoveAndSave(int id, Guid? expected = null) => Commit(items =>
    {
        var current = items.FirstOrDefault(x => x.Id == id);
        if (current is null) return false;
        var stamp = Edit(current, true, expected);
        items.Remove(current);
        if (stamp is not null) items.Add(new T { Id = id, Sync = stamp });
        return true;
    });

    internal int DirtyCount()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return _items.Count(x => x.Sync?.Dirty == true);
        }
    }

    internal T[] Tracked()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            // Dirty revisions are local and compared by their original stamp
            // when sealed. Never hand a stored projection to a caller.
            return _items.Where(x => x.Sync is not null).Select(x => x.Sync!.Dirty ? x : Copy(x)).ToArray();
        }
    }

    // No network under this lock. The journal write must precede clearing dirty.
    // On interruption the same revision ID proves whether sealing already won.
    internal bool MarkSealed(VaultRevision stamp, Action commit, Action guard)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            var item = _items.SingleOrDefault(x => x.Sync == stamp);
            if (item is null) return false;
            commit();
            var sealedItem = Copy(item);
            sealedItem.Sync = stamp with { Dirty = false, Superseded = null };
            var staged = new List<T>(_items);
            staged[_items.IndexOf(item)] = sealedItem;
            Write(staged, guard);
            _items = staged;
            return true;
        }
    }

    internal string StoragePath => FileWorker.ResolvePath(_fileName);

    internal List<T> MigrationRows()
    {
        if (!Monitor.IsEntered(_gate)) throw new InvalidOperationException();
        EnsureUnlocked();
        CheckReplacement();
        return _items.Select(Copy).ToList();
    }

    internal void ReopenMigration()
    {
        if (!Monitor.IsEntered(_gate)) throw new InvalidOperationException();
        _isLoaded = false;
        EnsureUnlocked();
        CheckReplacement();
    }

    internal object ProjectionGate => _gate;
    internal void NotifyProjected()
    {
        foreach (Action observer in Projected?.GetInvocationList() ?? [])
        {
            try { observer(); }
            catch (Exception) { System.Diagnostics.Trace.TraceError("Projection observer failed."); }
        }
    }

    internal FileWorker.PreparedFile? PrepareProjection(IReadOnlyList<T> rows, bool viewer,
        IReadOnlyDictionary<Guid, Guid?> oversized, IReadOnlySet<Guid> conflicts)
    {
        if (!Monitor.IsEntered(_gate)) throw new InvalidOperationException();
        EnsureUnlocked();
        var staged = new List<T>(_items);
        int next = staged.Select(x => x.Id).DefaultIfEmpty().Max();
        var tracked = staged.Where(x => x.Sync is not null).ToLookup(x => x.Sync!.Record);
        bool changed = false;
        foreach (var row in rows)
        {
            var stamp = row.Sync!;
            var versions = tracked[stamp.Record];
            T? old;
            if (conflicts.Contains(stamp.Record))
            {
                // Restore each displayed clean version in its own slot.
                // Dirty variants are not candidates for replacement.
                old = versions.Single(x => !x.Sync!.Dirty && x.Sync.Revision == stamp.Revision);
            }
            else
            {
                // Only a single journal head supersedes the old clean display.
                // Keep every dirty variant with its original parent and ID.
                var clean = versions.Where(x => !x.Sync!.Dirty);
                old = clean.FirstOrDefault(x => !x.Sync!.ReadOnly) ??
                    clean.FirstOrDefault(x => x.Sync!.Revision == stamp.Revision) ?? clean.FirstOrDefault();
                var dirty = versions.Where(x => x.Sync!.Dirty).ToArray();
                if (dirty.Length != 0)
                {
                    bool competing = viewer || old is not null;
                    if (!viewer)
                        foreach (var local in dirty)
                        {
                            if (!oversized.TryGetValue(local.Sync!.Revision, out var basis))
                                throw new IOException("An edit arrived during projection.");
                            competing |= basis != stamp.Revision;
                        }
                    if (!competing) continue;
                    row.Sync = stamp with { ReadOnly = true };
                }
                foreach (var other in clean.Where(x => x != old))
                {
                    staged.Remove(other);
                    changed = true;
                }
            }
            row.Id = old?.Id ?? checked(++next);
            if (old?.Sync?.Revision == stamp.Revision && old.Sync.ReadOnly == row.Sync!.ReadOnly &&
                (!viewer || stamp.Deleted || SameValue(old, row))) continue;
            if (old is not null) staged.Remove(old);
            staged.Add(Copy(row));
            changed = true;
        }
        return changed ? PrepareWrite(staged) : null;
    }

    private static bool SameValue(T first, T second)
    {
        var left = JsonSerializer.SerializeToUtf8Bytes(first);
        try
        {
            var right = JsonSerializer.SerializeToUtf8Bytes(second);
            try { return left.AsSpan().SequenceEqual(right); }
            finally { CryptographicOperations.ZeroMemory(right); }
        }
        finally { CryptographicOperations.ZeroMemory(left); }
    }

    private bool Commit(Func<List<T>, bool> change)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            var staged = new List<T>(_items);
            if (!change(staged))
                return false;

            Write(staged);
            _items = staged;
        }
        LocalChanged?.Invoke();
        return true;
    }

    private static void AddTo(List<T> items, T item)
    {
        if (items.Any(existing => existing.Id == item.Id))
            throw new InvalidOperationException($"Element with ID = {item.Id} exists already!");
        items.Add(item);
    }

    private static bool RemoveFrom(List<T> items, int id)
    {
        var item = items.FirstOrDefault(existing => existing.Id == id);
        return item is not null && items.Remove(item);
    }

    private static void UpdateIn(List<T> items, T item)
    {
        if (!RemoveFrom(items, item.Id))
            throw new KeyNotFoundException($"Element with ID = {item.Id} not found!");
        items.Add(item);
    }

    public void DeleteDatabase()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            if (_items.Any(x => x.Sync is not null))
                throw new InvalidOperationException("Cannot delete tracked records.");
            try
            {
                FileWorker.DeleteIfCurrent(_fileName, CheckFile);
                loadedFileHash = null;
                _items.Clear();
                _isLoaded = true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException($"Failed to delete database file {_fileName}.", ex);
            }
        }
    }
}
