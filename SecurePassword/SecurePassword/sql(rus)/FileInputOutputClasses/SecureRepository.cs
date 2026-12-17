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
            _items = [];
            return;
        }

        byte[] dek = _keyManager.GetDEK();

        try
        {
            byte[] plaintext = EncryptionFunctions.DecryptData(dek, fileBytes);
            try { _items = JsonSerializer.Deserialize<List<T>>(plaintext) ?? []; }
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
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(items);
        try
        {
            byte[] encryptedData = EncryptionFunctions.EncryptData(_keyManager.GetDEK(), plaintext);
            FileWorker.WriteFileAtomically(encryptedData, _fileName, () =>
            {
                guard?.Invoke();
                if (!_keyManager.IsDekLoaded() || _keyManager.KeyVersion != _loadedKeyVersion)
                    throw new InvalidOperationException("Vault session changed during commit.");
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
            return !EnsureLoaded() ? default : _items.FirstOrDefault(x => x.Id == id && x.Sync?.Deleted != true);
    }

    public IEnumerable<T> getAll()
    {
        lock (_gate)
            return !EnsureLoaded() ? [] : _items.Where(x => x.Sync?.Deleted != true).ToArray();
    }

    public void Add(T newItem)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            AddTo(_items, newItem);
        }
    }

    public bool Remove(int id)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return RemoveFrom(_items, id);
        }
    }

    public void Update(T newItem)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            UpdateIn(_items, newItem);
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

    internal T[] Tracked()
    {
        lock (_gate)
        {
            EnsureUnlocked();
            return _items.Where(x => x.Sync is not null).ToArray();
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
            item.Sync = stamp with { Dirty = false, Superseded = null };
            try { Write(_items, guard); }
            catch { item.Sync = stamp; throw; }
            return true;
        }
    }

    internal bool ApplyProjection(IReadOnlyList<T> rows, Action requireCurrent, bool viewer = false,
        IReadOnlyDictionary<Guid, Guid?>? oversized = null)
    {
        lock (_gate)
        {
            EnsureUnlocked();
            var staged = new List<T>(_items);
            int next = staged.Select(x => x.Id).DefaultIfEmpty().Max();
            var tracked = staged.Where(x => x.Sync is not null).ToLookup(x => x.Sync!.Record);
            bool changed = false;
            foreach (var row in rows)
            {
                var stamp = row.Sync!;
                var versions = tracked[stamp.Record];
                var local = versions.SingleOrDefault(x => !x.Sync!.ReadOnly);
                var copy = versions.SingleOrDefault(x => x.Sync!.ReadOnly);
                var old = local ?? copy;
                if (local?.Sync is { Dirty: true } edit)
                {
                    if (!viewer)
                    {
                        if (oversized is null || !oversized.TryGetValue(edit.Revision, out var basis)) return false;
                        if (basis == stamp.Revision && copy is null) continue;
                    }
                    // Project a competing branch separately, before ACK. The
                    // editable variant retains its original parent and local ID.
                    row.Sync = stamp with { ReadOnly = true };
                    old = copy;
                }
                else if (local is not null && copy is not null)
                {
                    // A single resolved head replaces both displayed versions.
                    // All historical revisions remain in the journal.
                    staged.Remove(copy);
                    changed = true;
                }
                if (old?.Sync?.Revision == stamp.Revision && old.Sync.ReadOnly == row.Sync!.ReadOnly) continue;
                row.Id = old?.Id ?? checked(++next);
                if (old is not null) staged.Remove(old);
                staged.Add(row);
                changed = true;
            }
            if (!changed) return true;
            requireCurrent();
            Write(staged, requireCurrent);
            _items = staged;
        }
        Projected?.Invoke();
        return true;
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
            try
            {
                if (File.Exists(_fileName))
                    File.Delete(_fileName);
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
