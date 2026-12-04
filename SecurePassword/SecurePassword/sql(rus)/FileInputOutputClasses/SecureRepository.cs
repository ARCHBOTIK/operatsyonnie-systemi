using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

namespace SecurePassword;

public class SecureRepository<T> where T : IHasID
{
    private readonly object _gate = new();
    private readonly string _fileName;
    private readonly keyManager _keyManager;
    private List<T> _items;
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
            _items = JsonSerializer.Deserialize<List<T>>(plaintext) ?? [];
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

    private void Write(List<T> items)
    {
        byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(items);
        try
        {
            byte[] encryptedData = EncryptionFunctions.EncryptData(_keyManager.GetDEK(), plaintext);
            FileWorker.writeFile(encryptedData, _fileName);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public T? GetItemById(int id)
    {
        lock (_gate)
            return !EnsureLoaded() ? default : _items.FirstOrDefault(x => x.Id == id);
    }

    public IEnumerable<T> getAll()
    {
        lock (_gate)
            return !EnsureLoaded() ? [] : _items.ToArray();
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
        AddTo(items, item);
        return true;
    });

    internal void UpdateAndSave(T item) => Commit(items =>
    {
        UpdateIn(items, item);
        return true;
    });

    internal bool RemoveAndSave(int id) => Commit(items => RemoveFrom(items, id));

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
            return true;
        }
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
