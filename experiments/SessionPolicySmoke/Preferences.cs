namespace Microsoft.Maui.Storage;

internal static class Preferences
{
    internal static Store Default { get; } = new();

    internal sealed class Store
    {
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> _values = new();
        public bool Get(string key, bool fallback) => _values.TryGetValue(key, out var value) ? value : fallback;
        public void Set(string key, bool value) => _values[key] = value;
    }
}
