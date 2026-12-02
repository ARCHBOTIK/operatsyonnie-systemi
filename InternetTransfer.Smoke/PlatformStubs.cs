global using Microsoft.Maui.Storage;

namespace Microsoft.Maui.Storage;

internal static class FileSystem
{
    internal static string AppDataDirectory => throw new PlatformNotSupportedException();
}

internal sealed class Preferences
{
    public static Preferences Default { get; } = new();
    public bool Get(string _, bool fallback) => fallback;
    public void Set(string _, bool __) { }
}
