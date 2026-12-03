using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace SecurePassword.ViewModels.Vault;

// Commit prepared data on the UI thread, not one notification per item.
internal sealed class ProjectionCollection<T> : ObservableCollection<T>
{
    internal void ReplaceSnapshot(IReadOnlyList<T> next)
    {
        ArgumentNullException.ThrowIfNull(next);
        if (Count == next.Count && this.SequenceEqual(next)) return;
        CheckReentrancy();
        bool countChanged = Count != next.Count;
        Items.Clear();
        foreach (var item in next) Items.Add(item);
        if (countChanged) OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
