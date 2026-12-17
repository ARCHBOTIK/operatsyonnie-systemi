using SecurePassword.ViewModels.Settings;
using SecurePassword.Views.Devices;
using SecurePassword.Views.Sync;
using SecurePassword.Views.Security;
using SecurePassword.Security;

namespace SecurePassword.Views.Settings;

public partial class SettingsPage : ContentPage
{
    private readonly SettingsViewModel _viewModel;
    private readonly SecureRepository<PasswordEntry> _passwords;
    private readonly SecureRepository<CardEntry> _cards;
    private readonly SecureRepository<NoteEntry> _notes;
    private readonly VaultSessionService _session;
    private readonly keyManager _keys;

    public SettingsPage(SettingsViewModel viewModel, SecureRepository<PasswordEntry> passwords, SecureRepository<CardEntry> cards,
        SecureRepository<NoteEntry> notes, VaultSessionService session, keyManager keys)
    {
        InitializeComponent();
        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        BindingContext = _viewModel;
        (_passwords,_cards,_notes,_session,_keys) = (passwords,cards,notes,session,keys);

        _viewModel.RequestLockAction = async () =>
        {
            await MainThread.InvokeOnMainThreadAsync(async () =>
            {
                _viewModel.Dispose();
                if (Navigation.ModalStack.Count > 0)
                {
                    await Navigation.PopModalAsync();
                }
            });
        };

        _viewModel.NavigateToSyncAction = async () =>
        {
            await MainThread.InvokeOnMainThreadAsync(async () =>
            {
                if (Navigation.ModalStack.Count > 0)
                {
                    await Navigation.PopModalAsync();
                }

                if (Shell.Current != null)
                {
                    await Shell.Current.GoToAsync("//sync");
                }
            });
        };

        _viewModel.NavigateToImportAction = async () =>
        {
            await MainThread.InvokeOnMainThreadAsync(async () =>
            {
                if (Navigation.ModalStack.Count > 0)
                {
                    await Navigation.PopModalAsync();
                }

                if (Shell.Current != null)
                {
                    await Shell.Current.GoToAsync("import");
                }
            });
        };
    }

    private async void OnDevicesClicked(object? sender, EventArgs e)
    {
        if (sender is not Button button) return;
        button.IsEnabled = false;
        try
        {
            if (Navigation.ModalStack.LastOrDefault() == this)
            {
                var runtime = (Application.Current as App)?.SyncRuntime;
                runtime?.BeginManagement();
                try
                {
                    var page = new DevicesPage(await HttpDeviceAccessSource.CreateAsync(_session,
                        DevicePairingPage.SharedHttp, DevicePairingPage.SharedHpke));
                    page.Disappearing += End;
                    void End(object? sender, EventArgs args)
                    {
                        page.Disappearing -= End;
                        runtime?.EndManagement();
                    }
                    await Navigation.PushModalAsync(page);
                }
                catch { runtime?.EndManagement(); throw; }
            }
        }
        catch (Exception exception)
        {
            System.Diagnostics.Trace.TraceError("Could not open devices: {0}", exception.GetType().Name);
        }
        finally { button.IsEnabled = true; }
    }

    private async void OnSyncStatusClicked(object? sender, EventArgs e)
    {
        if (sender is not Button button) return;
        button.IsEnabled = false;
        try
        {
            var topModal = Navigation.ModalStack.LastOrDefault();
            if (topModal is null || topModal == this)
                await Navigation.PushModalAsync(new SyncStatusPage(_session));
        }
        catch (Exception exception)
        {
            System.Diagnostics.Trace.TraceError("Could not open sync status: {0}", exception.GetType().Name);
        }
        finally { button.IsEnabled = true; }
    }

    private async void OnPasswordReviewClicked(object? sender,EventArgs e)
    {
        if(sender is not Button button || !_session.IsAuthenticated) return;
        button.IsEnabled=false;
        try
        {
            if(Navigation.ModalStack.LastOrDefault()==this)
                await Navigation.PushModalAsync(new PasswordReviewPage(_passwords,_session,_keys));
        }
        catch(Exception)
        {
            if(_session.IsAuthenticated)
                await DisplayAlertAsync("Проверка паролей","Не удалось открыть проверку.","Закрыть");
        }
        finally{button.IsEnabled=true;}
    }

    private async void OnSecretDueClicked(object? sender,EventArgs e)
    {
        if(sender is not Button button || !_session.IsAuthenticated) return;
        button.IsEnabled=false;
        try
        {
            if(Navigation.ModalStack.LastOrDefault()==this)
                await Navigation.PushModalAsync(new SecretDuePage(_session,_keys,ReadDue));
        }
        catch(Exception)
        {
            if(_session.IsAuthenticated)
                await DisplayAlertAsync("Сроки записей","Не удалось открыть список сроков.","Закрыть");
        }
        finally{button.IsEnabled=true;}
    }

    private IEnumerable<SecretDue> ReadDue()
    {
        foreach(var row in _passwords.getAll()) yield return new(row.SecretDueDate,row.SecretReminderDays);
        foreach(var row in _cards.getAll()) yield return new(row.SecretDueDate,row.SecretReminderDays);
        foreach(var row in _notes.getAll()) yield return new(row.SecretDueDate,row.SecretReminderDays);
    }

    protected override bool OnBackButtonPressed()
    {
        _viewModel.Dispose();
        return base.OnBackButtonPressed();
    }

    private async void OnCloseClicked(object? sender, EventArgs e)
    {
        try
        {
            _viewModel.Dispose();
            if (Navigation.ModalStack.Count > 0)
            {
                await Navigation.PopModalAsync();
            }
        }
        catch (Exception exception)
        {
            System.Diagnostics.Trace.TraceError(
                "Failed to close settings page. ExceptionType={0}",
                exception.GetType().FullName);
        }
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        _viewModel.ClearSensitiveData();
    }
}
