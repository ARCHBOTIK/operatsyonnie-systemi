using SecurePassword.ViewModels.Settings;
using SecurePassword.Views.Devices;
using SecurePassword.Views.Sync;
using SecurePassword.Views.Security;

namespace SecurePassword.Views.Settings;

public partial class SettingsPage : ContentPage
{
    private readonly SettingsViewModel _viewModel;
    private readonly SecureRepository<PasswordEntry> _passwords;
    private readonly VaultSessionService _session;
    private readonly keyManager _keys;

    public SettingsPage(SettingsViewModel viewModel, SecureRepository<PasswordEntry> passwords, VaultSessionService session, keyManager keys)
    {
        InitializeComponent();
        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        BindingContext = _viewModel;
        (_passwords,_session,_keys) = (passwords,session,keys);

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
                await Navigation.PushModalAsync(new DevicesPage());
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
            if (Navigation.ModalStack.LastOrDefault() == this)
                await Navigation.PushModalAsync(new SyncStatusPage());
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
