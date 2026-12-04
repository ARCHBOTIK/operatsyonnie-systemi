using System.Net;

namespace SecurePassword.Views.Sync;

internal sealed class DevicePairingPage : ContentPage
{
    private const string StorageKey = "securepassword.pending-device-pairing";
    private static readonly DevicePairingWorkflow Workflow = new(DevicePairingClient.Default,
        () => SecureStorage.Default.GetAsync(StorageKey), value => SecureStorage.Default.SetAsync(StorageKey, value));

    private readonly VaultSessionService session;
    private readonly Entry serverAddress = new() { Placeholder = "https://server.example", Keyboard = Keyboard.Url };
    private readonly Entry vaultId = new() { Placeholder = "Идентификатор хранилища", MaxLength = 36 };
    private readonly Button start = new() { Text = "Создать заявку" };
    private readonly Button check = new() { Text = "Проверить заявку" };
    private readonly Label info = new();
    private readonly Editor requestDetails = new() { IsReadOnly = true, HeightRequest = 152, IsVisible = false };
    private CancellationTokenSource? active;
    private bool visible;

    internal DevicePairingPage(VaultSessionService session)
    {
        this.session = session;
        Title = "Подключение устройства";
        var heading = new Label { Text = Title, FontSize = 22 };
        SemanticProperties.SetHeadingLevel(heading, SemanticHeadingLevel.Level1);
        SemanticProperties.SetDescription(serverAddress, "HTTPS-адрес сервера синхронизации");
        SemanticProperties.SetDescription(vaultId, "Идентификатор хранилища от владельца");
        SemanticProperties.SetDescription(requestDetails, "Сведения для проверки владельцем");
        var close = new Button { Text = "Закрыть" };
        close.Clicked += async (_, _) => { if (Navigation.ModalStack.LastOrDefault() == this) await Navigation.PopModalAsync(); };
        start.Clicked += async (_, _) => await UpdateAsync(true);
        check.Clicked += async (_, _) => await UpdateAsync(false);
        Content = new ScrollView { Content = new VerticalStackLayout
        {
            Padding = 20, Spacing = 12,
            Children = { heading, new Label { Text = "Запросите у владельца адрес сервера и идентификатор хранилища." },
                serverAddress, vaultId, start, check, info, requestDetails, close },
        } };
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        visible = true;
        session.StateChanged += OnSessionChanged;
        SetControls();
    }

    protected override void OnDisappearing()
    {
        visible = false;
        session.StateChanged -= OnSessionChanged;
        Clear();
        base.OnDisappearing();
    }

    private void OnSessionChanged() => Dispatcher.Dispatch(() =>
    {
        if (!session.IsAuthenticated)
        {
            Clear();
            serverAddress.Text = vaultId.Text = string.Empty;
        }
        SetControls();
    });

    private void Clear()
    {
        active?.Cancel();
        requestDetails.Text = info.Text = string.Empty;
        requestDetails.IsVisible = false;
    }

    private void SetControls() => serverAddress.IsEnabled = vaultId.IsEnabled = start.IsEnabled = check.IsEnabled =
        visible && session.IsAuthenticated && active is null;

    private async Task UpdateAsync(bool create)
    {
        if (!visible || !session.IsAuthenticated || active is not null) return;
        Clear();
        using var request = new CancellationTokenSource();
        active = request;
        SetControls();
        try
        {
            PairingOrigin? scope = null;
            if (create)
            {
                if (!Guid.TryParseExact(vaultId.Text, "D", out var vault)) throw new ArgumentException();
                scope = PairingOrigin.Parse(serverAddress.Text?.Trim() ?? string.Empty, vault);
            }
            info.Text = "Проверяем заявку…";
            var progress = await Workflow.UpdateAsync(scope, request.Token);
            if (!visible || !session.IsAuthenticated || request.IsCancellationRequested) return;
            if (progress is null)
            {
                info.Text = "Сохранённой заявки пока нет.";
                return;
            }
            serverAddress.Text = progress.Scope.Origin;
            vaultId.Text = progress.Scope.Vault.ToString("D");
            var challenge = progress.Challenge;
            info.Text = progress.Status.State switch
            {
                "pending_approval" => "Передайте владельцу номер заявки и отпечаток ключа для сверки.",
                "approval_recorded" => "Сервер зарегистрировал одобрение. Выдача ключей и синхронизация пока недоступны.",
                _ => "Заявка отозвана или больше недоступна.",
            };
            if (progress.Status.State != "unavailable")
            {
                var expires = DateTimeOffset.FromUnixTimeMilliseconds(challenge.ExpiresAt).ToLocalTime();
                requestDetails.Text = $"Заявка {challenge.RequestId:D}\nОтпечаток {DevicePairingClient.Fingerprint(challenge.PublicKey)}\nДействует до {expires:t}";
                requestDetails.IsVisible = true;
            }
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested) { }
        catch (Exception exception)
        {
            if (!visible || !session.IsAuthenticated || request.IsCancellationRequested) return;
            info.Text = exception switch
            {
                ArgumentException => "Проверьте HTTPS-адрес и идентификатор хранилища.",
                PairingHttpException { Status: HttpStatusCode.UpgradeRequired } => "Серверу нужна другая версия приложения.",
                PairingHttpException { Status: HttpStatusCode.Forbidden } or InvalidDataException => "Заявка истекла или не прошла проверку.",
                PairingHttpException { Status: HttpStatusCode.NotFound } => "Сервер не поддерживает подключение устройств.",
                HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } => "Не удалось подтвердить сертификат сервера.",
                _ => "Не удалось проверить заявку. Повторите проверку позже.",
            };
        }
        finally
        {
            active = null;
            SetControls();
        }
    }
}
