namespace SecurePassword.Views.Sync;

internal sealed class SyncStatusPage : ContentPage
{
    private readonly ISyncStatusSource? source;
    private readonly Label heading = new() { FontSize = 22 };
    private readonly Label info = new();
    private readonly Label counters = new();
    private readonly Button review = new() { Text = "Разобрать конфликт" };
    private readonly Button retry = new() { Text = "Повторить" };
    private readonly Button pause = new() { Text = "Пауза" };
    private readonly Button resume = new() { Text = "Продолжить" };
    private readonly Button details = new() { Text = "Подробности" };
    private readonly Entry serverAddress = new() { Placeholder = "https://server.example", Keyboard = Keyboard.Url };
    private readonly Button checkServer = new() { Text = "Проверить сервер" };
    private readonly Label serverResult = new();
    private SyncStatusText? presented;
    private CancellationTokenSource? lifetime;
    private bool busy;

    internal SyncStatusPage(VaultSessionService session, ISyncStatusSource? source = null)
    {
        var runtime = (Application.Current as App)?.SyncRuntime;
        source ??= runtime?.Scheduler;
        this.source = source;
        var connect = new Button { Text = "Включить тестовый обмен", IsVisible = runtime is { Configured: false } };
        connect.Clicked += async (_, _) =>
        {
            if (runtime is null || !session.IsAuthenticated || lifetime is null) return;
            long generation = session.Generation;
            if (await DisplayAlertAsync("Тестовая синхронизация",
                "Только для синтетических данных. Передавать изменения этого хранилища в подтверждённый профиль?",
                "Включить", "Отмена"))
            {
                await ActAsync(ct => runtime.EnableAsync(generation, ct));
                connect.IsVisible = !runtime.Configured;
            }
        };
        review.Clicked += async (_, _) =>
        {
            if (session.IsAuthenticated && source is History.IConflictReviewSource conflicts &&
                Navigation.ModalStack.LastOrDefault() == this)
                await Navigation.PushModalAsync(new History.ConflictReviewPage(conflicts));
        };
        Title = "Состояние синхронизации";
        SemanticProperties.SetHeadingLevel(heading,SemanticHeadingLevel.Level1);
        var close = new Button { Text = "Закрыть" };
        var pairing = new Button { Text = "Подключение устройства" };
        pairing.Clicked += async (_, _) =>
        {
            if (session.IsAuthenticated && Navigation.ModalStack.LastOrDefault() == this)
                await Navigation.PushModalAsync(new DevicePairingPage(session));
        };
        close.Clicked += async (_, _) =>
        {
            if (Navigation.ModalStack.LastOrDefault() == this) await Navigation.PopModalAsync();
        };
        retry.Clicked += async (_, _) => { if (source is not null) await ActAsync(source.RetryAsync); };
        pause.Clicked += async (_, _) => { if (source is not null && lifetime is not null) await source.PauseAsync(lifetime.Token); };
        resume.Clicked += async (_, _) => { if (source is not null) await ActAsync(source.ResumeAsync); };
        details.Clicked += async (_, _) =>
        {
            if (presented is { DiagnosticCode: { } code } current)
                await DisplayAlertAsync("Подробности", current.NextStep + "\nКод: " + code, "Закрыть");
        };
        SemanticProperties.SetDescription(serverAddress, "HTTPS-адрес сервера синхронизации");
        checkServer.Clicked += OnCheckServerClicked;
        serverAddress.TextChanged += (_, _) => serverResult.Text = string.Empty;
        Content = new ScrollView { Content = new VerticalStackLayout
        {
            Padding = 20, Spacing = 12,
            Children = { heading, info, counters, connect, review, retry, pause, resume, details, serverAddress, checkServer, serverResult, pairing, close }
        } };
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        if (lifetime is not null) return;
        lifetime = new CancellationTokenSource();
        checkServer.IsEnabled = serverAddress.IsEnabled = true;
        if (source is not null) source.Changed += OnChanged;
        Render();
    }

    protected override void OnDisappearing()
    {
        if (source is not null) source.Changed -= OnChanged;
        var old = lifetime;
        lifetime = null;
        serverResult.Text = string.Empty;
        old?.Cancel();
        old?.Dispose();
        base.OnDisappearing();
    }

    private void OnChanged() => Dispatcher.Dispatch(() => { if (lifetime is not null) Render(); });

    private async void OnCheckServerClicked(object? sender, EventArgs args)
    {
        if (lifetime is not { } current || !checkServer.IsEnabled)
            return;

        var cancellationToken = current.Token;
        checkServer.IsEnabled = serverAddress.IsEnabled = false;
        serverResult.Text = "Проверка HTTPS и протокола…";
        try
        {
            var result = await SyncServerProbe.Default.CheckAsync(serverAddress.Text ?? string.Empty, cancellationToken);
            if (lifetime != current || cancellationToken.IsCancellationRequested)
                return;

            serverResult.Text = result.Status switch
            {
                ServerProbeStatus.Ready => $"Sync API доступен. Минимальная версия клиента: {result.MinimumClientVersion}.",
                ServerProbeStatus.InvalidAddress => "Укажите HTTPS-адрес сервера без пути и параметров.",
                ServerProbeStatus.UnsupportedProtocol => "Сервер ответил с неподдерживаемой версией протокола или форматом.",
                ServerProbeStatus.TlsRejected => "Не удалось подтвердить сертификат сервера.",
                ServerProbeStatus.TimedOut => "Сервер не ответил вовремя.",
                _ => "Sync API недоступен или ещё не готов.",
            };
            SemanticScreenReader.Default.Announce(serverResult.Text);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        finally
        {
            if (lifetime == current)
                checkServer.IsEnabled = serverAddress.IsEnabled = true;
        }
    }

    private void Render()
    {
        var current = (Application.Current as App)?.SyncRuntime is { Configured: false } ? null : source?.Read();
        review.IsVisible = current?.Snapshot.Phase == SyncPrototype.Phase.Conflict;
        var report = SyncStatusText.Present(current?.Snapshot,current?.Paused == true);
        presented = report;
        heading.Text = report.Headline;
        info.Text = report.NextStep;
        counters.IsVisible = report.Pending.HasValue;
        counters.Text = report.Pending is int pending
            ? $"Ожидают: {pending}\nПоследнее подтверждение: {report.LastConfirmed?.ToLocalTime().ToString("g") ?? "нет"}"
            : string.Empty;
        retry.Text = current?.Snapshot.Phase is SyncPrototype.Phase.Unauthorized or SyncPrototype.Phase.Blocked
            ? "Проверить доступ заново" : "Повторить";
        retry.IsVisible = current is { Paused: false } && !current.Value.Snapshot.WorkerActive && !review.IsVisible;
        pause.IsVisible = current is { Paused: false };
        resume.IsVisible = current?.Paused == true;
        retry.IsEnabled = resume.IsEnabled = !busy;
        pause.IsEnabled = true;
        details.IsVisible = report.DiagnosticCode is not null;
    }

    private async Task ActAsync(Func<CancellationToken,Task> action)
    {
        if (busy || lifetime is null) return;
        var ct = lifetime.Token;
        busy = true;
        Render();
        string? failure = null;
        try { await action(ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception) { failure = "Действие не подтверждено. Проверьте текущее состояние."; }
        finally
        {
            busy = false;
            if (lifetime is not null)
            {
                Render();
                if (failure is not null && !ct.IsCancellationRequested) info.Text = failure;
            }
        }
    }
}
