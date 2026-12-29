using SecurePassword.SyncStorage;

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
        var connect = new Button { Text = "Подключить тестовое хранилище", IsVisible = runtime is { Configured: false } };
        var inspect = new Button { Text = "Сверить локальное состояние", IsVisible = runtime is { Configured: true } };
        var report = new Label();
        var cancel = new Button { Text = "Прервать", IsVisible = false };
        CancellationTokenSource? operation = null;
        cancel.Clicked += (_, _) => operation?.Cancel();
        inspect.Clicked += async (_, _) =>
        {
            if (runtime is null || !session.IsAuthenticated) return;
            long generation = session.Generation;
            await ActAsync(async ct =>
            {
                var text = await runtime.InventoryAsync(ct);
                if (session.IsAuthenticated && generation == session.Generation && !ct.IsCancellationRequested)
                    report.Text = text;
            });
        };
        connect.Clicked += async (_, _) =>
        {
            if (runtime is null || !session.IsAuthenticated || lifetime is not { } current || busy) return;
            long generation = session.Generation;
            await ActAsync(async token =>
            {
                using var job = CancellationTokenSource.CreateLinkedTokenSource(token);
                operation = job;
                var ct = job.Token;
                cancel.IsVisible = true;
                report.Text = "Проверка локальных файлов…";
                try
                {
                    var (binding, prompt, undo, first) = await runtime.PreviewAsync(ct);
                    ct.ThrowIfCancellationRequested();
                    if (lifetime != current || !session.IsAuthenticated || generation != session.Generation) return;
                    string choice = undo
                        ? await DisplayActionSheetAsync("Найдена незавершённая миграция", "Отмена", null,
                            "Продолжить", "Восстановить копию")
                        : "Подключить";
                    if ((choice is "Подключить" or "Продолжить") &&
                        !await DisplayAlertAsync(first ? "Проверка хранилища" : "Подключить хранилище?",
                            prompt, first ? "Создать копию" : "Подключить", "Отмена"))
                        choice = "Отмена";
                    ct.ThrowIfCancellationRequested();
                    if (choice is not ("Подключить" or "Продолжить" or "Восстановить копию"))
                    {
                        report.Text = "Подключение отменено.";
                        return;
                    }
                    var progress = new Progress<string>(text => { if (lifetime == current && !ct.IsCancellationRequested) report.Text = text; });
                    async Task<bool> Confirm()
                    {
                        if (lifetime != current || !session.IsAuthenticated || generation != session.Generation) return false;
                        bool approved = await DisplayAlertAsync("Копия проверена",
                            "После подключения восстановить локальную копию поверх истории обмена будет нельзя. Начать синхронизацию?",
                            "Подключить", "Отмена");
                        return approved && lifetime == current && session.IsAuthenticated && generation == session.Generation;
                    }
                    await runtime.MigrateAsync(generation, ct, binding, choice == "Восстановить копию", progress,
                        first ? Confirm : null);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    report.Text = "Прервано. Проверьте состояние и продолжите подключение.";
                }
                catch (IOException)
                {
                    report.Text = "Проверьте свободное место и доступ к файлам. Повторите проверку.";
                }
                catch (InvalidDataException)
                {
                    report.Text = "Проверьте поля и размер записей, ключ и версию приложения.";
                }
                finally
                {
                    cancel.IsVisible = false;
                    operation = null;
                    connect.IsVisible = !runtime.Configured;
                    inspect.IsVisible = runtime.Configured;
                }
            });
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
            Children = { heading, info, counters, connect, inspect, report, cancel, review, retry, pause, resume, details, serverAddress, checkServer, serverResult, pairing, close }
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
        catch (HttpRequestException e) when (e.StatusCode == System.Net.HttpStatusCode.TooManyRequests)
        {
            if (lifetime == current) serverResult.Text = e.Data["RetryAfter"] is DateTimeOffset due && due != DateTimeOffset.MaxValue
                ? $"Сервер ограничил запросы. Повторите после {due.ToLocalTime():G}."
                : "Сервер ограничил запросы. Проверьте срок повтора.";
        }
        catch (InvalidDataException)
        {
            if (lifetime == current) serverResult.Text = "Некорректный ответ сервера.";
        }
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
        var counterLabel = report.DiagnosticCode == "VIEWER" ? "Остались на устройстве" : "Ожидают";
        counters.Text = report.Pending is int pending
            ? $"{counterLabel}: {pending}\nПоследнее подтверждение: {report.LastConfirmed?.ToLocalTime().ToString("g") ?? "нет"}"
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
        catch (EpochChangedException) { failure = "Устройство, права или ключ изменились. Сверьте доступ с владельцем. Очередь сохранена."; }
        catch (System.Security.Cryptography.CryptographicException) { failure = "Не удалось открыть данные. Проверьте исходный ключ и доступ к защищённому хранилищу."; }
        catch (Microsoft.Data.Sqlite.SqliteException) { failure = "Не удалось открыть журнал. Сохраните локальные файлы и проверьте свободное место."; }
        catch (JournalRecoveryException) { failure = "Актуальность журнала не подтверждена. Обмен остановлен до сверки с владельцем."; }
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
