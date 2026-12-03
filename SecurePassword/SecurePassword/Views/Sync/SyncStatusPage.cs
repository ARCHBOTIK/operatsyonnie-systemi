namespace SecurePassword.Views.Sync;

internal sealed class SyncStatusPage : ContentPage
{
    private readonly ISyncStatusSource? source;
    private readonly Label heading = new() { FontSize = 22 };
    private readonly Label info = new();
    private readonly Label counters = new();
    private readonly Button retry = new() { Text = "Повторить" };
    private readonly Button pause = new() { Text = "Пауза" };
    private readonly Button resume = new() { Text = "Продолжить" };
    private readonly Button details = new() { Text = "Подробности" };
    private SyncStatusText? presented;
    private CancellationTokenSource? lifetime;
    private bool busy;

    internal SyncStatusPage(ISyncStatusSource? source = null)
    {
        this.source = source;
        Title = "Состояние синхронизации";
        SemanticProperties.SetHeadingLevel(heading,SemanticHeadingLevel.Level1);
        var close = new Button { Text = "Закрыть" };
        close.Clicked += async (_, _) =>
        {
            if (Navigation.ModalStack.LastOrDefault() == this) await Navigation.PopModalAsync();
        };
        retry.Clicked += async (_, _) => { if (source is not null) await ActAsync(source.RetryAsync); };
        pause.Clicked += async (_, _) => { if (source is not null) await ActAsync(source.PauseAsync); };
        resume.Clicked += async (_, _) => { if (source is not null) await ActAsync(source.ResumeAsync); };
        details.Clicked += async (_, _) =>
        {
            if (presented is { DiagnosticCode: { } code } current)
                await DisplayAlertAsync("Подробности", current.NextStep + "\nКод: " + code, "Закрыть");
        };
        Content = new ScrollView { Content = new VerticalStackLayout
        {
            Padding = 20, Spacing = 12,
            Children = { heading, info, counters, retry, pause, resume, details, close }
        } };
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        if (lifetime is not null) return;
        lifetime = new CancellationTokenSource();
        if (source is not null) source.Changed += OnChanged;
        Render();
    }

    protected override void OnDisappearing()
    {
        if (source is not null) source.Changed -= OnChanged;
        var old = lifetime;
        lifetime = null;
        old?.Cancel();
        old?.Dispose();
        base.OnDisappearing();
    }

    private void OnChanged() => Dispatcher.Dispatch(() => { if (lifetime is not null) Render(); });

    private void Render()
    {
        var current = source?.Read();
        var report = SyncStatusText.Present(current?.Snapshot,current?.Paused == true);
        presented = report;
        heading.Text = report.Headline;
        info.Text = report.NextStep;
        counters.IsVisible = report.Pending.HasValue;
        counters.Text = report.Pending is int pending
            ? $"Ожидают: {pending}\nПоследнее подтверждение: {report.LastConfirmed?.ToLocalTime().ToString("g") ?? "нет"}"
            : string.Empty;
        retry.IsVisible = report.CanRetry;
        pause.IsVisible = report.CanPause;
        resume.IsVisible = current?.Paused == true;
        retry.IsEnabled = pause.IsEnabled = resume.IsEnabled = !busy;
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
