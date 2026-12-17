namespace SecurePassword.Views.Devices;

internal sealed class DevicesPage : ContentPage
{
    private readonly IDeviceAccessSource? source;
    private readonly VerticalStackLayout rows = new() { Spacing = 12 };
    private readonly Label status = new() { LineBreakMode = LineBreakMode.WordWrap };
    private readonly Button reload = new() { Text = "Обновить список" };
    private CancellationTokenSource? lifetime;
    private bool busy;
    private RecipientReview? review;

    internal DevicesPage(IDeviceAccessSource? source = null)
    {
        this.source = source;
        Title = "Устройства";
        var heading = new Label { Text = Title, FontSize = 24 };
        SemanticProperties.SetHeadingLevel(heading, SemanticHeadingLevel.Level1);
        var close = new Button { Text = "Закрыть" };
        close.Clicked += async (_, _) =>
        {
            if (Navigation.ModalStack.LastOrDefault() == this) await Navigation.PopModalAsync();
        };
        reload.IsVisible = source is not null;
        reload.Clicked += async (_, _) => await LoadAsync();
        var rotate=new Button{Text="Обновить ключ хранилища",IsVisible=source is IKeyRotationSource};
        rotate.Clicked+=async(_,_)=>
        {
            if(source is not IKeyRotationSource rotation||lifetime is null||busy||review is not {} reviewed)return;
            var ct=lifetime.Token;
            if (await VerifyAsync(reviewed, null) is not {} confirmed || ct.IsCancellationRequested) return;
            if(!await DisplayAlertAsync("Новая эпоха ключа","Операции синхронизации приостановятся до подтверждения нового ключа всеми оставшимися устройствами. Продолжить?","Обновить","Отмена"))return;
            if(ct.IsCancellationRequested)return;SetBusy(true);
            try {var result=await rotation.RotateAsync(confirmed,ct);if(!ct.IsCancellationRequested)status.Text=result==RetireStatus.Accepted?
                "Ротация запущена. Подтвердите новый ключ на остальных устройствах и обновите список.":"Список изменился. Обновите устройства.";}
            catch {if(!ct.IsCancellationRequested)status.Text="Ротация не завершена. Обновите список для безопасного продолжения.";}
            finally {SetBusy(false);}
        };
        Content = new ScrollView { Content = new VerticalStackLayout
        {
            Padding = 20, Spacing = 12,
            Children = { heading, status, reload, rotate, rows, close }
        } };
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        if (lifetime is not null) return;
        lifetime = new CancellationTokenSource();
        await LoadAsync();
    }

    protected override void OnDisappearing()
    {
        var old = lifetime;
        lifetime = null;
        old?.Cancel();
        old?.Dispose();
        rows.Clear();
        status.Text = string.Empty;
        if(source is IDisposable disposable)disposable.Dispose();
        base.OnDisappearing();
    }

    private async Task LoadAsync()
    {
        if (source is null)
        {
            status.Text = "Управление привязанными устройствами пока недоступно. Разовая передача не привязывает устройство.";
            return;
        }
        if (lifetime is null || busy) return;
        var ct = lifetime.Token;
        SetBusy(true);
        review = null;
        rows.Clear();
        status.Text = "Загружаем устройства…";
        try
        {
            var snapshot = await source.ReadAsync(ct);
            if (!ct.IsCancellationRequested) Show(snapshot);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception)
        {
            if (!ct.IsCancellationRequested) status.Text = "Не удалось получить список. Повторите попытку.";
        }
        finally { SetBusy(false); }
    }

    private void Show(DeviceSnapshot snapshot)
    {
        review = snapshot.Review;
        rows.Clear();
        status.Text = snapshot.Devices.Count == 0 ? "Нет привязанных устройств." :
            "Утраченное устройство можно отключить. Для возврата потребуется новое сопряжение.";
        foreach (var device in snapshot.Devices)
        {
            string name = DeviceAccess.SafeName(device.DisplayName);
            string platform = device.Platform switch { DevicePlatform.Android => "Android", DevicePlatform.Windows => "Windows", _ => "Другая платформа" };
            string last = device.LastSync?.ToLocalTime().ToString("g") ?? "нет данных";
            var row = new VerticalStackLayout { Spacing = 4 };
            var title = new Label { Text = name, FontAttributes = FontAttributes.Bold };
            SemanticProperties.SetHeadingLevel(title,SemanticHeadingLevel.Level2);
            row.Add(title);
            row.Add(new Label { Text = $"{platform} · Последняя синхронизация: {last}" });
            row.Add(new Label { Text = device.State == DeviceState.Active ? "Доступ активен" : "Доступ отозван" });
            if (device.Role is not null)
            {
                row.Add(new Label { Text = $"{device.Handle} · {device.Role}\nP-256 SHA-256 {device.SigningFingerprint}\nX25519 SHA-256 {device.RecipientFingerprint}",
                    LineBreakMode = LineBreakMode.CharacterWrap });
                if (device.Role == "owner") { rows.Add(row); continue; }
            }
            if (DeviceAccess.Plan(snapshot,device.Handle) is { } plan)
            {
                var revoke = new Button { Text = "Отозвать доступ" };
                SemanticProperties.SetDescription(revoke,$"Отозвать доступ: {name}");
                revoke.Clicked += async (_, _) => await RetireAsync(plan);
                row.Add(revoke);
            }
            rows.Add(row);
        }
    }

    private async Task<RecipientReview?> VerifyAsync(RecipientReview reviewed, string? revoke)
    {
        var scope = $"Хранилище {reviewed.Vault:D}, эпоха {reviewed.Epoch}, версия {reviewed.Generation}.";
        string target = revoke is null ? "rotate · Остаются все устройства." : $"revoke · Исключается {revoke}.";
        var digest = await DisplayPromptAsync("Сверка получателей",
            $"{scope} {target} Сверьте ID, роли и оба отпечатка оставшихся устройств. Введите SHA-256 операции из независимого офлайн-реестра владельца.",
            "Сверить", "Отмена", maxLength: 64);
        if (reviewed.Confirm(digest) is {} confirmed) return confirmed;
        status.Text = "Состав не подтверждён. Операция остановлена.";
        return null;
    }

    private async Task RetireAsync(RetirePlan plan)
    {
        if (source is null || lifetime is null || busy) return;
        var ct = lifetime.Token;
        SetBusy(true);
        try
        {
            if (plan.RequiresRecovery)
            {
                await DisplayAlertAsync("Последнее устройство",
                    "Сначала подготовьте восстановление и привяжите другое устройство. Доступ пока не отозван.", "Понятно");
                return;
            }
            if (plan.Review is not { } reviewed || await VerifyAsync(reviewed, plan.Handle) is not {} confirmed || ct.IsCancellationRequested) return;
            plan = plan with {Review=confirmed};
            if (!await DisplayAlertAsync("Отозвать доступ?",
                    $"{plan.DisplayName} больше не сможет синхронизировать записи. Для возврата нужно новое сопряжение.",
                    "Отозвать", "Отмена") || ct.IsCancellationRequested) return;
            var latest = await source.ReadAsync(ct);
            if (ct.IsCancellationRequested) return;
            if (!DeviceAccess.MaySubmit(plan,latest,confirmed:true))
            {
                Show(latest);
                status.Text = "Список изменился. Проверьте устройства и подтвердите снова.";
                return;
            }
            var result = await source.RetireAsync(plan,ct);
            if (ct.IsCancellationRequested) return;
            var after = await source.ReadAsync(ct);
            if (ct.IsCancellationRequested) return;
            Show(after);
            status.Text = result switch
            {
                RetireStatus.Accepted => "Сервер подтвердил отзыв доступа.",
                RetireStatus.Stale => "Список изменился. Подтвердите действие снова.",
                _ => "Отзыв не подтверждён сервером."
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception)
        {
            if (!ct.IsCancellationRequested) status.Text = "Статус отзыва неизвестен. Обновите список перед повтором.";
        }
        finally { SetBusy(false); }
    }

    private void SetBusy(bool value)
    {
        busy = value;
        reload.IsEnabled = !value;
        rows.IsEnabled = !value;
    }
}
