namespace SecurePassword.Views.History;

internal sealed class ConflictReviewPage : ContentPage
{
    private readonly IConflictReviewSource source;
    private readonly VerticalStackLayout rows = new() { Spacing = 12 };
    private readonly Label info = new();
    private readonly Button apply = new() { Text = "Подтвердить выбор", IsEnabled = false };
    private ReviewPlan? plan;
    private CancellationTokenSource? lifetime;
    private bool busy;

    internal ConflictReviewPage(IConflictReviewSource source)
    {
        this.source = source;
        Title = "Конфликт и история версий";
        var title = new Label { Text = Title, FontSize = 22 };
        SemanticProperties.SetHeadingLevel(title,SemanticHeadingLevel.Level1);
        var caveat = new Label { Text = "Время указано устройством и может отличаться. Значения скрыты; отличия помечены относительно первой текущей версии." };
        var leave = new Button { Text = "Закрыть без изменений" };
        leave.Clicked += async (_, _) =>
        {
            if (Navigation.ModalStack.LastOrDefault() == this) await Navigation.PopModalAsync();
        };
        apply.Clicked += async (_, _) => await CommitAsync();
        Content = new ScrollView { Content = new VerticalStackLayout
        {
            Padding = 20, Spacing = 12, Children = { title,caveat,info,rows,apply,leave }
        } };
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        if (lifetime is not null) return;
        lifetime = new CancellationTokenSource();
        var ct = lifetime.Token;
        try
        {
            var snapshot = await source.ReadAsync(ct);
            if (!ct.IsCancellationRequested) Show(snapshot);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception) { if (!ct.IsCancellationRequested) info.Text = "Не удалось открыть историю."; }
    }

    protected override void OnDisappearing()
    {
        var old = lifetime;
        lifetime = null;
        old?.Cancel();
        old?.Dispose();
        plan = null;
        rows.Clear();
        apply.IsEnabled = false;
        info.Text = "";
        base.OnDisappearing();
    }

    private void Show(ReviewSnapshot snapshot)
    {
        rows.Clear();
        plan = null;
        apply.IsEnabled = false;
        info.Text = snapshot.Heads.Count > 8
            ? "Версии будут объединены поэтапно. После прерывания заново проверьте оставшиеся версии."
            : "Просмотрите текущие и прошлые версии.";
        var current = snapshot.Versions.Where(v => snapshot.Heads.Contains(v.Revision)).ToArray();
        int number = 0;
        foreach (var version in current.Concat(snapshot.Versions.Where(v => !snapshot.Heads.Contains(v.Revision))))
        {
            ++number;
            bool head = current.Contains(version);
            string label = $"Версия {number}: {(head ? "текущая" : "прошлая")}";
            var header = new Label { Text = label, FontAttributes = FontAttributes.Bold };
            SemanticProperties.SetHeadingLevel(header,SemanticHeadingLevel.Level2);
            rows.Add(header);
            rows.Add(new Label { Text = $"{DisplaySource(version.Source)} · {version.DeviceTime?.ToLocalTime().ToString("g") ?? "время неизвестно"}" });
            rows.Add(new Label { Text = version.Deleted ? "Удаление записи" : string.Join(", ",
                version.ProvidedFields.Select(field => FieldName(field) +
                    (version.DiffFromFirstCurrent?.Contains(field) == true ? ": отличается (скрыто)" : ": скрыто"))) });
            if (head && current.Length > 1 || !head && !version.Deleted && current.Length == 1 && !current[0].Deleted)
            {
                var choose = new Button { Text = head ? "Выбрать текущую версию" : "Выбрать прошлую версию для восстановления" };
                SemanticProperties.SetDescription(choose,choose.Text + ": " + label);
                choose.Clicked += (_, _) => Select(() => ConflictReview.Make(snapshot,
                    head ? ReviewAction.KeepVersion : ReviewAction.RestoreVersion,version.Revision), label);
                rows.Add(choose);
            }
        }
        if (current.Length > 1 && current.All(v => !v.Deleted && ConflictReview.Fields(snapshot.Kind).All(v.ProvidedFields.Contains))) AddMergeControls(snapshot,current);
    }

    private void AddMergeControls(ReviewSnapshot snapshot, RedactedVersion[] versions)
    {
        rows.Add(new Label { Text = "Или выберите источник каждого поля" });
        var fields = ConflictReview.Fields(snapshot.Kind).Select(field =>
        {
            var picker = new Picker { Title = FieldName(field), ItemsSource = versions.Select((_, i) => $"Версия {i+1}").ToArray() };
            SemanticProperties.SetDescription(picker, "Источник поля: " + FieldName(field));
            rows.Add(picker);
            picker.SelectedIndexChanged += (_, _) =>
            {
                if (plan?.Action == ReviewAction.MergeFields)
                {
                    plan = null;
                    apply.IsEnabled = false;
                    info.Text = "Проверьте новые источники полей.";
                }
            };
            return (field,picker);
        }).ToArray();
        var merge = new Button { Text = "Проверить выбранные поля" };
        merge.Clicked += (_, _) => Select(() => ConflictReview.Make(snapshot,ReviewAction.MergeFields,selected:
            fields.Where(x => x.picker.SelectedIndex >= 0)
                .ToDictionary(x => x.field,x => versions[x.picker.SelectedIndex].Revision)), "Объединённые поля");
        rows.Add(merge);
    }

    private void Select(Func<ReviewPlan> prepare,string selection)
    {
        try { plan = prepare(); info.Text = "Выбрано: " + selection + ". Изменения ещё не сохранены."; }
        catch (InvalidOperationException failure) { plan = null; info.Text = failure.Message; }
        apply.IsEnabled = plan is not null;
    }

    private async Task CommitAsync()
    {
        if (busy || lifetime is null || plan is not { } reviewed) return;
        var ct = lifetime.Token;
        busy = true;
        rows.IsEnabled = apply.IsEnabled = false;
        try
        {
            if (!await DisplayAlertAsync("Сохранить новую версию?",
                    "Прежние версии останутся в истории. При выборе удаления запись останется удалённой.",
                    "Сохранить","Отмена") || ct.IsCancellationRequested) return;
            var fresh = await source.ReadAsync(ct);
            if (ct.IsCancellationRequested) return;
            bool written = ConflictReview.StillCurrent(reviewed,fresh)
                && await source.TryAppendReviewedRevisionAsync(reviewed,ct);
            if (ct.IsCancellationRequested) return;
            if (written)
            {
                rows.Clear();
                plan = null;
                info.Text = "Новая версия сохранена.";
            }
            else
            {
                var changed = await source.ReadAsync(ct);
                if (ct.IsCancellationRequested) return;
                Show(changed);
                info.Text = "Версии изменились. Сравните их ещё раз.";
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception)
        {
            if (!ct.IsCancellationRequested) { plan = null; info.Text = "Сохранение не подтверждено. Откройте историю снова."; }
        }
        finally { busy = false; rows.IsEnabled = true; apply.IsEnabled = plan is not null; }
    }

    private static string DisplaySource(VersionSource x) => x switch
    {
        VersionSource.ThisDevice => "Это устройство",
        VersionSource.Android => "Устройство Android",
        VersionSource.Windows => "Устройство Windows",
        _ => "Другое устройство"
    };

    private static string FieldName(RecordField x) => x switch
    {
        RecordField.Title => "Название", RecordField.Login => "Логин", RecordField.Password => "Пароль",
        RecordField.Website => "Сайт", RecordField.CardNumber => "Номер карты",
        RecordField.Cardholder => "Владелец карты", RecordField.Expiry => "Срок действия",
        RecordField.BankName => "Банк", RecordField.SecretSchedule => "Дата и напоминание",
        RecordField.SecurityCode => "Код карты", RecordField.Note => "Заметка", _ => "Поле"
    };
}
