using SecurePassword.SyncPrototype;

namespace SecurePassword.Views.Sync;

internal sealed record SyncStatusText(string Headline, string NextStep, string? DiagnosticCode,
    int? Pending, DateTimeOffset? LastConfirmed, bool CanRetry, bool CanPause)
{
    internal static SyncStatusText Present(Snapshot? snapshot, bool paused)
    {
        if (snapshot is null)
            return new("Синхронизация не настроена",
                "Можно продолжать пользоваться локальным хранилищем. Разовая передача не включает синхронизацию.",
                null,null,null,false,false);
        var s = snapshot;
        var (headline, next, code, retry) = (s.Phase, s.Reason) switch
        {
            (Phase.Conflict, "resolution-size") => ("Результат слишком большой", "Все версии сохранены. Выберите более короткую версию или другой набор полей.", "SIZE", false),
            (Phase.Conflict, "oversized") => ("Нужен выбор версии", "Разберите конфликт. Слишком большие записи сохранены только на устройстве.", "CONFLICT", false),
            (Phase.Conflict, _) => ("Нужен выбор версии", "Откройте конфликт и сравните версии.", "CONFLICT", false),
            (Phase.Blocked, "rotation") => ("Смена ключа", "Проверьте ротацию в подключении устройств. Очередь прежней эпохи сохранена.", "ROTATION", false),
            (Phase.Blocked, "journal") => ("Нужна сверка журнала", "Проверьте сохранность журнала и привязку с владельцем.", "JOURNAL", false),
            (Phase.Blocked, "nonce") => ("Резервирование остановлено", "Проверьте службу nonce. При неопределённом результате нужна новая эпоха.", "NONCE", false),
            (Phase.Blocked, "denied") => ("Устройству отказано в доступе", "Возможны отзыв устройства или смена ключа. Проверьте доступ у владельца.", "DENIED", false),
            (Phase.Blocked, "policy") => ("Обмен приостановлен", "Проверьте доступность разрешённой сети и режим энергосбережения.", "POLICY", false),
            (Phase.Unauthorized, _) => ("Доступ не подтверждён", "Войдите снова или проверьте доступ устройства.", "ACCESS", false),
            (Phase.Blocked, "tls") => ("Не удалось проверить сервер", "Проверьте адрес и сертификат. Не отключайте проверку.", "TLS", false),
            (Phase.Blocked, _) => ("Синхронизация заблокирована", "Проверьте настройки и совместимость.", "BLOCKED", false),
            _ when paused => ("На паузе", "Локальные изменения сохранены в очереди.", null, false),
            (Phase.Degraded, "offline") => ("Нет подключения", "Подключитесь к сети и повторите.", "OFFLINE", true),
            (Phase.Degraded, "timeout") => ("Сервер не ответил вовремя", "Проверьте сеть и повторите.", "TIMEOUT", true),
            (Phase.Degraded, "server") => ("Сервер недоступен", "Локальные изменения сохранены. Повторите позже.", "SERVER", true),
            (Phase.Degraded, _) => ("Синхронизация прервана", "Проверьте подключение и повторите.", "UNAVAILABLE", true),
            (Phase.Connecting, _) => ("Подключаемся", "Ждём ответ сервера.", null, false),
            (Phase.Syncing, _) => ("Синхронизация идёт", "Проверяем и сохраняем подтверждённые изменения.", null, false),
            (Phase.Queued, "oversized") => ("Есть слишком большие записи", "Сократите их для отправки. Входящие версии таких записей доступны отдельно только для чтения.", "SIZE", true),
            (Phase.Queued, "viewer") => ("Только чтение", "Полученные записи защищены от правок. Локальные изменения остаются на устройстве. Конфликты разрешает редактор.", "VIEWER", true),
            (Phase.Queued, _) => ("Изменения в очереди", "Можно синхронизировать вручную.", null, true),
            (Phase.Completed, _) when s.LastSuccess.HasValue => ("Синхронизация завершена", "Изменения подтверждены.", null, false),
            _ => ("Нет активной синхронизации", "Можно проверить наличие новых изменений.", null, true)
        };
        return new(headline,next,code,s.Pending,s.LastSuccess,retry && !s.WorkerActive,
            s.WorkerActive && !paused && (s.Phase is Phase.Connecting or Phase.Syncing));
    }
}

// One real scheduler must own this source and publish only current-session snapshots.
internal interface ISyncStatusSource
{
    event Action? Changed;
    (Snapshot Snapshot, bool Paused) Read();
    Task RetryAsync(CancellationToken ct);
    Task PauseAsync(CancellationToken ct);
    Task ResumeAsync(CancellationToken ct);
}
