namespace SecurePassword.Views.Setup;

internal enum StorageChoice { Local, DirectLan, PrivateServerLan, PrivateServerInternet, Managed }

internal sealed record StorageOption(StorageChoice Choice, string Name, string Description)
{
    internal bool CanCreateHere => Choice == StorageChoice.Local;
}

internal static class StorageSetup
{
    internal static IReadOnlyList<StorageOption> Options { get; } = Array.AsReadOnly(new[]
    {
        new StorageOption(StorageChoice.Local, "На этом устройстве",
            "Без сервера и оплаты. Записи не синхронизируются; сделайте резервную копию на случай потери устройства."),
        new StorageOption(StorageChoice.DirectLan, "Прямой обмен в локальной сети",
            "Оба устройства должны быть в одной домашней сети. Интернет не нужен и не используется для этого обмена. Приём существующего хранилища запускается отдельно."),
        new StorageOption(StorageChoice.PrivateServerLan, "Свой сервер в домашней сети",
            "Нужны свой настроенный сервер и подтверждённый адрес. Вне домашней сети обновления подождут. Плата приложению не требуется; обслуживание сервера на вас."),
        new StorageOption(StorageChoice.PrivateServerInternet, "Свой сервер через интернет",
            "Нужны свой сервер, защищённое подключение HTTPS и проверка его подлинности. Предпочтителен доступ через VPN. Возможны расходы на сервер."),
        new StorageOption(StorageChoice.Managed, "Управляемое облако",
            "Для синхронизации нужны интернет и учётная запись. Условия и цена будут показаны до подключения. Без вашего согласия данные не отправляются.")
    });
}
