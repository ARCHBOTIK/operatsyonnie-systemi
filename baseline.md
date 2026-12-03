# SP-001 · Ревизия Secure Password

Срез на 3 декабря 2026 года для OpenProject #311. **На main есть замена хранилища по LAN и автозамок.** Одноразовая интернет-передача и React-консоль доступны в опубликованной ветке transfer. Добавление записей по LAN, пользовательские резервные копии и избранное доступны в локальном pilot. Приведённые статусы описывают конкретные снимки исходников. Проверки на устройствах перечислены отдельно.

## Ветки и история

| Обозначение | Источник | Точный коммит | Отношение к предыдущему снимку |
|---|---|---|---|
| M | `origin/main` | `ab4a957ae336882b1057af7517969293c838eb5b` | Основа документационного PR |
| T | `origin/codex/secure-password-local-and-global-transfer` | `056587abff54a2b7aaaa9ad89068e67b8eab8b50` | M — предок, 5 коммитов, 40 изменённых файлов |
| P | локальная `codex/secure-password-pilot` | `cc17ca03511aba65536337550d3240732437f633` | T — предок, ещё 18 коммитов, 70 изменённых файлов |
| Локальная transfer | `codex/secure-password-local-and-global-transfer` | `29b2188980004b7fd42fe25467330d3fbb945fff` | Общая база с T — M. По 5 разных коммитов с каждой стороны, итоговый tree одинаков: `e14f3f8c47f65daf29937b760174c7da28bc834b` |

До публикации документации `git ls-remote --heads origin` вернул только M и T. Между M, T и P допустим fast-forward, поэтому на этих вершинах текстового конфликта нет. Слепой cherry-pick обеих transfer-серий повторит изменения. Риск выборочного переноса семантический: обработчики приёма зависят от общей транзакции, активной сессии и модели данных. LAN merge (`5d73fde`) опирается на классы интернет-импорта; фильтр избранного (`cc17ca0`) — на сохранение флага (`bb887b1`). Для отдельной интеграции сравнить новые вершины и проверить весь путь UI → модель → запись → повторный вход.

```sh
git ls-remote --heads origin
git merge-base --is-ancestor ab4a957 056587a
git merge-base --is-ancestor 056587a cc17ca0
git rev-list --left-right --count ab4a957...cc17ca0  # 0 23
git diff --exit-code 29b2188 056587a                 # одинаковые деревья
```

**Патч-архив.** При независимом воспроизведении `Secure-Password-Pilot-commits.zip` серия complete (18 патчей поверх T) и pilot-only (8 поверх `d666197b7596923d283ee4875348b2b179347bc7` или эквивалентного дерева) дали дерево `8f1a0e799bd2d44ad2f4d86f2ea721cb4074cc0a`, идентичное P. Replay подтверждает содержимое исходников. На момент среза P существовал локально. Ранние архивы performance, UX и safety отдельно в этой ревизии не воспроизводились.

Последние три команды с локальными объектами выполнять в репозитории, где сохранён P и локальная transfer.

| Старый PR | Состояние GitHub | Связь с M |
|---|---|---|
| [#1](https://github.com/ARCHBOTIK/operatsyonnie-systemi/pull/1) | Закрыт без слияния, head `8c2c83a2b2c8347aae1432aed2c56c3b9d047218` | Этот head отсутствует среди предков M. Тема иконок пересекается с #2 |
| [#2](https://github.com/ARCHBOTIK/operatsyonnie-systemi/pull/2) | Слит, `e7d7f14f1329ad33b81798d26c37374366c14906` | Предок M, генерация и пути иконок |
| [#3](https://github.com/ARCHBOTIK/operatsyonnie-systemi/pull/3) | Слит, `e8734c7e71e815c92326c1f99ec475b2bb7cd71e` | Предок M, исторические действия экрана настроек |
| [#4](https://github.com/ARCHBOTIK/operatsyonnie-systemi/pull/4) | Слит, `807b0d8797cd73ca61c4c3050f83f195804770de` | Предок M, исправления настроек и генератора иконок |

Статусы сверены через GitHub API; предки — по полной истории M. В старых PR встречается Razor. Текущие точки входа проверены по XAML/MAUI на самих вершинах.

## Карта модулей

Здесь и в матрице `A/` означает точный префикс `SecurePassword/SecurePassword/`. Остальные пути даны от корня репозитория. Новые в T/P файлы можно прочитать командой `git show <SHA>:<полный путь>`.

- **MAUI.** `A/SecurePassword.csproj` задаёт целевые платформы. `A/MauiProgram.cs` регистрирует зависимости, `A/MasterPasswordPage.xaml.cs` управляет входом, `A/AppShell.xaml` задаёт экраны после разблокировки. Команды страниц передают работу моделям в `A/ViewModels/`.
- **Данные.** `A/sql(rus)/FileInputOutputClasses/SecureRepository.cs` читает и сохраняет записи. `FileWorker.cs` в том же каталоге отвечает за файловый ввод-вывод. В AppData находятся `keys.dat`, `passwords.dat`, `cards.dat`, `notes.dat`. `A/sql(rus)/FileInputOutputClasses/VaultImportTransaction.cs` подготавливает замену, ведёт журнал, выполняет commit/rollback и восстанавливает прерванный импорт.
- **Криптография.** `A/sql(rus)/EncryptionClasses/EncryptionFunctions.cs` выводит KEK из мастер-пароля через Argon2id. AES-GCM защищает ключ данных (DEK) под KEK и данные под DEK. `A/sql(rus)/FileInputOutputClasses/keyManager.cs` разбирает контейнер ключа и обновляет профиль KDF при разблокировке. `A/MasterPasswordService.cs` обслуживает операции с мастер-паролем.
- **Сеть.** `A/sql(rus)/NetworkProtocols/P2PProtocol.cs` реализует LAN-протокол SPP1, `TcpBridge.cs` в том же каталоге связывает транспорт с импортом. С T клиент в `A/InternetTransfer/InternetTransferClient.cs` шифрует конверт и обращается к HTTPS relay, `InternetEntryTransfer.cs` в том же каталоге сериализует записи и применяет импорт у получателя.
- **Сервер и операторская консоль (T/P).** `server/relay.mjs` обслуживает одноразовое создание и получение конверта, TTL, административный статус и отзыв. `node:sqlite` хранит состояние передач. `server/admin/src/main.jsx` реализует вход по токену, просмотр метаданных, обновление и отзыв. Сборка через `server/package.json` и `server/admin/vite.config.js`, выдача через `/admin/`. `server/compose.yaml` и `server/Caddyfile` описывают развёртывание.

## Матрица функций

| Функция | Точный путь в коде (и точка входа) | Статус M → T → P | Тест и результат | Блокер приёмки |
|---|---|---|---|---|
| LAN · заменить | `A/Views/Import/ImportPage.xaml` → `A/ViewModels/Import/ImportViewModel.cs` → `A/sql(rus)/NetworkProtocols/TcpBridge.cs` → `A/sql(rus)/FileInputOutputClasses/VaultImportTransaction.cs` | M: подтверждение, замена ключа и категорий, блокировка. T: усилен обмен и повтор соединения. P: проверка пароля источника и категорий до замены | P: `LAN.NetworkSmoke/Program.cs` — 6 транспортных сценариев; `InternetTransfer.Smoke/LanMergeChecks.cs` — явная замена проверена | Приём Android ↔ Windows с QR в обе стороны, отмена и повторный вход на реальном устройстве |
| LAN · добавить | `A/Views/Import/ImportPage.xaml` → `A/ViewModels/Import/ImportViewModel.cs` (`AddLanRecordsCommand`) → `A/InternetTransfer/InternetEntryTransfer.cs` (`MergePreparedLan`) | M/T: только замена по LAN. P: отдельное действие в открытой базе, ключ получателя сохраняется, точные дубли пропускаются, одноимённые разные записи остаются | P: `InternetTransfer.Smoke/LanMergeChecks.cs` — три типа, дубль, конфликт, неверный пароль и отмена | Межплатформенный UI и проверка отметок избранного после добавления |
| Интернет-передача | `A/Views/Sync/SyncPage.xaml`, `A/Views/Import/ImportPage.xaml` → `A/InternetTransfer/InternetEntryTransfer.cs`, `A/InternetTransfer/InternetTransferClient.cs` → `server/relay.mjs` | M: отсутствует. T: одна запись или объединение полного снимка через одноразовый код. P: подтверждение и привязка работы к сессии | P: `InternetTransfer.Smoke/Program.cs`, `InternetTransfer.Smoke/RelayHttpsFixture.mjs` — прошли, включая локальный TLS и восстановление после сбоя. `server/test/relay.test.mjs` — 7/7 | Два клиента в разных сетях, реальный DNS/TLS, прерывание соединения |
| Резервная копия | `A/VaultBackupFilePicker.cs`, `A/sql(rus)/FileInputOutputClasses/VaultBackup.cs`, `A/MasterPasswordPage.xaml.cs`; вход через вкладку передачи, восстановление с экрана входа | M/T: пользовательского экспорта .spbackup нет. P: новый файл, перечитывание после записи, SPB1 с HMAC, перед заменой нужен пароль копии | P: `VaultSafety.Smoke/Program.cs` — 21 проверка, включая повреждение, неверный пароль, частичную запись и откат | Android SAF и Windows picker, отмена и возврат из системного диалога на устройствах |
| Автозамок | `A/App.xaml.cs`, `A/VaultSessionService.cs`, `A/ViewModels/Settings/SettingsViewModel.cs`; P также `A/ViewModels/Vault/ItemEditViewModel.cs` | M/T: настройка таймера, сворачивания и выхода, тайм-аут 5 минут. P: монотонное время и учёт фактического ввода в редакторе для текущей сессии | `SecurePassword.Tests/SessionLifecycleTests.cs` — штатный Windows-набор здесь заблокирован. P: `Unlock.FlowSmoke/Program.cs` — 7 проверок входа и навигации | Реальный цикл фон/возврат и длительное редактирование на Android и Windows |
| Избранное | `A/Backend(Art)/Data/PasswordEntry.cs`, `A/Backend(Art)/Data/CardEntry.cs`, `A/Backend(Art)/Data/NoteEntry.cs` → `A/ViewModels/Vault/ItemDetailViewModel.cs`, `A/ViewModels/Vault/VaultViewModel.cs` → `A/Views/Vault/VaultPage.xaml` | M/T: отсутствует. P: флаг внутри зашифрованной записи, переключение из карточки и фильтр списка | P: `SecurePassword.Tests/VaultFavoriteTests.cs` — 4/4 в отдельном переносимом стенде с платформенными заглушками | Фильтр, перезапуск и доступность на устройстве; перенос флага при merge см. ниже |
| React-админка | `server/admin/index.html` → `server/admin/src/main.jsx` → `server/relay.mjs` | M: отсутствует. T/P: консоль для статуса и отзыва, дерево server одинаково | P: Vite собрал 23 модуля. GET /admin/, JS, CSS и авторизованный GET /api/v1/admin/status дали 200; тесты API проверили права и отзыв | Интерактивный вход/выход и отзыв через браузер: в стенде отсутствовал исполняемый Chromium |

Интернет-передача по умолчанию выключена и требует настройки HTTPS relay. Отправитель вручную создаёт одноразовый код, получатель подтверждает добавление. Код доступен предъявителю и не привязан к конкретному устройству. Обмен односторонний, только на добавление: автоматической двусторонней синхронизации, обновления связанных записей и распространения удалений нет.

## Совместимость и миграции

1. **Локальные файлы.** Массовая конверсия базы для SP-001 не нужна. В M уже есть чтение прежнего keys.dat и обновление параметров KDF при успешном входе. Перед принятием P проверить обновление на копии существующего хранилища: открыть пароль, карту и заметку, закрыть, повторить вход. В P парсер строже проверяет параметры ключа и архив до применения; использовать реальные допустимые старые форматы наряду с тестами `SecurePassword.Tests/KdfMigrationTests.cs`.
2. **Избранное.** Отсутствующее в старом JSON поле `IsFavorite` десериализуется как false. При полном восстановлении зашифрованные записи переносятся целиком. В P у `TransferEntry` нет поля избранного: интернет-передача и добавление через LAN пересобирают записи и не передают флаг новым записям. Для сохранения флага в таких переносах потребуется отдельное решение о совместимости сериализации и тест пар старого и нового клиентов.
3. **LAN и копии.** P добавляет выбор операции над уже принятым SPP1-пакетом. Замена меняет ключ получателя и требует повторного входа. Добавление оставляет его ключ и перекодирует записи под него. SPB1 — отдельный формат файла резервной копии; M/T не имеют точки входа для его восстановления. Обратную совместимость между установленными версиями проверить отдельным прогоном, включая отказ без потери данных.
4. **Relay.** Переход от M к T требует отдельного Node 24 сервиса с постоянной SQLite-базой, HTTPS и настройкой адреса клиента. Таблица создаётся при инициализации relay; файловое хранилище клиента в SQLite не мигрирует. Между T и P каталог `server/` одинаков. Перед вводом отдельного сервиса проверять сохранение очереди при рестарте и истечение TTL в тестовом окружении.

## Сборка и воспроизведение

В новом checkout выбрать полный SHA из таблицы. Для P потребуется локальный объект или переданная копия истории. Команды ниже запускать из корня. Выпускные workflow на M — `.github/workflows/main_android.yml` и `.github/workflows/main_windows.yml`; они привязаны к тегам и выгружают релизы. Для локальной проверки достаточно следующих шагов без тега и production-подписи.

**Android (PowerShell).** SDK .NET 10, JDK 21, Android SDK Platform 36 и Build Tools, переменные JAVA_HOME и ANDROID_HOME. Для arm64:

```powershell
$p = 'SecurePassword/SecurePassword/SecurePassword.csproj'
dotnet workload install maui-android
dotnet publish $p -c Release -f net10.0-android -p:TargetFrameworks=net10.0-android -r android-arm64 -p:AndroidPackageFormats=apk -p:RunAOTCompilation=false "-p:JavaSdkDirectory=$env:JAVA_HOME" "-p:AndroidSdkDirectory=$env:ANDROID_HOME" -o artifacts/android
Get-ChildItem artifacts/android/*.apk
```

**Windows x64 (PowerShell на Windows).** Windows SDK, .NET 10, MAUI Windows workload. Проект добавляет Windows TFM только на Windows. Опубликованный клиент framework-dependent; на тестовой машине нужны совместимые .NET Desktop и Windows App Runtime.

```powershell
$p = 'SecurePassword/SecurePassword/SecurePassword.csproj'
$tfm = 'net10.0-windows10.0.19041.0'
dotnet workload install maui-windows
dotnet msbuild $p /t:Restore "/p:TargetFramework=$tfm" /p:RuntimeIdentifierOverride=win-x64 /p:WindowsPackageType=None /p:WindowsAppSDKSelfContained=false
dotnet publish $p -c Release -f $tfm --self-contained false -p:RuntimeIdentifierOverride=win-x64 -p:WindowsPackageType=None -p:WindowsAppSDKSelfContained=false -p:PublishReadyToRun=false -o artifacts/windows
dotnet test SecurePassword.Tests/SecurePassword.Tests.csproj -c Release
& ./artifacts/windows/VaultPass.exe
```

**Переносимые проверки P.** .NET 10, Node 24 и OpenSSL; HTTPS fixture запускается после сборки InternetTransfer.Smoke. Каждый вызов должен завершиться с кодом 0.

```sh
dotnet run --project LAN.NetworkSmoke -c Release
dotnet run --project VaultSafety.Smoke -c Release
dotnet run --project Unlock.FlowSmoke -c Release
dotnet run --project InternetTransfer.Smoke -c Release
node InternetTransfer.Smoke/RelayHttpsFixture.mjs
(cd server && npm ci && npm run build && npm test)
```

**Исторический нативный CI, точный baseline M.** GitHub Actions для исходного коммита `ab4a957ae336882b1057af7517969293c838eb5b` показывает два завершённых успешных запуска:

- [Windows Release #43](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/33552582546/job/100005376185): .NET 10 и MAUI, restore, Windows publish, Velopack, сборка установщика WiX Burn, загрузка готового установщика.
- [Android Release #24](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/33552582658/job/100005376408): .NET, Java 21, MAUI, сборка и загрузка подписанного APK.

Это подтверждает нативную сборку и упаковку **именно M**, а не transfer или pilot. Ветка ревизии меняет только этот документ. Исторический CI не заменяет свежий повтор с текущими зависимостями, Windows-тесты или установку и запуск на устройстве. Выпускные workflow повторно не запускались.

**Фактический прогон.** На Linux использованы SDK 10.0.100 и Node 24.22.3. Переносимые результаты P и проверка HTTP-входа указаны в матрице. При повторе InternetTransfer.Smoke после кода 137 ограничены параллелизм и память GC. Отдельный запуск Windows-тестов на M остановлен на restore с NETSDK1100. Установку и запуск Windows-клиента, проверку подписанного пакета на устройстве, реальную камеру, системные диалоги и перенос между физическими устройствами предстоит проверить на Android/Windows.

Android M: независимая сборка с чистого архива `dotnet msbuild -restore '-t:Compile;XamlC' -p:TargetFramework=net10.0-android -p:TargetFrameworks=net10.0-android -p:Configuration=Release` для проекта приложения прошла с 8 предупреждениями (в команду передать путь к csproj). При полном локальном publish ресурсы сначала упёрлись в заполненный временный том. После переноса TMP/TEMP/TMPDIR на рабочий диск получена VaultPass.dll; стандартный Release publish остановился в ILLink (MSB4216/MSB4027). При диагностическом повторе с `-p:PublishTrimmed=false -p:AndroidLinkMode=None` был создан полный arm64 APK. Штатная подпись на этом стенде завершилась MSB6006. Полученный пакет отдельно подписан временным QA-ключом: `apksigner verify --verbose` подтвердил v2 и v3, SHA-256 APK `49ce16876f39725e4c1a0cf48e4fd83ba903acd91307b1139d06d439cc84e1f4`. Утилита aapt подтвердила arm64-v8a и ApplicationId `com.hillariot.vaultpass`. Это имя production-пакета; подпись QA несовместима с production, поэтому устанавливать диагностический APK поверх пользовательского приложения нельзя. Установка на телефоне не проверялась. Независимый Windows restore прошёл, затем Linux не смог исполнить WinUI XamlCompiler.exe (MSB3073, код 126). Проверка устанавливаемого Windows-клиента требует Windows.

SP-001 фиксирует состояние для независимого ревью перед #312, #313 и #316. Изменение ветки состоит из этого документа. Пилотные изменения приложения, форматов и сервера остаются на исходных вершинах.
