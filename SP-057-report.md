# SP-057 — двусторонняя синхронизация SecurePassword

**BLOCKED ENVIRONMENT** · 13 декабря 2026 года · Windows x64

Обмен подключён к операциям хранилища и жизненному циклу MAUI в отдельной тестовой сборке Android и Windows. Проверены сохранение, повтор, конфликты и двусторонняя передача через реальный обработчик API на синтетических данных. Для приёмки текущей версии ещё нужны запуск Android, проверка интерфейса и обмен на двух устройствах. Пользовательская сборка не активирует SP-057. SP-056 остаётся **BLOCKED ENVIRONMENT**, SP-012 открыта. Переход к SP-058 не разрешён.

## Основание и сохранность

- Ветка `acceptance/securepassword-platform-2026-12-04`, исходное дерево чистое. HEAD `e99f5a1b85bae1a302263d093feb3e389197822b`. Проверенный код SP-056 `560c6bde34e414f6cca8f5a9642b5be5ec865665` входит в историю. Шесть последующих изменений касаются отчёта, протокола, manifest и provenance. Все 55 интеграционных SHA из третьего столбца [карты](documents/sync/integration/clean-ref-map.csv) являются предками HEAD. Это проверка истории. Изменения SP-057 остаются в рабочем дереве.
- Опорные документы — [приёмка](documents/sync/integration/acceptance-2026-12-08.md), [первый отчёт](SP-056-report.md), [продолжение](SP-056-continuation-report.md), [завершение](SP-056-completion-report.md), [технический отчёт](SP-056-final-technical-report.md), [протокол SP-012](documents/sync/SP-056-independent-review.md), [ADR-056](documents/sync/ADR-056-security-foundation.md), [план AWS](documents/sync/SP-056-aws-acceptance-plan.md), [контракт](documents/sync/openapi.yaml), runtime и nonce OpenAPI.
- В [запуске CI SP-056](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49052174888) оба артефакта при проверке доступны, срок хранения до 20 декабря 2026 UTC. Уже сохранённые синтетические ZIP в `SecurePassword.Tests/TestResults/SP056-stage4/` сверены с GitHub по SHA-256. Сверка записана в `SecurePassword.Tests/TestResults/SP057/ci-49052174888.csv`. Прежний CI подтверждает HPKE на предыдущем SHA. Удалённый запуск SP-057 не выполнялся.

| Архив | ID | SHA-256 |
| --- | --- | --- |
| sp056-android-final.zip | 16650526383 | `c38e7ee1cdad07eaeadaddcba25f4190ea4caaafc5c55d2dd01a4b4cc7ce3606` |
| sp056-peer-final.zip | 16649718934 | `955e4b9cfbbf22adfcc171c10250100a815bb5cc6787e7dcb91aa52ffa996c15` |

## Карта до изменений

1. ItemEdit и ItemDetail записывали через SecureRepository зашифрованный файл категории. Отсутствовали связь с идентичностью записи в журнале, устойчивый признак несинхронизированной правки и запуск обмена.
2. HttpSyncChannel и SyncExchange уже умели передавать содержимое SyncJournal. После сохранения страницы и ожидающего ACK можно было подтвердить курсор до применения к файлам хранилища. Не хватало проверки содержимого приложением, восстановления проекции и уведомления открытых страниц.
3. Подключение устройства, выдача ключа эпохи, writer, модели состояния и пробуждения существовали раздельно. Фактический класс допуска называется SyncWakeGate. Потребовалось связать его с действиями пользователя, поколением VaultSessionService и одним исполнителем обмена.

## Реализованный путь

**Локальная запись и очередь A+B.** В тестовой сборке запись и VaultRevision попадают в одну атомарную замену зашифрованного файла. Для записи и ревизии выделяются GUID. Локальный целочисленный ID остаётся на устройстве. Удаление оставляет скрытый tombstone без полезных полей. Сохранение формы сверяет исходную ревизию и отклоняет устаревшие правки. Последовательные правки до отправки объединяются до последнего состояния с сохранением идентификаторов вытесненных ревизий. Отдельных открытых временных файлов содержимого нет.

**Подготовка события.** VaultSyncRuntime проверяет защищённый профиль, завершённое подключение, согласие для конкретного устройства, профиля, ключа эпохи и локального DEK, capabilities, доступ, ротацию и актуальность сеанса. Для нового шифрования нужны право записи, ActiveSyncEpoch и успешная выдача nonce через NonceWriterSession, NonceReservationLedger и HttpNonceReservationAnchor с фактическим KeyCommitment. Использован общий SPRECORD v1 из прототипа. AES-256-GCM связывает версию, эпоху, vault, запись и ревизию. Внутри шифротекста находятся тип, операция, родители, категория и поля. Формат конверта — версия, 12 байт nonce, 16 байт тега, шифротекст. Криптографические контракты HPKE и nonce сохранены.

**Аварийные границы.** Под блокировкой репозитория после проверки ревизии сначала фиксируется SQLite outbox и только затем снимается dirty в зашифрованном файле. После сбоя совпадение проверяется по локальной ревизии, записи и расшифрованным данным. Если пользователь уже сохранил ещё одну правку, определяется ранее зафиксированный родитель. Неопределённый результат резервирования останавливает writer по правилам SP-056. В таком случае может понадобиться новая эпоха. Обычная работа без сети сохраняет изменения без резервирования.

**Push, pull и ACK.** Сохранённые пакеты отправляются первыми, с исходными байтами и ключом идемпотентности. Пределы пакета составляют 100 операций и 4 МиБ. Снятие с отправки требует точного совпадения ID пакета и упорядоченных ID операций в квитанции. Повторный запуск проверяет полномочия заново. Входящие события проходят проверку области канала, эпохи, размеров, версии, nonce, AEAD, типа, полей, родителей и идентичности повторов. ACL проверяет действующий сервис. Обладатели единого ключа не получают независимого криптографического доказательства личности автора каждой записи.

Журнал фиксирует страницу и ожидающий ACK одной транзакцией. Перед каждым ACK, включая восстановленный после перезапуска, заново строится проекция актуальных ревизий. При сбое запись ACK сохраняется. Замены трёх файлов и SQLite — отдельные операции. Возможна временная частичная видимость до повтора. Успех требует завершения проекции и обмена, отсутствия конфликта и пустой очереди. Непрозрачный курсор остаётся в журнале. Для локального счётчика учитываются завершённые страницы, включая закрытие истёкшего курсора. Уведомление Projected ставит обновление UI через MainThread и существующую ProjectionCollection. ACK не ждёт отрисовки кадра.

**Конфликты.** Несколько актуальных ревизий хранятся в журнале. Нет выбора по последней дате. ConflictReviewPage позволяет выбрать версию или происхождение полей, включая банк и параметры напоминания. При удалении требуется выбор целой версии. Перед созданием разрешающей ревизии снова сверяется набор родителей.

**Планировщик и UI.** SyncWakeEvents, SyncWakeGate и SyncState объединяют сигналы разблокировки, локальной правки, сети, активации окна, ручного запуска и срока повтора. Пока предыдущая операция завершается, новая не начинает обмен. При блокировке, смене сеанса, остановке окна, управлении устройствами и паузе текущий допуск отзывается. Сеть выполняется вне UI-потока. Интервал автоматических запусков от двух минут. Для временных ошибок применяется задержка с разбросом и учётом Retry-After, после пяти последовательных отказов автоматические повторы останавливаются. Сохраняются пауза, срок, число отказов, последнее подтверждение и причина блокировки. SyncStatusPage и SyncViewModel получают состояние планировщика. HTTP 403 показывает отказ с возможным отзывом или ротацией. Управление доступно через повтор, паузу, продолжение и разбор конфликта.

## Два дефекта SP-056 на пути обмена

В параллельной AI-рецензии SP-012 по SHA 560c6bd вынесен **REJECTED**. Изменения ниже требуют повторной независимой проверки. Отдельные документы рецензента и предложения по исправлениям не входят в изменения SP-057.

- **F-01.** Перед обычной ротацией и отзывом владелец видит ID, роль, SHA-256 ключей P-256 и X25519, контекст хранилища, эпоху, версию и цель. Требуется ввести из независимого доверенного источника SHA-256 полного списка до изменения. Для расчёта RecipientDigest сортирует по Guid устройства и сериализует массив в компактный UTF-8 JSON с полями `device, publicKey, recipientKey, role` в указанном порядке. Ключи берутся в исходном кодировании. Действие и контекст сверяются отдельно от этого хеша. Повторно проверяются состав до начала операции, защищённый план и состав оставшихся получателей до публикации. Незавершённый план владельца без отметки проверки блокируется. Подмена каждого из двух ключей или роли при той же версии отклонена для обоих действий. Порядок перечисления не влияет на результат. Независимый реестр и доверенный канал должен обеспечить владелец, их достоверность в этом прогоне не установлена.
- **F-02.** Для истёкшего курсора обрабатывается ограниченный по размеру HTTP 410 с `application/problem+json`, типом `about:blank`, статусом 410 и кодом `cursor_expired`. Неверный ответ не снимает ожидающий ACK. Проверено повторное открытие окна после истечения TTL и после перезапуска сервера с холодным стартом клиента. В обоих случаях осталась одна запись.
- F-03–F-07 остаются предметом отдельной проверки SP-056. Это истечение допуска при enrollment, согласованность Problem и 429, генерация runtime-контракта, диапазон writer и независимое доказательство серверного отказа старому writer.

## Проверки на синтетических данных

Локальные журналы находятся в `SecurePassword.Tests/TestResults/SP057/` вне Git. Финальный TRX — `sp057-release.trx`. В таблице отмечен уровень проверки, чтобы можно было отделить управляемые сбои от испытаний платформы.

| Проверка | Результат |
| --- | --- |
| .NET 10 Release | 358 из 358 без пропусков. В том числе 29 тестов HttpSyncChannel. Исправлена тестовая выдача Content-Type для ошибки 410, после чего повторён полный набор |
| Node 24.24.0 | 87 из 87 |
| Python | 79 успешных на Windows. 6 проверок POSIX backup пропущены. В SP-056 они пройдены на Linux, текущий прогон в Linux не выполнялся |
| IntegratedSyncSmoke | C# и Node на loopback. Создание, редактирование, конфликты, удаление, повтор, отзыв, перезапуск, потерянный ответ ACK и две причины истечения курсора прошли |
| NonceReservationSmoke, SyncEnvelopePrototype | Пройдены аварийный выход после внешнего advance, отказ старому счётчику, AEAD, контекст, параллельные writer и границы. Файловый anchor используется только в опыте |
| SyncStatePrototype, SyncWakeSmoke, ConflictHistorySmoke, DevicePresentationSmoke | Пройдены, в том числе один исполнитель на 32 сигнала, защита от устаревшего завершения, выбор полей и изменение списка устройств |
| Enrollment и rotation interop | Пройдены реальные workflows, HPKE, остановка и продолжение, потерянные ответы, смена эпохи, отзыв, восстановление с новым pin, шесть отказов подменённому составу |
| DynamoDB Local 3.3.2 | Изолированный процесс в памяти. Прошли конкурентные условные записи, клон, неопределённый ответ, неполная ротация, отзыв и вывод writer из эксплуатации. Метаданные инфраструктуры синтетические |
| Windows x64 | Release unpackaged собран, 84 предупреждения, 0 ошибок. HPKE из поставляемой DLL прошёл. В отдельной диагностической копии приложения прошли четыре запуска bootstrap, enroll, resume, invalidated |
| Android | Release APK с тестовой подписью и выключенным AOT собран, 86 предупреждений, 0 ошибок. Проверены байты и лицензия HPKE для arm64-v8a и x86_64. SHA-256 APK `562d588323b8a5cd6094f022fab4943af3fd03f7580cca325adac34745f2bd95`. Запуска этой версии на Android не было |
| TLS | Пройдены LanPairingPrototype и SelfHostedConnectionPrototype, включая отказы для неверных pin, доверия, имени и перенаправления |
| PostgreSQL 18 | Одноразовый локальный кластер с SCRAM, 10 000 строк, ROLLBACK, кластер остановлен |
| SBOM и audit | Проверены 3 native-артефакта, 67 admin и 31 nonce npm-пар, в обоих npm audit 0 замечаний. Локальные CycloneDX для NuGet с SHA-512 содержат 134 Android, 51 Windows, 6 SyncStorage с пересечениями. Три проверки NuGet, включая транзитивные пакеты, не сообщили об известных уязвимостях |

### Покрытие 20 сценариев

В VaultSyncTests задействованы настоящие репозитории, зашифрованные файлы, журнал и обмен. Управляемый ISyncChannel и выдача тестовых nonce изолируют точки отказа. В SyncSchedulerTests запросами управляет тестовый исполнитель. Отдельно проверены API и authority через interop.

| № задания | Что проверено | Где |
| --- | --- | --- |
| 1–3 | Создание, получение и обратное изменение пароля, карты и заметки, перечитывание файлов, отсутствие эха | BothDirectionsAndAllCategoriesReopenWithoutEcho, InstalledChecks.Exchange для заметки |
| 4–5 | Tombstone, конкурирующие правки, правка против удаления, ручной выбор и объединение полей | ConcurrentEditsRequireExplicitReviewAndTombstoneSurvivesReplay, EditAndDeleteRaceKeepsBothLeaves, ExplicitMergeCombinesReviewedFieldsOnly |
| 6–8, 12 | Offline, перезапуск до шифрования, нет выдачи nonce, сбой после записи в outbox до снятия dirty, новая правка до восстановления | OfflineRestartAndUncertainSealingKeepEncryptedDirtyIntent, NewOfflineEditBeforeRecoveryInheritsAlreadySealedParent |
| 9, 13–14 | Пропал ответ push, сохранены байты и batch ID. При отказе доступа и новой эпохе прежняя очередь и новая правка остаются на диске | LostPushRevokeAndRotationNeverDiscardOrReseal, enrollment и rotation interop |
| 10, 19–20 | Сбой замены файла до ACK, повторное применение, пропал ответ ACK, холодный старт после фиксации страницы, отказ устаревшей форме | FailedProjectionThenLostAckRetriesOnlyAfterDurableApply, IntegratedSyncSmoke, ItemDetailAndEditTests |
| 11, 18 | 101 событие двумя пакетами 100 и 1, две страницы, повтор с начала, 101 объект без дубликатов | MultipleBatchesDrainAndReplayIsIdempotent |
| 15–16 | Блокировка и смена поколения во время ожидания, отмена, поздний результат, пауза, срок повтора после перезапуска, offline и ручной повтор | GenerationChangeCancelsTransportAndFencesLateSuccess и остальные SyncSchedulerTests |
| 17 | Порча тега, operation ID, родителей, эпохи или привязки записи останавливает всю страницу без ACK | TamperRollsBackWholePageAndPreventsAck, HttpSyncChannelTests |

В Windows через InstalledChecks владелец отправил заметку редактору, редактор изменил её, владелец прочитал изменение после повторного открытия файлов. Использованы отдельные файлы и SQLite-журналы двух логических клиентов, общий синтетический локальный DEK, тестовое перенаправление на loopback, сервер Node и DynamoDB Local. Прогон открывает приложение с диагностическим кодом. Он не подтверждает работу всех экранов, полного VaultSyncRuntime с доверенным HTTPS или физической пары.

## Состав изменений

Опись 48 исходных файлов с SHA-256 сохранена локально в `sp057-sources.csv` рядом с TRX. SHA-256 описи `57a4f536f5283b21e09596b9383bc6d1ec85aa518b33e6f78539dde78008fd48`. Отчёт добавлен отдельно.

Во время подготовки отчёта параллельно изменялись сервер, контракты и тест RotationInteropCheck.cs. Для точного повтора использовать отдельную чистую копию HEAD e99f5a1 с наложенным локальным архивом `SecurePassword.Tests/TestResults/SP057/sp057-sources.zip` (SHA-256 `cf7f3dca7b83d0d3ffe8d63f034a2c21a9261967c346ac2e01523e24d89d3381`). В архиве сохранена версия теста до параллельной правки. Все 48 файлов сверены по описи. Результаты не распространяются на последующие изменения общего дерева.

| Каталог | Файлы |
| --- | --- |
| SecurePassword/SecurePassword | App.xaml.cs, SecurePassword.csproj |
| ↳ Backend(Art)/Data | IHasID.cs, PasswordEntry.cs, CardEntry.cs, NoteEntry.cs |
| ↳ sql(rus)/FileInputOutputClasses | FileWorker.cs, SecureRepository.cs, VaultImportTransaction.cs |
| ↳ ViewModels | Vault/ItemEditViewModel.cs, Vault/ItemDetailViewModel.cs, Vault/VaultViewModel.cs, Sync/SyncViewModel.cs |
| ↳ Views/Sync | VaultSync.cs, VaultSyncRuntime.cs, SyncScheduler.cs, SyncState.cs, SyncWakeEvents.cs, SyncWakeGate.cs, SyncStatusPage.cs, SyncStatusText.cs, SyncPage.xaml, SyncPage.xaml.cs, DevicePairingPage.cs, DeviceRotationWorkflow.cs, HttpDeviceAccessSource.cs |
| ↳ Views | Devices/DeviceAccess.cs, Devices/DevicesPage.cs, History/ConflictReview.cs, History/ConflictReviewPage.cs, Settings/SettingsPage.xaml.cs |
| SecurePassword/SyncStorage | SyncEnvelope.cs, SyncExchange.cs, SyncJournal.cs, HttpSyncChannel.cs |
| SecurePassword.Tests | SecurePassword.Tests.csproj, HttpSyncChannelTests.cs, ItemDetailAndEditTests.cs, VaultSyncTests.cs, SyncSchedulerTests.cs |
| experiments | IntegratedSyncSmoke/Program.cs, NativeHpkeInterop/Android/InstalledChecks.cs, NativeHpkeInterop/RotationInteropCheck.cs, SyncEnvelopePrototype/Program.cs, SyncEnvelopePrototype/SyncEnvelope.cs, SyncEnvelopePrototype/SyncEnvelopePrototype.csproj |
| Стенд | scripts/native/hpke-windows-installed.py, server/sync/test-fixtures/integrated-dotnet-smoke.mjs |

## Воспроизведение

PowerShell из корня репозитория. Нужны .NET 10 с MAUI, Android SDK, JDK 21, Node 24, Python и установленные зависимости стендов. Для чистого прогона использовать отдельный профиль и только синтетические данные. На этом компьютере SDK .NET 10.0.402. При отключённом встроенном NuGetAudit для сборки проверять пакеты отдельными командами сразу после восстановления каждой платформы.

```powershell
$out = 'SecurePassword.Tests/TestResults/SP057'
New-Item -ItemType Directory -Force $out | Out-Null
$py = '.venv-preview/Scripts/python.exe'
node --version
dotnet test SecurePassword.Tests -c Release -p:EnableSourceControlManagerQueries=false --logger "trx;LogFileName=sp057-release.trx" --results-directory $out
node --test server/sync/test/*.test.mjs server/sync/admin-preview/test/security-headers.test.mjs
& $py -B scripts/check-sync.py --reports "$out/python"
dotnet build experiments/IntegratedSyncSmoke -c Release
node server/sync/test-fixtures/integrated-dotnet-smoke.mjs experiments/IntegratedSyncSmoke/bin/Release/net10.0/IntegratedSyncSmoke.dll
foreach ($x in 'NonceReservationSmoke','SyncEnvelopePrototype','LanPairingPrototype','SelfHostedConnectionPrototype','SyncStatePrototype','SyncWakeSmoke','ConflictHistorySmoke','DevicePresentationSmoke') {
    dotnet run --project "experiments/$x" -p:EnableSourceControlManagerQueries=false -c Release
}
& $py -B scripts/verify-supply-chain.py --out "$out/sbom" --audit
```

```powershell
$app = 'SecurePassword/SecurePassword/SecurePassword.csproj'
$id = 'com.hillariot.vaultpass.sp057test'
$common = @('-c','Release',"-p:ApplicationId=$id",'-p:SP057Acceptance=true','-p:EnableSourceControlManagerQueries=false','-p:NuGetAudit=false')
$win = 'net10.0-windows10.0.19041.0'
dotnet build $app @common -f $win "-p:TargetFrameworks=$win" -p:RuntimeIdentifierOverride=win-x64 -p:WindowsPackageType=None
dotnet package list --project $app --no-restore --include-transitive --vulnerable --format json --source https://api.nuget.org/v3/index.json
dotnet build $app @common -f net10.0-android -p:TargetFrameworks=net10.0-android -p:AndroidPackageFormats=apk -p:AndroidKeyStore=false -p:RunAOTCompilation=false
& $py -B scripts/native/check-hpke-apk.py "SecurePassword/SecurePassword/bin/Release/net10.0-android/$id-Signed.apk"
foreach ($proj in $app,'SecurePassword/SyncStorage/SyncStorage.csproj') {
    dotnet package list --project $proj --no-restore --include-transitive --vulnerable --format json --source https://api.nuget.org/v3/index.json
}
```

На изолированном тестовом узле в каталоге DynamoDB Local 3.3.2 запустить `java '-Djava.library.path=DynamoDBLocal_lib' -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry -port 18756`. В другой консоли из корня выполнить команды ниже. После проверки остановить тестовый процесс. PostgreSQL запускать только на одноразовом локальном кластере с отдельной тестовой БД, например `psql -X -h 127.0.0.1 -p $port -U $testUser -d $testDb -v ON_ERROR_STOP=1 -f server/sync/postgresql/smoke.sql`.

```powershell
$env:SP056_DYNAMODB_LOCAL = 'http://127.0.0.1:18756'
$interop = 'experiments/NativeHpkeInterop'
$dll = "$pwd/native/hpke/win-x64/libcrypto-3-x64.dll"
$server = "$pwd/server/sync/test-fixtures/enrollment-dotnet-server.mjs"
node server/sync/nonce-authority/local-integration.mjs
dotnet run --project $interop -c Release -- --packaged "$pwd/native/hpke/win-x64" "$interop/Vectors/auth-x25519-aes256.json" "$out/windows.bin"
dotnet run --project $interop -c Release -- --enrollment $dll $server
dotnet run --project $interop -c Release -- --rotation $dll $server
& $py -B scripts/native/hpke-windows-installed.py --working-tree
```

Для отдельной UI-приёмки требуются обе сборки с указанным идентификатором, доверенный изолированный HTTPS-стенд, bootstrap, одобрение и завершённый enrollment. На каждой стороне открыть состояние синхронизации, выбрать «Включить тестовый обмен» и подтвердить. Проверить создание трёх типов на Windows, появление на Android без перезапуска, обратные изменения, паузу, offline с перезапуском, удаление и конфликт двух правок. Сопоставлять видимые поля, очередь и момент подтверждения. Затем проверить блокировку в полёте, отзыв и ротацию с непустой очередью. Обязателен контроль отсутствия отправки со старыми полномочиями. Это оставшийся протокол, результаты его выполнения пока отсутствуют.

При реализации сверены Context7 для dotnet/maui (ближайшая 10.0.51 к 10.0.41), dotnet/docs и sqlite_docs. Для отличающихся версий дополнительно использованы [жизненный цикл MAUI 10](https://learn.microsoft.com/en-us/dotnet/maui/fundamentals/app-lifecycle?view=net-maui-10.0), [MainThread](https://learn.microsoft.com/en-us/dotnet/maui/platform-integration/appmodel/main-thread?view=net-maui-10.0), [WaitAsync](https://learn.microsoft.com/en-us/dotnet/api/system.threading.semaphoreslim.waitasync?view=net-10.0) и [транзакции SQLite](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/transactions).

## Границы и решение о переходе

- ADB не обнаружил устройства, проверка ускорения эмулятора вернула код 6, драйвер недоступен. Не подтверждены текущий Android x86_64, UX на обеих платформах, реальная пара и работа всей цепочки на целевом доверенном стенде. Проверки разрывов в основном используют управляемые отказы и повторное открытие файлов. Полная устойчивость к потере питания и совместному откату хранилищ не установлена.
- Включение требует одновременно SP057Acceptance=true, выделенного ApplicationId и явного согласия. Отслеживание правок в тестовом пакете начинается до согласия, передача возможна после него. Нет автоматического экспорта нетронутых старых записей или подключения через разовый перенос SPP1. Полная замена подключённого vault через импорт блокируется.
- При изменении ключа или потере защищённой привязки обмен останавливается. Прежняя очередь сохраняется. Автоматическая миграция старой истории между эпохами, бесшовная повторная привязка и восстановление утраченной identity не реализованы. Устаревший журнал требует отдельной процедуры сверки. При большом числе записей стоимость повторного чтения всех актуальных ревизий требует измерения.
- Планировщик работает по сигналам в активном окне. Постоянной фоновой работы и периодического опроса Android нет. В этом подключении используются разрешённая сеть с Интернетом и HTTPS, сотовое соединение исключено. Поддержка строго локальной проверенной LAN этим прогоном не подтверждена.

### Семь открытых блокеров SP-056

1. Android arm64 runtime.
2. Физическая пара Android и Windows.
3. Реальная инвалидизация Windows DPAPI.
4. Android API 24 и среда с размером страницы 16 КиБ.
5. Полная конфигурация Compose.
6. Реальная AWS acceptance по отдельному плану и разрешению.
7. Независимая SP-012 с повторной проверкой замечаний.

**SP-058 не начата.** Оснований для перехода нет. Коммиты, push, удалённый CI, создание AWS-ресурсов, merge, публикация и развёртывание не выполнялись.
