# SP-056 — состояние и материалы проверки, 12 декабря 2026

**Задача не завершена.** Предыдущие изменения сохранены, внесены ограниченные
исправления и добавлены проверяемые механизмы отказа. Штатная выдача ключей,
bootstrap владельца, enrollment, обновление credentials и платформенный
rollback-resistant nonce anchor остаются критическими блокерами. Положительные
тесты ниже не являются приёмкой работающего сопряжения двух приложений.

## Исходное и итоговое состояние

- Ветка до и после работы: `acceptance/securepassword-platform-2026-12-04`.
- HEAD до и после: `d0c7ce90d303a0f64852ce18441dcabef904faec`.
  Это уже существовавший локальный коммит, не созданный в SP-056.
- Исходное дерево, staged, unstaged и untracked: пустые. Проверены `git status
  --porcelain=v2 --untracked-files=all`, оба diff и их статистика.
- GitHub `main` проверен через подключённый GitHub API:
  [`ab4a957ae336882b1057af7517969293c838eb5b`](https://github.com/ARCHBOTIK/operatsyonnie-systemi/commit/ab4a957ae336882b1057af7517969293c838eb5b).
  Он совпадает с локальными `main`/`origin/main` и является предком HEAD;
  `git rev-list --left-right --count main...HEAD`: `0 86`.
  Прямой `git ls-remote` не смог соединиться с github.com:443;
  fetch/merge для этой проверки не выполнялись.
- Все **55** SHA в третьем столбце
  `documents/sync/integration/clean-ref-map.csv` проверены через
  `git merge-base --is-ancestor`: отсутствующих предков **0**.
  Это проверка сохранности истории, не приёмка реализации каждой задачи.
- Итог: 6 изменённых tracked-файлов и 6 новых файлов, перечисленных ниже;
  staged по-прежнему пуст. `git diff --check` прошёл.
- Commit, push, merge, rebase, reset, публикация и deployment не выполнялись.
  Scheduler и UI двусторонней синхронизации SP-057 не подключались.

## Сохранение и восстановление

Отчёт `documents/sync/integration/acceptance-2026-12-08.md` описывает состояние
до коммита `d0c7ce9`. Исходники проверены отдельно: все 26 файлов его изменений
присутствуют в HEAD. В том числе сохранены `HttpSyncChannel`, общая TLS-политика,
ссылка MAUI на SyncStorage, `SyncExchange.HasMore`, проверки base64url, тесты,
Python runner, исправления recovery и preview CI. Восстанавливать отсутствующие
исходники этого прогона не потребовалось. Старый отчёт не переписан.

До изменений создана локальная резервная копия в игнорируемом
`SecurePassword.Tests/TestResults/SP056/`:

- `baseline.txt`: исходные ветка, SHA, чистота дерева и проверка 55 предков;
- `unstaged.patch`, `staged.patch`: пустые исходные diff;
- `previous-run.patch`: полный binary diff исходников `bb49220..d0c7ce9`.

Пользовательские БД, vault, credentials, реальные ключи и прочие ignored-файлы
в копию не включались. Финальные исходники дополнительно сопровождаются
`source-sha256.csv`, `sp056-tracked.patch` и копиями новых файлов в `new-source/`.

## Анализ контрактов и границ готовности

Изучены SP-003, SP-012, ADR-007/008/009/010/011/024/041/042/043/045,
`pairing-v1.md`, оба OpenAPI, HPKE diagnostics, nonce_ledger, pairing_policy,
device_revocation, клиент/Workflow/Page сопряжения, ключи и сеансы приложения.

| Компонент | Проверенное состояние | Нельзя считать готовым |
| --- | --- | --- |
| HTTP transport / journal | Общий код, ограничения HTTPS, bounded responses, сохранение bytes и idempotency; сквозной fixture проходит | Два штатных клиента с реальным enrollment |
| DevicePairingClient | Уже поддерживает P-256 proof и v2 binding X25519 public key | Генерация/защищённое хранение X25519 identity и выдача ключей в UI |
| Workflow / Page | P-256 identity в SecureStorage, восстановление заявки; Page всё ещё создаёт v1 | Полноценное v2 сопряжение: provider recipient key отсутствует |
| server/device-pairing | Проверка proof/owner decision, времени, fingerprint, vault/origin и сохранение намерения | Ни `approval_recorded`, ни знание request ID не дают scope/ключ/credential |
| NativeHpkeInterop | Изолированная OpenSSL HPKE Auth диагностика X25519/HKDF-SHA256/AES-256-GCM | Поддерживаемая упакованная зависимость Android/Windows и штатный lifecycle ключей |
| PairingEpochBox | Diagnostic context-bound packet; 112-byte key+receipt format описан в README | Принятый production HTTP contract доставки и доверенный bootstrap sender key |
| verified-enrollment.mjs | Только test-fixture; receipt commitment + P-256 signature, атомарные read scope/credential и точный retry | Production enrollment, write/ack, refresh и owner bootstrap |
| device-access.mjs | Проверка scoped short-lived bearer и отзыва на каждом запросе | Самостоятельная криптографическая проверка enrollment; trusted provisioning остаётся предпосылкой |
| workspace/key-epoch | Opt-in модели ролей, ACL, точных recipients, expiry и rotation fence | Единая подключённая authority/transcript/key lifecycle с Sync API |
| nonce_ledger / pairing_policy / device_revocation | Эксперименты с синтетическими предпосылками; тесты повторены | Платформенная защита от совместного rollback, реальный KEM и доверенные сессии |
| keyManager / VaultSessionService | Локальный password-wrapped DEK и сеансы; не источник sync epoch key | Хранилище sync credentials/recipient identity и независимое монотонное состояние |
| DevicesPage | Предусмотрен IDeviceAccessSource, по умолчанию отсутствует | Подключённый отзыв с атомарной ротацией ключей |

Draft OpenAPI описывает enrollment с purpose-bound one-use credential и
не выдаёт reusable bearer в receipt. Runtime OpenAPI и handler такого endpoint
не реализуют; pairing-v1 прямо оставляет рабочий допуск отдельной стадией.
Fixture read-token exchange нельзя объявить согласованным production API.

ACL ADR-041/043 запрещают выдавать единый ключ участникам с разной видимостью
коллекций/записей. Поэтому расширять fixture grants до read/write/ack без единой
проверенной authority и криптографических областей доступа небезопасно.
Новый протокол в обход этих требований не создавался.

## Внесённые изменения

1. `DevicePairingClient.CheckState` повторно проверяет срок заявки после ответа
   HTTP. Задержавшийся `approval_recorded` не принимается после истечения.
2. Workflow при импорте сохранённого PKCS#8 проверяет именно кривую P-256,
   дополнительно к размеру и полному потреблению буфера.
3. Page считает fingerprint по обоим ключам при наличии recipient key.
   Наличие этого исправления не превращает нынешнюю v1 Page в v2 enrollment.
4. Добавлено внутреннее ядро `NonceReservationLedger` в SyncStorage:
   открывает только уже provisioned SQLite state (`ReadWrite`, без автосоздания),
   использует FULL synchronous и immediate transaction, проверяет binding
   vault/epoch/key commitment/writer/budget/counter, сначала вызывает anchor,
   затем фиксирует локальный счётчик и только потом возвращает 12-byte nonce
   `uint32 writer || uint64 counter`, big-endian, как ADR-007.
   Счётчик консервативно ограничен uint32, бюджет задаётся явно.
5. Контракт `INonceReservationAnchor.Advance` требует атомарного сравнения,
   необратимого расходования счётчика, проверки регистрации/отзыва и общего
   бюджета ключа по всем writers. После потери ответа или локального commit
   расхождение запрещает новую выдачу. Нет reset, inference или auto-repair.
   Ошибки выдачи не раскрывают пути БД/ответы provider.
6. По умолчанию anchor отсутствует и выдача nonce запрещена.
   В библиотеке нет реализации anchor поверх второго файла/SecureStorage.
   Ядро не подключено к шифрованию приложения: writer enrollment, привязка
   commitment к фактическому ключу и реальный anchor остаются блокерами.
7. Добавлены 14 .NET security cases и отдельный C# process-crash smoke.
   Smoke прекращает дочерний процесс с кодом 37 после записи синтетического
   anchor, до локального commit; следующий запуск ledger отказывает.
   File anchor с Flush(true) существует только в экспериментальном harness;
   его нельзя переносить в приложение.
8. Crash smoke включён в существующий preview CI; синтаксис YAML и локальная
   команда проверены. Изменённый workflow в GitHub Actions ещё не исполнялся.

## Nonce: ограничения платформ и совместимое продолжение

Документированные SecureStorage/Keystore механизмы защищают секреты; такая
защита сама по себе не доказывает наличие независимого монотонного счётчика.
Android backup exclusions уже имеются, но не доказывают защиту от всех restore
и clone. Windows SecureStorage использует DataProtectionProvider; его защита
значений также не является доказательством невозможности отката.
См. [MAUI SecureStorage](https://learn.microsoft.com/en-us/dotnet/maui/platform-integration/storage/secure-storage?view=net-maui-10.0)
и [Android Keystore](https://developer.android.com/privacy-and-security/keystore).

Для данных Android/Windows конфигураций требуемая гарантия не установлена.
Два SQLite-файла, encrypted preferences, GUID или перезапускаемый счётчик
не предлагаются как замена. Совместное восстановление client+anchor делает
модель недействительной и остаётся явным пределом тестов.

Совместимые с ADR-007 варианты для отдельного согласования:

- Независимая authority с rollback-resistant CAS по actual key commitment,
  непереиспользуемой регистрацией writer и общим бюджетом ключа; при отсутствии
  связи/доверенного состояния новое sync-шифрование запрещено. Восстановление
  самого сервера/authority также должно сохранять эту гарантию.
- После restore/утраты доверия — проверенное повторное enrollment и **новый
  независимый ключ эпохи**, atomic fence и envelopes для точного набора устройств
  по ADR-009/043. Изменение только номера epoch при том же ключе недостаточно.

Ни один вариант не считается уже реализованным или автоматически согласованным.
Повтор отправки сохранённого ciphertext не должен расходовать новый nonce.

## Тестирование на синтетических данных

Среда: Windows 10.0.22631 x64, .NET SDK 10.0.402/runtime 10.0.13,
Node 26.13.1, Python 3.12.16. Тестовые зависимости установлены в локальный
игнорируемый `.venv-preview`: jsonschema 4.26.0, PyYAML 6.0.4.

| Проверка | Итог | Предел доказательства |
| --- | --- | --- |
| Полная .NET-серия | 317 passed, 0 failed, 0 skipped | 303 прежних + 14 новых cases; source-linked код, без native UI |
| Итоговый повтор новых security cases | 14 passed | После добавления test friend assembly/crash harness |
| Node API + admin headers | 62 passed | Включая receipt retry, authz/revoke/epoch/ACL fixtures |
| Python, 11 серий | 79 passed, 4 skipped, 0 failed | 4 серверных POSIX restore-теста пропущены на Windows |
| IntegratedSyncSmoke → HTTP → SQLite | 3 PASS-сценария | Fixture issuance и FixtureNonceWriter остаются только в harness |
| Новый NonceReservationSmoke | PASS | Реальное завершение процесса; anchor синтетический |
| Windows Release net10.0-windows10.0.19041.0 | Успех, 0 ошибок, 84 предупреждения | WindowsPackageType=None, win-x64; установка/MSIX не проверены |
| Android Release net10.0-android | Успех, 0 ошибок, 86 предупреждений | Preview ApplicationId, SDK debug key, APK, AOT=false; устройство не проверено |
| NativeHpkeInterop build | Успех, 0 ошибок/предупреждений | Native vectors/межплатформенный обмен не запускались |
| Preview YAML / git diff --check | PASS | Не заменяет запуск GitHub Actions |

Новые cases покрывают v2 request/resume с прежними ключами; подмену recipient
и downgrade; неверный fingerprint/expiry до отправки; expiry во время ответа;
отказ protected save до сети; конкурентные ledger instances и два writers;
общий бюджет; reopen; восстановленный snapshot/clone; потерянный ответ anchor;
ошибку локальной фиксации после anchor; отсутствие anchor/state, corruption и
unregistered writer; смену binding/epoch/key/budget; плохие и исчерпанные counters.
Существующие Node/Python серии проверяют повтор receipt/приглашения, отсутствие
прав, отзыв и смену epoch. Некорректный HPKE packet и реальное v2 enrollment
двух приложений в этом прогоне не приняты: native vectors не выполнялись.

Первоначальные ошибки окружения учтены и не засчитаны как успех:

- В песочнице MSBuild не прочитал системный Git config; последующие проверочные
  сборки используют `EnableSourceControlManagerQueries=false`.
- Первый полный .NET-прогон: 316 passed / 1 failed — Windows CNG не смог
  импортировать временный PKCS#8 при возобновлении Workflow. Разрешённый повтор
  вне песочницы дал 317/317; платформенная CNG-проверка не была подменена mock.
- Первые no-restore сборки не нашли assets для HPKE/Windows; обычный restore
  и сборка вне песочницы прошли. NuGet.Config в песочнице был недоступен.
- Первый Python-runner не нашёл jsonschema/PyYAML. После установки закреплённых
  зависимостей все серии повторены в `python-final/`.

Node 26 отличается от preview CI Node 24. Не запускались deployed TLS smoke,
PostgreSQL/Compose, native Android/Windows pairing, Keystore invalidation,
Windows different-user credentials и независимая security-проверка.

Основные команды воспроизведения из корня:

```powershell
dotnet test SecurePassword.Tests/SecurePassword.Tests.csproj -c Release -p:EnableSourceControlManagerQueries=false
node --test server/sync/test/*.test.mjs server/sync/admin-preview/test/security-headers.test.mjs
.venv-preview/Scripts/python.exe -B scripts/check-sync.py --reports SecurePassword.Tests/TestResults/SP056/python-repeat
dotnet run --project experiments/NonceReservationSmoke -c Release -p:EnableSourceControlManagerQueries=false
dotnet build experiments/IntegratedSyncSmoke -c Release -p:EnableSourceControlManagerQueries=false
node server/sync/test-fixtures/integrated-dotnet-smoke.mjs experiments/IntegratedSyncSmoke/bin/Release/net10.0/IntegratedSyncSmoke.dll
```

Логи и TRX: `SecurePassword.Tests/TestResults/SP056/`:
`dotnet-unit.log`, `dotnet-unit-unsandboxed.log`, `sp056-unit-unsandboxed.trx`,
`security-final.log`, `sp056-security-final.trx`, `node.log`, `python/`,
`python-final/`, `python-dependencies.log`, `integrated-sync.log`,
`nonce-crash.log`, `hpke-build.log`, `windows-build.log`, `android-build.log`.

## Context7 и документация

Context7 MCP использован до изменений. Версии сверены с csproj:
MAUI Controls 10.0.41, Microsoft.Data.Sqlite 10.0.15,
Konscious.Security.Cryptography.Argon2 1.3.1; нового crypto package не добавлено.

| Запрос | Полученный индекс | Использование |
| --- | --- | --- |
| Resolve .NET MAUI → `/dotnet/maui`; query SecureStorage/Keystore/Windows restore, version 10.0.41 | Ближайшая 10.0.51; точной 10.0.41 нет | GetAsync/SetAsync, ограничения свидетельства о rollback |
| Resolve .NET → `/dotnet/docs`; query SQLite concurrency и HttpClient cancellation, version 10.0 | Current docs, точного 10.0 нет | Immediate transactions, конкуренция/timeouts; HTTP policy сохранена |
| Resolve Microsoft.Data.Sqlite 10.0.15 | Точного совпадения нет, поиск вернул общий SQLite | Не приписывается точной версии пакета |
| `/dotnet/docs`; query AesGcm/nonce, version 10.0 | Current docs | Проверка соответствия 12-byte nonce; формат ADR-007 не менялся |

Источники Context7: [MAUI API 10.0.51](https://github.com/dotnet/maui/blob/10.0.51/src/Essentials/src/PublicAPI/net/PublicAPI.Shipped.txt),
[Microsoft.Data.Sqlite transactions](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/transactions),
[database errors](https://learn.microsoft.com/en-us/dotnet/standard/data/sqlite/database-errors),
[HttpClient cancellation sample](https://github.com/dotnet/docs/blob/main/docs/fundamentals/networking/snippets/httpclient/Program.Cancellation.cs),
[cross-platform cryptography](https://learn.microsoft.com/en-us/dotnet/standard/security/cross-platform-cryptography).
Для платформенных деталей дополнительно прочитаны официальные SecureStorage и
Android Keystore по ссылкам выше. Документация не использовалась для придумывания
нового протокола или объявления platform monotonic guarantees.

OpenSSL diagnostics ссылаются на API 3.5; production dependency и точные
поставляемые Android/Windows binaries в csproj отсутствуют. Проверка документации
точной production crypto/Keystore provider версии поэтому остаётся открытой.

## Изменённые и новые файлы

Изменены:

- `.github/workflows/securepassword-preview.yml`
- `SecurePassword.Tests/SecurePassword.Tests.csproj`
- `SecurePassword/SecurePassword/Views/Sync/DevicePairingClient.cs`
- `SecurePassword/SecurePassword/Views/Sync/DevicePairingWorkflow.cs`
- `SecurePassword/SecurePassword/Views/Sync/DevicePairingPage.cs`
- `SecurePassword/SyncStorage/AssemblyInfo.cs`

Добавлены:

- `SecurePassword/SyncStorage/NonceReservationLedger.cs`
- `SecurePassword.Tests/DevicePairingSecurityTests.cs`
- `SecurePassword.Tests/NonceReservationLedgerTests.cs`
- `experiments/NonceReservationSmoke/NonceReservationSmoke.csproj`
- `experiments/NonceReservationSmoke/Program.cs`
- `SP-056-report.md`

## Передача независимому рецензенту и продолжение SP-057

Рецензент не назначен. Это самопроверка автора; SP-012 не закрыт.
Передать HEAD вместе с незакоммиченным diff, новыми файлами и SHA-256 manifest,
указанные контракты, оба клиентских build log, TRX, crash log и синтетические
harness. TestResults игнорируется Git: при передаче через Git предоставить его
отдельно, без реальных ключей/данных. После любого изменения исходников manifest
и соответствующие результаты требуют обновления.

Проверить независимо:

1. Packaged HPKE provider, Auth sender trust и v2 fingerprint, KEM invalid-input
   checks, межплатформенные vectors, envelope context, expiry и receipt replay.
2. Атомарность receipt consumption/ACL grant/credential issuance, idempotent
   recovery lost responses, refresh proof, owner bootstrap и fail-closed revoke.
3. Единый key-epoch barrier на каждом read/write/ack; rotation с независимым
   ключом и точным набором recipients; отдельные keys при разной видимости ACL.
4. Реальный anchor: необратимый CAS, uniqueness writer по фактическому ключу,
   общий бюджет, crash и rollback клиента/authority, клоны и исчерпание.
   Тестовые anchors из обоих harness не являются реализацией этого пункта.
5. Native secure key lifecycle, блокировка во время работы/смена сеанса,
   очистка epoch keys, key invalidation и восстановление без скрытого reset.

Перед SP-057 требуется закончить SP-056: утвердить и реализовать отсутствующую
операционную стадию на существующих pairing/HPKE контрактах, выбрать и упаковать
provider, связать identity/receipt/ACL/credential refresh и owner bootstrap,
подключить проверенную rotation/revoke и безопасное writer enrollment/anchor.
Не подключать вместо них `FixtureNonceWriter`, read-grant fixture или
`approval_recorded`. При восстановлении не возобновлять шифрование под прежним
ключом без доказанной уникальности nonce. Только после этих проверок подключать
edit → encrypted journal → transport → authenticated projection и scheduler.

Критерии задания: №1 выполнен; №2 частично; №3 не выполнен; №4 только
условное ядро с отказом, штатная гарантия не выполнена; №5 частично;
№6 не выполнен из-за перечисленных блокеров; №7 материалы подготовлены.
**SP-056 не завершена, готовность к SP-057 и production не заявляется.**
