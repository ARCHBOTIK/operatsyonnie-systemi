# SP-056 · Исправления по результатам SP-012

**READY FOR RE-REVIEW** · 13 декабря 2026 года

Исправлены F-01–F-07. Это авторская техническая проверка. Предыдущее решение SP-012 остаётся REJECTED до новой независимой оценки. SP-056 не принята окончательно, разрешения на SP-057 нет.

## Предмет повторной проверки

Ветка `acceptance/securepassword-platform-2026-12-04`, база интеграции `bb4922072b312f7ceaa74663f419bfa05496d783`. Проверенный ранее SHA `560c6bde34e414f6cca8f5a9642b5be5ec865665` является предком HEAD `e99f5a1b85bae1a302263d093feb3e389197822b`. Единственный последующий коммит изменил шесть файлов документации и статусов. В истории достижимы 55 из 55 исходных задач по clean-ref-map.csv. Индекс пуст. Исправления не закоммичены.

Основной объект проверки — [изолированный архив исходников](SecurePassword.Tests/TestResults/SP056-stage5/SP-056-review.zip), SHA-256 `0a1de420896bfa3eb72adad9a1a9f92bf6cf41c972c560b52582117a70d287e8`. Он содержит 508 файлов, включая 38 отличий от HEAD. [Манифест](documents/sync/SP-056-remediation-manifest.csv) фиксирует пути, SHA-256 и строки результата. Stage5Lines относится к отличиям от рабочего дерева на входе, ReviewLinesVsHEAD — к отличиям снимка от HEAD. Для удалённых фрагментов отмечена ближайшая строка. CSV и этот отчёт созданы после упаковки.

В начале сессии уже были 42 изменённых и 9 неотслеживаемых файлов, включая заготовки F-01, F-02 и независимое заключение. В [каталоге доказательств](SecurePassword.Tests/TestResults/SP056-stage5/) сохранены HEAD.zip, before.csv, копии исходных правок в before/, parallel.patch, index.patch и status-before.txt. В ходе работы появился чужой SP-057-report.md, два временных .pyc исчезли из списка файлов. Копии исходного кэша сохранены. Параллельные файлы в индекс не добавлялись.

Архив собран из HEAD с исправлениями SP-056. В DevicePairingPage.cs исключены параллельные вызовы SyncRuntime и рефакторинг создания writer, в IntegratedSyncSmoke/Program.cs оставлен совместимый с HEAD вызов тестового шифрования, в InstalledChecks.cs исключена параллельная проверка VaultSync. Для прочих 35 файлов из манифеста байты совпадают с текущим деревом. Архив и журналы в TestResults локальные, Git их игнорирует. Для воспроизведения использовать именно архив и внешние инструменты, указанные ниже.

## Замечания и доказательства

| ID | Приоритет | Статус | Результат и проверка |
|---|---|---|---|
| F-01 | High | FIXED | Независимая сверка привязана к действию и составу. В отрицательных сценариях ноль публикаций. R1, R3, R5 |
| F-02 | High | FIXED | Подтверждённое истечение открывает окно заново, ошибочные ответы сохраняют pending ACK. R1, R4 |
| F-03 | Medium | FIXED | Различены отказ до commit, потеря ответа после commit и неопределённый результат. R2, R4, R5 |
| F-04 | Medium | FIXED | 11 реальных ответов проверены по обеим схемам и клиентом. R1–R4 |
| F-05 | Low | FIXED | Генерация сохраняет 18 путей и локальные ссылки. R3 |
| F-06 | Low | FIXED | Проверены 0, 1, 256, 257, исчерпание и повторное использование слотов. R2, R3 |
| F-07 | Low | FIXED | Исправный writer дошёл до retired-записи внешнего адаптера без выдачи nonce. R5 |

Точные строки каждого файла даны в [CSV](documents/sync/SP-056-remediation-manifest.csv). Ниже номера строк относятся к рабочей копии. Изменения E и контрактов [согласованы пользователем](documents/sync/SP-056-remediation-decisions.md). См. [ADR-004](documents/sync/ADR-004-sync-wire-contract.md), [ADR-018](documents/sync/ADR-018-incremental-pages.md) и [ADR-056](documents/sync/ADR-056-security-foundation.md#L158).

### F-01 · Получатели

Чтение проверенного кода подтвердило, что сверка снимка сервера сама по себе позволяла использовать неподтверждённый ключ. Утечка реальных данных не исследовалась. [review-rotation.py](scripts/review-rotation.py) проверяет независимый реестр владельца без HTTP. На подключённом устройстве отображаются локальные отпечатки для сверки. Операции rotate, revoke и recovery требуют ввода внешнего SHA-256. Внутренний снимок используется только для проверки актуальности. Введённое подтверждение связывает vault, эпоху, версию, действие, цель, новый TableId при recovery и отсортированные ID, роли и SHA-256 P-256 SPKI и X25519 оставшихся устройств.

Изменены DeviceAccess.cs:8–31, DevicesPage.cs:31–152, HttpDeviceAccessSource.cs:58–69, DevicePairingPage.cs:275–286,333–345 и DeviceRotationWorkflow.cs:91–92,137–182,227–257. Проверяется формат защищённого журнала, контекст, план до упаковки и повторно прочитанная запись перед publish. Старый журнал без контекста блокирует выпуск. Fence и требование всех квитанций сохранены.

EnrollmentWriterTests.cs:33–57 и test_registry.py проверяют общий вектор. RotationInteropCheck.cs:90–172,199–217,255–271 строит эталон из локальных идентичностей и истории, пропускает ввод через RecipientReview. Проверены отсутствие подтверждения, обе подмены ключей, роль, добавление, исключение, цель, версия, vault, эпоха, изменение плана на cold resume, старый журнал и перестановка. Контроль HTTP publish и пустого списка конвертов выявляет преждевременную публикацию. Обычная ротация, отзыв и смена authority завершились. Автоматизирован путь от модели подтверждения до издателя, ручная работа с экраном и реальным независимым каналом остаётся открытой. Нужен актуальный защищённый реестр.

### F-02 · Восстановление ACK

На канале из HEAD с расширенным smoke воспроизведено Unsupported Sync API response при настоящем 410 после TTL (baseline.log). Причина — общий фильтр application/json для успешных ответов и ошибок. Первый вариант стенда не собрался из-за разницы сигнатур тестового writer, после выбора вызова из HEAD исходный сбой воспроизвёлся.

HttpSyncChannel.cs:105–156,251 отделяет ограниченный application/problem+json и проверяет статус, тип, код и необязательные поля. Только 204 подтверждает доставку. Только достоверный 410 cursor_expired снимает просроченный запрос и позволяет SyncExchange заново получить окно от долговременной позиции сервера. Существующие транзакции SyncJournal и дедупликация сохранены.

HttpSyncChannelTests.cs:123–142, IntegratedSyncSmoke/Program.cs:62–95 и integrated-dotnet-smoke.mjs:129–138,179–191 проверили commit до ACK, холодные процессы, TTL, перезапуск API, потерю ответа после ACK, повторное чтение и отсутствие второго применения. При повреждении Problem, чужом коде, 403 и 503 запись и позиция сохранились. На диске осталась одна ревизия. Риск потери долговременной БД или доверия к серверу остаётся.

### F-03 · Регистрация

До изменения после истечения 60 секунд устройство без grant получало общий отказ и не могло безопасно сменить identity. Проверено исходным тестом истечения и чтением пути создания заявки. В device-enrollment.mjs:182–225 фиксируется body_hash вместе с выдачей допуска. При наличии grant приоритет у точного повтора с прежним enrollmentId. При отсутствии grant проверяются токен, vault, устройство, привязка ключа, отсутствие scope и истечение. Ответ 410 enrollment_expired выдаётся только после успешного commit необратимого истечения. При утраченной привязке остаётся 403.

DeviceEnrollmentWorkflow.cs:247–293,388–400,453–456 и DevicePairingPage.cs:368–370,427–445 сохраняют терминальный признак. Владелец устройства явно завершает попытку, затем отдельно создаёт новую заявку. Удаление identity предшествует удалению отметки. EnrollmentInteropCheck.cs:84–129, enrollment-dotnet-server.mjs:48–59 и enrollment-production.test.mjs:122–132,194–219 проверили 61 секунду реального ожидания, потерю до и после commit, отмену, прерывание очистки, новую заявку, повтор после двух TTL, отказ транзакции и отсутствие binding. Сохранены receipt v2 и одноразовость. Ограничения — потеря локального состояния, недостоверная история сервера, старые записи без binding и сбой до сохранения ReceiptConfirmed.

### F-04 · Problem и 429

В исходном прогоне все 10 собранных ответов не прошли обе схемы из-за title, часть из-за кодов. Реализация имела ветви 429 без заголовка. openapi.yaml:52–61,173–182,1130–1165 и openapi.runtime.json:208–231,356–379,1265–1505 задают закрытые коды, title при наличии равен code, requestId соответствует Id, неизвестные поля запрещены. Документированы семь фактически возвращаемых кодов и новый enrollment_expired. Тело не содержит retryAfter. Успешные представления сохранены.

device-enrollment.mjs:245–246,281–282 и device-pairing.mjs:73,142–146 вычисляют ожидание до первого истечения. Для минутного лимита сохранён расчёт остатка окна. HttpSyncChannel.cs:112–156, DevicePairingClient.cs:63–73,207 и обработчики запросов enrollment, owner и rotation проверяют 429 и передают время повтора. HttpSyncChannelTests.cs:173–195 проверяет неправильные заголовки.

enrollment-production.test.mjs:234–282, check_wire.py и IntegratedSyncSmoke/Program.cs:10–31 проверили фактические ответы 400/403/409/410/429/503, обе разновидности 410, четыре причины 429 и отсутствие исходных полей. Для отдельного pairing/challenge проверен общий RateLimited. Проверено 11 ответов, включая повтор 503. Время ожидания не гарантирует свободный слот.

### F-05 · Генератор

Старый render_runtime_contract.py выводил 5 путей из 18, исключал enrollment и security scheme. Строки 1–29 теперь сохраняют полный контракт и добавляют обе пробы. test_runtime.py:11–27 сравнивает разобранные документы и проходит локальные ссылки. Получено равенство, все ссылки разрешены. Это проверка текущей поверхности API, не полная сертификация совместимости.

### F-06 · Writer

При сопоставлении кода и схемы выявлены три поля writer с максимумом 4294967295. openapi.nonce.json:176–179,223–226,266–269 и dynamodb.mjs:126 ограничивают профиль диапазоном 1–256 без изменения writer32 + counter64. test_runtime.py:29–41 и nonce-authority.test.mjs:47–60 проверили обе границы, запрет 0 и 257, исчерпание всех слотов, отсутствие перераспределения после отзыва, точный повтор без сброса счётчика. Полное исчерпание проверено на двойнике SDK. Облачные гарантии не проверялись.

### F-07 · Retirement

Старый тест повторно обращался к writer с уже установленным Failed, поэтому внешний отказ не доказывался. В RotationInteropCheck.cs:82–87,137–146 и enrollment-dotnet-server.mjs:12–29,45–66 независимый исправный writer сначала получил nonce. Следующий реальный запрос прошёл обе проверки допуска и ожидал перед вызовом адаптера. После retirement запрос передан в production advance. В local-test-backend.mjs:18–27 зафиксировано согласованное чтение старого домена, retired=true, active=false, совпадающий счётчик 1, неотозванный слот и свободный бюджет. Адаптер отказал, клиент nonce не получил. Неопределённый результат и локальный запрет первого writer проверены отдельно. Использован DynamoDB Local с эмуляцией метаданных таблицы.

## Регрессия и воспроизведение

Среда Windows x64, .NET SDK 10.0.402, Node 24.24.0, Python 3.12.16, OpenSSL 3.5.10, Java 21 и DynamoDB Local 3.3.2. При проверке библиотек использованы Context7 для .NET runtime, Node, OpenAPI и MAUI, локальные закреплённые версии пакетов и исходники. При расхождении версий справочная выдача не заменяет проверку установленной сборки.

| Проверка | Изолированный снимок | Рабочая копия |
|---|---|---|
| R1 .NET Release | 354/354 | 373/373 с параллельными тестами |
| R2 Node | 91/91 | 91/91 |
| R3 Python | 82 прошли, 6 POSIX пропущены | 82 прошли, 6 POSIX пропущены |
| R4 IntegratedSyncSmoke, wire | PASS, 11 ответов | PASS, 11 ответов |
| R5 Enrollment, rotation, DynamoDB Local | PASS | PASS |
| Windows Release | 84 предупреждения, 0 ошибок | 84 предупреждения, 0 ошибок |
| Android Release и сверка APK | 86 предупреждений, 0 ошибок | 86 предупреждений, 0 ошибок |

Сопоставление названий с stage4-release.trx, node-ttl.log и python-final подтвердило наличие всех прежних 335, 87 и 79 тестов соответственно и шести POSIX-проверок. В отдельном архиве добавились 19, 4 и 3 случая. Результаты представлены в isolated.trx, isolated-*.log, isolated-python/, verified.trx, nodes-final.log и python/. Числа двух прогонов не суммируются.

Запускать из короткого пути распакованного архива. В PATH нужны Node 24, .NET 10 с workloads, Python с PyYAML и jsonschema. Папка результатов находится вне исходников. npm ci выполняется в свежей копии. Для R5 требуется отдельный локальный эмулятор с синтетическими таблицами. Облачные параметры не использовать.

```powershell
$d = Join-Path $env:TEMP ("sp056-" + [Guid]::NewGuid().ToString("N"))
New-Item $d -ItemType Directory
# R1
dotnet test SecurePassword.Tests/SecurePassword.Tests.csproj -c Release -p:EnableSourceControlManagerQueries=false --logger "trx;LogFileName=isolated.trx" --results-directory $d
# R2
npm.cmd ci --prefix server/sync/nonce-authority --ignore-scripts --no-audit --no-fund
node --test server/sync/test/*.test.mjs server/sync/admin-preview/test/security-headers.test.mjs
# R3
python -B scripts/check-sync.py --reports "$d/python"
python -B documents/sync/render_runtime_contract.py > "$d/generated.json"
# R4
dotnet build experiments/IntegratedSyncSmoke -c Release
python -B tests/sync_contract/check_wire.py
node server/sync/test-fixtures/integrated-dotnet-smoke.mjs experiments/IntegratedSyncSmoke/bin/Release/net10.0/IntegratedSyncSmoke.dll
# R5. В отдельной консоли из папки эмулятора запустить
# java "-Djava.library.path=DynamoDBLocal_lib" -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry -port 18756
$env:SP056_DYNAMODB_LOCAL = "http://127.0.0.1:18756"
node server/sync/nonce-authority/local-integration.mjs
dotnet run --project experiments/NativeHpkeInterop -c Release -- --enrollment "$pwd/native/hpke/win-x64/libcrypto-3-x64.dll" "$pwd/server/sync/test-fixtures/enrollment-dotnet-server.mjs"
dotnet run --project experiments/NativeHpkeInterop -c Release -- --rotation "$pwd/native/hpke/win-x64/libcrypto-3-x64.dll" "$pwd/server/sync/test-fixtures/enrollment-dotnet-server.mjs"
# R6
dotnet run --project experiments/NonceReservationSmoke -c Release
dotnet run --project experiments/LanPairingPrototype -c Release
dotnet run --project experiments/SelfHostedConnectionPrototype -c Release
dotnet run --project experiments/NativeHpkeInterop -c Release -- --packaged "$pwd/native/hpke/win-x64" experiments/NativeHpkeInterop/Vectors/auth-x25519-aes256.json "$d/native.bin"
python -B scripts/verify-supply-chain.py --out "$d/sbom" --audit
# R7
dotnet build SecurePassword/SecurePassword/SecurePassword.csproj -c Release -f net10.0-windows10.0.19041.0 -p:TargetFrameworks=net10.0-windows10.0.19041.0 -p:RuntimeIdentifierOverride=win-x64 -p:WindowsPackageType=None -p:EnableSourceControlManagerQueries=false
dotnet build SecurePassword/SecurePassword/SecurePassword.csproj -c Release -f net10.0-android -p:TargetFrameworks=net10.0-android -p:AndroidPackageFormats=apk -p:AndroidKeyStore=false -p:RunAOTCompilation=false -p:ApplicationId=com.hillariot.vaultpass.preview -p:EnableSourceControlManagerQueries=false
python -B scripts/native/check-hpke-apk.py SecurePassword/SecurePassword/bin/Release/net10.0-android/com.hillariot.vaultpass.preview-Signed.apk
```

R6 дополнительно проверен в рабочей копии. NonceReservationSmoke отказал при устаревшем локальном счётчике. LAN и self-hosted прошли проверки сертификатов, перенаправлений и ограничений ответа. Windows HPKE прошёл packaged-вектор и workflow. Изолированная инструментированная копия Windows MAUI с отдельными именами SecureStorage прошла bootstrap, enroll, resume и invalidated (`python -B scripts/native/hpke-windows-installed.py --working-tree` из общего checkout с DynamoDB Local). Здесь invalidated означает проверку отсутствия тестовых записей после их удаления. Отказ DPAPI не моделировался.

Для PostgreSQL 18 был создан новый кластер initdb с SCRAM и одноразовым паролем, только на 127.0.0.1:28756. Первый запуск initdb отклонил --pwfile=-, повтор с временным файлом пароля и его очисткой прошёл. Вызов `psql -X -w -U sp056_test -d postgres -h 127.0.0.1 -p 28756 -f server/sync/postgresql/smoke.sql` дал INSERT 0 10000 и ROLLBACK. Кластер остановлен. В sbom/ зафиксированы три native-артефакта, 67 admin и 31 nonce npm name/version. На момент прогона оба npm audit вернули total=0. Это не независимая оценка криптографии.

## Сборки и границы доказательств

Изолированная Windows Release, SHA-256 VaultPass.dll `0b2c144466ae204d142081525128eaedfd2230377b75cf0d1d3f2dace83fee2f`. Первая изолированная сборка Android в глубоком пути TestResults завершилась APT2098/APT2261 при открытии ресурса AAPT2. После распаковки того же ZIP в короткий временный каталог сборка и проверка обоих ABI прошли. SHA-256 изолированного APK `e8a475934540e744b1b043492686cdb5ba4f82770c06a4a7d216782336defb42`. В общем дереве SHA-256 APK `f0bf1b06bd2e4c91fe95acc36f274213c30d935909dafb6670c62f661e18bd96`. Проверены хеши обеих .so и лицензии. Release использовал профиль preview с выключенным AOT, без ключей публикации. Предупреждения сохранены в логах.

В scripts/native/build-hpke-windows.ps1:9–10,31,69 закреплено SOURCE_DATE_EPOCH=1797096462 из buildinf.h исходного артефакта. Контрольная пересборка из архива OpenSSL 3.5.10 с проверкой SHA-256, NASM 3.01 и MSVC дала идентичный SHA-256 `b133d3380942aadaa80ef3453c7eb883a63fb5d246660e10dbf13fbfc264fc85`. Поставленная DLL не изменялась. Это результат для доступного toolchain, переносимость на другие компиляторы не доказана. Повторить с путями к локальным зависимостям и пустым выходным путём.

```powershell
& scripts/native/build-hpke-windows.ps1 -Archive $archive -PerlDirectory $perlBin -NasmDirectory $nasmBin -VcVars $vcvars64 -Output "$d/win"
Get-FileHash "$d/win/openssl-3.5.10/libcrypto-3-x64.dll",native/hpke/win-x64/libcrypto-3-x64.dll
```

[Дополнение к историческому отчёту](SP-056-final-technical-report.md#L165) разделяет Debug instrumentation и запуск Release. В [CI 49052174888](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49052174888) packaged-only пропустил Windows native build с проверками DynamoDB и пересборку Android ELF. Эти результаты относятся к старому SHA. Сохранены семь доступных ZIP и stage4-artifacts.sha256. Основные SHA-256 для sp056-android-final.zip и sp056-peer-final.zip — `c38e7ee1cdad07eaeadaddcba25f4190ea4caaafc5c55d2dd01a4b4cc7ce3606` и `955e4b9cfbbf22adfcc171c10250100a815bb5cc6787e7dcb91aa52ffa996c15`.

При первом расширенном прогоне ротации отказ пришёл на позднем receipt после негативной матрицы. Статус того ответа не записан. Разделение на два минутных окна без изменения лимита позволило завершить повторные прогоны. Проверка ошибок сначала воспроизвела несовпадение схем, затем прошла после согласованного обновления.

## Открытые проверки

- Нет подключённого Android и драйвера гипервизора. Два запуска свежего тестового API 36 x86_64 AVD с программной эмуляцией завершились до загрузки, включая повтор без GPU. Android HPKE runtime для этого снимка не подтверждён. Открыты arm64, физическая пара Android и Windows, API 24, страницы 16 КиБ и обычный Release после trimming.
- На Android Apply, ожидание пустого Commit и чтение из памяти процесса не доказывают долговечность при отказе диска. Нужны отдельные испытания восстановления SecureStorage, потери ключей и Windows DPAPI invalidation.
- Linux и Docker недоступны. Шесть POSIX backup tests и полный Compose в этом прогоне не выполнены. PostgreSQL проверен отдельно.
- DynamoDB Local не подтверждает IAM, реальную идентичность таблицы, durability, backup, restore или PITR. AWS не использовалась, [план отдельной проверки](documents/sync/SP-056-aws-acceptance-plan.md) сохранён.
- Нужна человеческая независимая проверка SP-012. Не выполнялись commit, push, удалённый CI, изменения main, теги, выпуск, deployment или работы по SP-057.
