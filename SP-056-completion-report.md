# SP-056 · Третий этап и техническая приёмка

**BLOCKED IMPLEMENTATION** · 12 декабря 2026 года · переход к SP-057 закрыт.

Windows x64 получил проверенную локально библиотеку OpenSSL 3.5.10. Клиентские
enrollment, refresh, ротация и регистрация writer прошли сквозные проверки
синтетическими данными. Для Android пока нет собранных и принятых библиотек,
записей каталога и подключения в штатный Release. Установка, обмен Android ↔ Windows,
платформенное хранение секретов, AWS и независимая SP-012 остаются открытыми.

| Вид проверки | Результат | Граница результата |
| --- | --- | --- |
| .NET Release | 335 из 335, ранее 322 | Unit и локальные тесты компонентов |
| Node | 85 из 85, ранее 78 | Включая настоящий HTTP handler, SQLite, подмены SDK и сбои транзакций |
| Python | 79 прошли из 83, 4 пропущены | Все 11 наборов с exit 0. Пропуски в server/sync/backup требуют POSIX directory fsync и прав владельца |
| IntegratedSyncSmoke | Прошёл | Зашифрованная очередь, конфликт, перезапуск, повтор тех же bytes, потеря ответа ACK |
| NonceReservationSmoke | Прошёл | Сбой процесса после advance. Файловый anchor используется только в этом тесте |
| Windows native | Прошёл | RFC 9180 Auth, отрицательные случаи, общая реализация v2, загрузка из MAUI output |
| Клиент и сервер | Прошли --enrollment и --rotation | Реальные .NET workflows, Node HTTP и OpenSSL, синтетические данные, локальный транспорт, защищённое хранилище заменено памятью |
| DynamoDB Local 3.3.2 | Прошёл | Реальные Get/Put/CAS, две таблицы в тесте смены pin. AWS metadata частично моделируются |
| Windows Release | Собраны win-x64 и unsigned MSIX | В архиве сверены DLL и лицензия. Установка и подпись релиза не проверены |
| Android Release | APK собран, 86 предупреждений, 0 ошибок | Preview ID, SDK test key, AOT выключен. Проверено отсутствие HPKE .so внутри APK |
| Устройства и облако | Не приняты | AVD не запустился, физическое устройство не проверено. AWS отложена пользователем |
| Независимая проверка | Не проводилась | [Материалы для SP-012](documents/sync/SP-056-independent-review.md) |

## Сохранность работы

Ветка `acceptance/securepassword-platform-2026-12-04`, HEAD
`d0c7ce90d303a0f64852ce18441dcabef904faec`. До работы было 20 изменённых,
2 удалённых и 27 неотслеживаемых файлов. На момент отчёта 29 изменённых,
2 удалённых и 59 неотслеживаемых. Индекс пуст. Два удаления относятся к уже
сделанному переносу OpenSslHpke и PairingEpochBox из эксперимента в SyncStorage.
Commit, push, merge, checkout, reset, stash, публикация и deployment не выполнялись.

Сверены 47 из 47 SHA-256 предыдущего прогона и сохранённой копии, включая ADR.
Каталог локальных свидетельств `SecurePassword.Tests/TestResults/SP056-completion/`
исключён из Git. В нём находятся `initial-status.txt`, два начальных patch,
`initial-source/`, `initial-source-sha256.csv`, `final-status.txt` и
`final-source-sha256.csv`. Итоговый manifest содержит существующие изменённые
и новые файлы. Удаления видны в status. Пользовательские vault, реальные секреты
и приватные ключи в резервную копию не включались.

Исходные материалы сохранены в [первом отчёте](SP-056-report.md),
[продолжении](SP-056-continuation-report.md), [приёмке от 8 декабря](documents/sync/integration/acceptance-2026-12-08.md)
и [согласованном проекте E/N](documents/sync/SP-056-architecture-proposal.md).
Актуальные решения отражены в [ADR-056](documents/sync/ADR-056-security-foundation.md).
Разрешения на создание облачных ресурсов нет. Принято решение сохранить
[план изолированной проверки AWS](documents/sync/SP-056-aws-acceptance-plan.md).

## A. Native HPKE и пакеты

Файлы в `SecurePassword/SyncStorage/Hpke/` — IAuthenticatedHpke, OpenSslHpke,
PackagedHpkeProvider с ApprovedHpkeArtifacts и PairingEpochBox. Включение в приложение
настроено в `SecurePassword/SecurePassword/SecurePassword.csproj`. Бинарный файл,
лицензия, provenance и вывод инструментов PE лежат в `native/hpke/win-x64/`.
Скрипты находятся в `scripts/native/`. В `experiments/NativeHpkeInterop/` обновлены
Program, InteropCheck, Android/HpkeInstrumentation, Android/InjectHpke.targets,
exports.map, проект и README. Тест использует публичный single-shot Auth vector
из `Vectors/auth-x25519-aes256.json`.

Проверен [исходный архив OpenSSL 3.5.10](https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz)
с SHA-256 `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
Windows VC-WIN64A собран с ASM, NASM 3.01, Perl 5.42.3.1, MSVC 19.51.36260,
linker 14.51.36260. Включены /O2 /MD /GS /sdl /guard:cf, /DYNAMICBASE /NXCOMPAT
/guard:cf /CETCOMPAT /Brepro. Проверены ASLR, DEP, high entropy VA, CFG и его
инструментирование. Флаг CET передан, отдельной проверки CET в процессе нет.
Зависимости ограничены системными DLL, UCRT и VCRUNTIME140. Абсолютный путь,
проверки версии и хеша, каталог библиотеки и System32 ограничивают загрузку.
Используются отдельный libctx и встроенный default provider. Диагностическая
no-asm сборка исключена. Побайтовая воспроизводимость между toolchains не доказана.

| Файл | SHA-256 |
| --- | --- |
| libcrypto-3-x64.dll, 5 249 536 байт | `e2052de28441db79438b4eb5a670c97b3ceecd2ef005a44d220141e43239ba7f` |
| licenses/LICENSE-OpenSSL.txt, Apache-2.0 | `7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a` |
| SecurePassword_1.2.0.2_x64.msix | `72412ba365ee8fb9550fa23baa56ce16fe86ce137720bb1393ebf9f3982ac2c0` |
| com.hillariot.vaultpass.preview-Signed.apk | `498e54c86fd9708e947df91c3657d8e3f1a7452c8e49670e48575ff3978ab6fb` |

Подтверждены открытие опубликованного ciphertext, X25519 generation, round trip,
отклонение неправильных sender/recipient, context, fingerprint, epoch, тега и
low-order ключей. Это один Windows runtime. Сборка MSIX завершилась с предупреждениями,
включая отсутствие mspdbcmf.exe, поэтому отдельный пакет символов не создан.

### Воспроизведение

Команды PowerShell выполняются из корня репозитория в отдельной тестовой среде.
Для пересборки использовать новый выходной каталог. Проверенные ранее архивы
в локальных TestResults заменяются на эквивалентные проверенные копии на другой машине.

```powershell
$root = (Get-Location).Path
$d = "$root/SecurePassword.Tests/TestResults/SP056-completion"
$old = "$root/SecurePassword.Tests/TestResults/SP056-continuation/native-build"
$app = 'SecurePassword/SecurePassword/SecurePassword.csproj'
$win = 'net10.0-windows10.0.19041.0'
$interop = 'experiments/NativeHpkeInterop'
$vector = "$interop/Vectors/auth-x25519-aes256.json"
$dll = "$root/native/hpke/win-x64/libcrypto-3-x64.dll"
$server = "$root/server/sync/test-fixtures/enrollment-dotnet-server.mjs"
./scripts/native/build-hpke-windows.ps1 -Archive "$old/openssl.tar.gz" -PerlDirectory "$old/perl/bin" -NasmDirectory "$d/native/nasm/nasm-3.01" -VcVars "$env:ProgramFiles/Microsoft Visual Studio/18/Community/VC/Auxiliary/Build/vcvars64.bat" -Output "$d/native/rebuild-$([guid]::NewGuid())"
dotnet publish $app -c Release -f $win "-p:TargetFrameworks=$win" -p:RuntimeIdentifierOverride=win-x64 -p:WindowsPackageType=MSIX -p:GenerateAppxPackageOnBuild=true -p:AppxPackageSigningEnabled=false -p:AppxBundle=Never -p:EnableSourceControlManagerQueries=false "-p:AppxPackageDir=$d/msix/"
dotnet run --project $interop -c Release -- --packaged "$root/SecurePassword/SecurePassword/bin/Release/$win/win-x64" $vector "$d/windows-check.bin"
dotnet build $app -c Release -f net10.0-android -p:TargetFrameworks=net10.0-android -p:AndroidPackageFormats=apk -p:AndroidKeyStore=false -p:RunAOTCompilation=false -p:ApplicationId=com.hillariot.vaultpass.preview -p:EnableSourceControlManagerQueries=false
```

Android minSdk 24, установлена NDK r27c 27.2.12479018 по source.properties.
В APK проверены arm64-v8a и x86_64. Рабочий WSL2/Linux, локальный контейнер
и доступный локальный Linux runner не обнаружены. Повтор проблемного Windows Perl
Configure и изменения исходников OpenSSL исключены. На Linux x86_64 нужны следующие шаги.

```bash
bash scripts/native/build-hpke-android.sh /abs/openssl.tar.gz /abs/android-ndk-r27c /abs/fresh-output
python3 scripts/native/check-android-elf.py /abs/fresh-output/{arm64-v8a,x86_64}
bash scripts/native/hpke-device.sh /abs/isolated.apk /abs/fresh-output/x86_64/libsecurepassword_hpke.so windows.bin android.bin
```

[Рецепт и критерии добавления в каталог](native/hpke/README.md) и
[инструментальный тест](experiments/NativeHpkeInterop/README.md) задают сборку
изолированного APK, повтор на arm64 и возврат peer packet в Windows.
Проверить ABI, exports, SHA-256, RELRO/NOW, noexecstack и 16 KiB LOAD, затем
добавить только принятые .so с provenance и лицензией в каталог, manifest и
AndroidNativeLibrary. Снова проверить фактический Release APK на обоих устройствах.
Попытка запуска pixel_7_-_api_36_0 остановилась до загрузки из-за отсутствия
аппаратного ускорения. Установка ПО виртуализации не выполнялась.
Для продолжения необходимы Linux build host и работающий AVD либо тестовые устройства.

## B. Bootstrap, enrollment и refresh

Основные файлы в `SecurePassword/SecurePassword/Views/Sync/` —
`OwnerBootstrap.cs`, `SyncProtectedStorage.cs`, `DevicePairingClient.cs`,
`DevicePairingWorkflow.cs`, `DevicePairingPage.cs`, `OwnerEnrollmentWorkflow.cs`,
`DeviceEnrollmentWorkflow.cs`, `SyncServerProbe.cs`. Сеанс контролирует
`SecurePassword/SecurePassword/VaultSessionService.cs`. Серверные компоненты —
`server/sync/device-enrollment.mjs`, `device-access.mjs`, `handler.mjs`,
`provider-profile.mjs`. Схемы находятся в `documents/sync/openapi.yaml` и
`openapi.runtime.json`.

Владелец создаёт P-256, X25519 и независимый ключ первой эпохи. Для администратора
экспортируется только публичная genesis-конфигурация, для других устройств —
публичный профиль с ролью editor или viewer. Передача происходит доверенным способом
вне HTTP. Вход владельца содержит origin, vault, subject, kind, nonceOrigin,
authorityId, keyBudget. У получателя сверяются адреса, vault, владелец, fingerprint,
эпоха, роль, TableId и бюджет. Решение владельца связывает requestId, fingerprint,
subject и role. Идентификаторы задаются в каноническом формате UUID.

После proof и approval владелец публикует защищённый HPKE packet. Получатель
проверяет sender и контекст, открывает envelope, подписывает receipt v2 с
хешем заранее сохранённого одноразового token и выполняет devices POST со
стабильным Idempotency-Key. После подтверждения регистрации следуют challenge
и register с P-256 proof. Только затем активируется ключ. Сроки challenge и
bearer ограничены 60 и 300 секундами. Восстановление потерянного devices reply
предшествует проверке ротации. Новый сеанс или блокировка лишают доступа к
предыдущему объекту ключа. Нет v1 fallback, сохранения секретов в Preferences
или зависимости production flow от fixtures.

```powershell
dotnet run --project $interop -c Release -- --enrollment $dll $server
node --test server/sync/test/enrollment-production.test.mjs
```

Проверены потерянные ответы offer, devices и register, отказ после отзыва, подмена
receipt и привязок, истечение challenge, смена сеанса. В сквозных тестах
`EnrollmentInteropCheck.cs` и `RotationInteropCheck.cs` участвует отдельный
`server/sync/test-fixtures/enrollment-dotnet-server.mjs`. Он направляет тестовые
запросы на loopback и моделирует потерю ответа после commit. Клиентские классы и
серверные обработчики штатные. Остаются проверки реальных TLS и SecureStorage,
инвалидации ключей ОС, холодного перезапуска приложения и ручного UI на Android
и Windows. При утрате identity автоматическая замена запрещена. Требуется
доверенное восстановление доступа, при потере последнего владельца действует ADR-011.

## C. Отзыв и ротация

Добавлены `Views/Sync/DeviceRotationWorkflow.cs`, `HttpDeviceAccessSource.cs`
и `server/sync/enrollment-rotation.mjs`. Подключены `Views/Devices/DeviceAccess.cs`,
`DevicesPage.cs` и `Views/Settings/SettingsPage.xaml.cs`. В OpenAPI отражены
семь действий rotation — current, inspect, begin, publish, packet, receipt, activate.
Поддержан один uniform-vault на набор одинаковой видимости. Ограничения видимости
требуют раздельных vault и ключей. ACL коллекций под общим ключом не включены.

Владелец сверяет состав, version и сохраняет в защищённом журнале привязку
обоих ключей, роли и device каждого получателя через SHA-256 списка. Новый
ключ генерируется независимо. Допускается обновление без отзыва устройства.
При begin блокировка записи SQLite удерживается до внешней фиксации единственного
successor, остановки старого ключа и отзыва. Параллельные операции могут временно
получать 503. Внешний commit переживает локальный rollback. Ручного снятия
блокировки нет. Действия с данными повторно сверяют актуальные полномочия и epoch.
Во время ротации оставшиеся устройства могут получить control credentials.

Публикуются только конверты для точного состава. Каждый получатель сверяет
фактический ключ и подтверждает receipt. Просроченный неподтверждённый packet
можно заменить. Подтверждённый сохраняется. До всех receipts activation закрыта.
После внешней активации обновляются текущая эпоха и проверенные scopes.
Для принятия новой эпохи клиенту нужно успешное подтверждение нового proof.
Сам по себе 403 не переключает сохранённый ключ или pin.

Проверки повторяются командой Node из B и командой --rotation из D.
Прошли конкурентный begin, потеря ответов begin/receipt/activate, сбой локального
commit после внешнего, восстановление старой SQLite, запрет прежних полномочий,
новая эпоха без отзыва и перезапуски клиентов из защищённого состояния.
Нужно проверить реальные процессы, длительные разрывы сети, размер журнала на
256 устройствах и повторный вход через штатное хранилище ОС. Если оставшийся
получатель не подтвердил ключ, переход ожидает его. Восстановление прерванной
операции требует сохранённого журнала. Обхода барьера для потерянного журнала нет.

## D. Writer, восстановление и offline

Файлы — `Views/Sync/NonceWriterSession.cs`, `SecurePassword/SyncStorage/NonceReservationLedger.cs`,
`HttpNonceReservationAnchor.cs`, `server/sync/nonce-authority/{dynamodb,handler,local-test-backend,local-integration}.mjs`,
`README.md`, `documents/sync/openapi.nonce.json` и перечисленные выше компоненты
авторизации. Внешний backend включается только явно. Для operational enrollment
обязательна независимая authority. Конфигурация развернутого сервиса, сеть и
разделение IAM в этот локальный прогон не входят.

ActiveSyncEpoch вычисляет SHA-256 фактического ключа. Writer сохраняет requestId
до сети, сверяет TableId, vault, epoch, keyId, budget и стабильный slot. Сервер
проверяет полномочия устройства и принадлежность writer. Локальный ledger
создаётся в приватном каталоге для конкретного устройства, ключа и slot.
Регистрация с экрана и резервирование выполняются вне UI thread. Advance через
HTTP требует точного ответа внешней CAS, затем локального commit. Неопределённый
исход закрывает ключ и writer, при доступном SecureStorage записывается признак
отказа. Нет вычисления следующего значения по догадке. Authority контролирует
общий budget, 256 slots, revoke и retire. Восстановленная SQLite не может вернуть
внешний retired key в работу.

При утрате pin предусмотрен отдельный **доверенный** процесс в рамках N.
Сначала необходимо независимо изолировать прежний сервис, подтвердить актуальный
состав и получить новую пустую таблицу с закреплёнными ARN и TableId. Владелец
вводит новый TableId на странице подключения и сверяет SHA-256 состава. Публичный
план передаётся оператору и каждому участнику вне HTTP. Все участники заранее
подтверждают план. Оператор на новом адаптере вызывает только доверенный
`provisionRecovery(plan)`. Он записывает неактивную привязку прежнего ключа с
единственным разрешённым преемником. Перенос счётчиков исключён. Далее выполняется
обычная ротация. Для смены pin нужны доступный control plane, прежние HTTPS origins,
сохранённые identity и подтверждённый новый ключ. Независимость исходного списка
и изоляцию прежнего сервиса обеспечивает оператор. Это допущения модели доверия.

### Локальное воспроизведение

Установить зависимости из lockfile. Использовать [DynamoDB Local](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/DynamoDBLocal.DownloadingAndRunning.html)
3.3.2, SHA-256 ZIP `667cde09f96f4785cede4d107d8066011e5eeceb5dd4566ea8c74c0d378fe919`.
В отдельной консоли из распакованного каталога на изолированной машине запустить
Java 21. После проверки закрыть только этот процесс. Скрипты принимают тестовый
endpoint 127.0.0.1, используют вымышленные credentials и удаляют собственные
синтетические таблицы.

```powershell
java '-Djava.library.path=DynamoDBLocal_lib' -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry -port 18756
```

В основной консоли из корня проекта выполнить следующие команды.

```powershell
npm ci --ignore-scripts --prefix server/sync/nonce-authority
$env:SP056_DYNAMODB_LOCAL = 'http://127.0.0.1:18756'
node server/sync/nonce-authority/local-integration.mjs
dotnet run --project $interop -c Release -- --rotation $dll $server
```

Пройдены конкуренция, clone, потеря ответа после CAS, rollback, revoke и retire.
Три клиента прошли эпохи 1 → 2 с отзывом, 2 → 3 без отзыва, 3 → 4 с новым pin
на второй таблице. После потери ответа register старый pin остался до успешного
повтора. Затем новый writer выполнил reservation. Для эмулятора test-only адаптер
подставляет отсутствующие TableId и deletion protection и преобразует ARN в имя.
Production pin не ослаблен. Реальные AWS durability, IAM, restore и изоляция сети
не проверены. Облачные действия не нужны до отдельного решения пользователя.

Без сети обычный путь редактирования остаётся в существующем зашифрованном vault.
Нового plaintext staging нет. Без reservation новые sync ciphertext не создаются.
Повтор ранее подготовленных байтов допустим при действующих ACL и epoch.
Повтор готовых bytes проверен в IntegratedSyncSmoke. Связь локального commit с
dirty tracking, scheduler и формированием событий остаётся в SP-057. Проверку
offline-редактирования на двух установленных приложениях ещё предстоит выполнить.

## E. Поставка, CI и регрессия

Изменены `scripts/verify-supply-chain.py`, `documents/sync/native-hpke-manifest.json`,
`server/sync/nonce-authority/package.json` и `package-lock.json`,
`.github/workflows/securepassword-preview.yml` и `hpke-native.yml`.
Проверяются целостность lockfile, точное множество npm-компонентов в CycloneDX,
лицензии, версия и SHA исходников OpenSSL, provenance, ASM, SHA-256 бинарника
и лицензии, наличие хеша в каталоге. В SBOM вошли 67 пар имя/версия admin,
31 для nonce authority и одна принятая native платформа. npm audit дал
0 high и 0 critical для каждого lockfile. Это состояние npm на момент запроса.
[Бюллетени OpenSSL 3.5](https://openssl-library.org/news/vulnerabilities-3.5/)
требуют отдельной проверки перед выпуском. Автоматический поиск CVE в native
библиотеке в эту проверку npm не входит. Несвязанные зависимости не обновлялись.

Manual workflow для Windows, Linux/Android и обратной проверки peer packet
подготовлен. YAML разобран, синтаксис Bash и Python проверен. Реальный удалённый
CI и проверки ELF на целевых библиотеках не выполнялись. SDK эмулятора и
сборочных инструментов сверяются с закреплёнными хешами либо версиями.
Смена архива по URL latest требует повторной проверки хеша.

Тесты и контракты — `SecurePassword.Tests/EnrollmentWriterTests.cs`,
`DevicePairingSecurityTests.cs`, `HpkeArtifactTests.cs`, `HttpNonceReservationAnchorTests.cs`,
`NonceReservationLedgerTests.cs`, проект тестов, `server/sync/test/{contract,enrollment-production,nonce-authority}.test.mjs`,
`tests/sync_contract/test_contract.py`. Два smoke проекта — `experiments/IntegratedSyncSmoke`
и `experiments/NonceReservationSmoke`. Полная ведомость файлов и хешей сохранена
локально. На машине использованы .NET SDK 10.0.402, runtime 10.0.13, MAUI Controls
10.0.41, Node 26.13.1 (в CI 24), Python 3.12.16 и JDK 21.0.8.

```powershell
dotnet test SecurePassword.Tests/SecurePassword.Tests.csproj -c Release -p:EnableSourceControlManagerQueries=false --logger trx --results-directory $d
node --test server/sync/test/*.test.mjs server/sync/admin-preview/test/security-headers.test.mjs
.venv-preview/Scripts/python.exe -B scripts/check-sync.py --reports "$d/python-repeat"
dotnet build experiments/IntegratedSyncSmoke -c Release
node server/sync/test-fixtures/integrated-dotnet-smoke.mjs experiments/IntegratedSyncSmoke/bin/Release/net10.0/IntegratedSyncSmoke.dll
dotnet run --project experiments/NonceReservationSmoke -c Release
.venv-preview/Scripts/python.exe -B scripts/verify-supply-chain.py --out "$d/supply-chain-repeat" --audit
git diff --check
```

Использовать окружение Python из `tests/requirements.txt`. Флаг --audit обращается
к публичному npm advisory API. Без него проверка inventory работает offline.
Логи текущего прогона — `completion-recovery.trx`, `dotnet-recovery.log`,
`node-recovery.log`, `python-acceptance/`, `rotation-recovery.log`,
`enrollment-recovery.log`, `integrated-smoke.log`, `nonce-smoke.log`,
`packaged-hpke.log`, `msix-acceptance.log`, `android-acceptance.log`,
`emulator-error.log`, `supply-chain.log`, `supply-chain/`. Проверка git diff
прошла с предупреждением о преобразовании LF в CRLF для AssemblyInfo.cs.

## Версии документации и следующие условия приёмки

Context7 использован для изменённых компонентов. Для OpenSSL 3.5.10 ближайшая
документация была 3.5.9. Проверены точный архив, версия библиотеки и
[NOTES-ANDROID](https://github.com/openssl/openssl/blob/openssl-3.5.10/NOTES-ANDROID.md).
Для MAUI 10.0.41 получена ближайшая 10.0.51. Учитывались
[SecureStorage](https://learn.microsoft.com/en-us/dotnet/maui/platform-integration/storage/secure-storage?view=net-maui-10.0)
и [свойства сборки Android](https://learn.microsoft.com/en-us/dotnet/android/building-apps/build-properties#embedassembliesintoapk).
Для AWS SDK JS v3 использована документация conditional writes и ConsistentRead.
Версии client-dynamodb и lib-dynamodb 3.1188.0 подтверждены lockfile и локальными
тестами. Документация не доказывает поведение конкретной сборки ОС или облака.

1. Получить и проверить обе Android библиотеки на Linux, завершить штатную
   упаковку и подтвердить Windows ↔ Android на фактически поставляемых байтах.
2. Выполнить POSIX backup tests и проверку установленного приложения на обоих
   типах устройств, включая invalidation, блокировку и offline.
3. Оставить AWS-план без запуска до отдельного разрешения. До облачной приёмки
   свойства реальной инфраструктуры остаются неподтверждёнными.
4. Передать материалы независимому рецензенту SP-012. Решение рецензента
   обязательно. Собственная проверка автора его не заменяет.
