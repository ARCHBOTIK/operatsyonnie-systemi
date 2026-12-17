# SP-057 · Интеграционная стабилизация SP-056 и SP-057

**READY FOR RE-REVIEW** · 14 декабря 2026 года, Europe/Samara

Единый снимок подготовлен к повторной независимой оценке SP-012. Найден и исправлен один дефект общего пути ACK. На этом снимке прошли доступные регрессии, сборки и проверка очередей Windows. Статус относится к передаче материалов на рецензию. Итоговая платформенная приёмка SP-057 остаётся **BLOCKED ENVIRONMENT**. Авторское исправление SP-056 не закрывает предыдущий результат SP-012 **REJECTED**. Переход к SP-058 не разрешён.

## Как идентифицировать проверенный код

Ветка `acceptance/securepassword-platform-2026-12-04`. HEAD `e99f5a1b85bae1a302263d093feb3e389197822b` является базой. Идентификатор объединённой версии — SHA-256 архива исходников. Индекс пуст, изменения остаются в рабочем дереве. Отчёт и локальные свидетельства подготовлены отдельно после упаковки.

| Материал | SHA-256 |
| --- | --- |
| [Единый архив, 518 файлов](SecurePassword.Tests/TestResults/SP057-integration/sources.zip) | `fb3c545554ff3cf599297500ab538df491c47238ab71bb51c59f5831438aa297` |
| [Пофайловый манифест](SecurePassword.Tests/TestResults/SP057-integration/sources.sha256) | `359164b03cee586cfa2e5678e6fb7a16ee0b1f1712793cbc239369885d72a351` |
| [Вход SP-056](SecurePassword.Tests/TestResults/SP056-stage5/SP-056-review.zip) | `0a1de420896bfa3eb72adad9a1a9f92bf6cf41c972c560b52582117a70d287e8` |
| [Вход SP-057](SecurePassword.Tests/TestResults/SP057/sp057-sources.zip) | `cf7f3dca7b83d0d3ffe8d63f034a2c21a9261967c346ac2e01523e24d89d3381` |

Свидетельства находятся в [SP057-integration](SecurePassword.Tests/TestResults/SP057-integration/) вне Git. Оттуда отсчитываются короткие пути ниже. Для проверки доступны [комплект SP-012](SecurePassword.Tests/TestResults/SP057-integration/SP-012-review.zip), [сопоставление путей](SecurePassword.Tests/TestResults/SP057-integration/comparison.csv), [контроль копий и очередей](SecurePassword.Tests/TestResults/SP057-integration/snapshot-verification.log), [матрица тестов](SecurePassword.Tests/TestResults/SP057-integration/test-names.csv) и [ID тестов .NET](SecurePassword.Tests/TestResults/SP057-integration/dotnet-ids.csv).

### Сохранность обеих реализаций

- В истории найдены 55 из 55 SHA из третьего столбца [clean-ref-map.csv](documents/sync/integration/clean-ref-map.csv), а также исходный код SP-056 `560c6bde34e414f6cca8f5a9642b5be5ec865665`. См. `ancestry.csv`. Проверка достижимости дополнена регрессией.
- Оба входных ZIP совпали с заданными хешами. Сверены SHA-256 всех 38 строк [манифеста исправлений](documents/sync/SP-056-remediation-manifest.csv) и всех 48 файлов SP-057. На входе 38 из 38 совпали с WorktreeSHA256, 37 из 48 файлов SP-057 совпали побайтно с собственным архивом. Остальные 11 одновременно входят в исправления SP-056. Ни один путь не потерян. Содержимое исходных архивов не накладывалось на рабочие файлы.
- Относительно изолированного архива SP-056 в трёх пересечениях сохранены добавления SP-057. DevicePairingPage останавливает обмен на время управления и использует общую фабрику writer. IntegratedSyncSmoke вызывает общий SyncEnvelope с зарезервированным nonce. InstalledChecks использует реальный VaultSync для двустороннего обмена.
- В DeviceAccess, DevicesPage, HttpDeviceAccessSource, DeviceRotationWorkflow и RotationInteropCheck сохранён формат независимой сверки из [ADR-056](documents/sync/ADR-056-security-foundation.md). Он заменяет предварительную схему хеша всего списка в раннем [отчёте SP-057](SP-057-report.md). В HttpSyncChannel, HttpSyncChannelTests и integrated-dotnet-smoke.mjs сохранены строгая обработка Problem, реальные 410 и ограничения повторов.
- После стабилизации в описи отдельно помечены шесть файлов. В продукте исправлены SyncExchange.cs и SyncJournal.cs. В SyncExchangeTests.cs и VaultSyncTests.cs добавлены проверки. В InstalledChecks.cs расширен стенд Windows, в hpke-windows-installed.py добавлен режим `--snapshot`. После сборок все 518 файлов совпали в архиве, рабочем дереве, каталоге тестов и обеих копиях сборки. Других изменений продукта в этой работе нет.

## Подтверждённый дефект стыка F-02 и SP-057

В объединённой версии SyncExchange передавал 204 и подтверждённое истечение курсора в один путь SyncJournal. При удалении pending ACK журнал увеличивал applied_pages в обоих случаях. По [ADR-018](documents/sync/ADR-018-incremental-pages.md) истечение разрешает открыть окно заново без продвижения локальной позиции. В `expiry-before.log` воспроизведены значения 1 вместо 0 при обрыве сразу после 410 и 2 вместо 1 после успешного повтора.

Теперь в той же транзакции удаляется только соответствующий запрос, а счётчик увеличивается только для Committed. Сохранённые ревизии остаются доступными для повторной проекции. Внешний контракт и формат БД не менялись. Проверки ExpiryDoesNotAdvanceAppliedPagesWhenTheFreshPullFails и ExpiredPendingCursorReplaysThePageWithoutDuplicatingItsRevision прошли вместе с реальным обработчиком Node в IntegratedSyncSmoke. Ошибка затрагивала локальный учёт прогресса. Потеря записи или продвижение серверного курсора этим опытом не установлены.

## Матрица повторной проверки SP-012

Использованы [исходная рецензия](SP-012-independent-review-result.md), [авторский отчёт](SP-056-remediation-report.md), [решения по исправлениям](documents/sync/SP-056-remediation-decisions.md), [ADR-004](documents/sync/ADR-004-sync-wire-contract.md), ADR-018, ADR-056, [основной](documents/sync/openapi.yaml), [runtime](documents/sync/openapi.runtime.json) и [nonce](documents/sync/openapi.nonce.json) контракты. По каждому пункту получен положительный результат авторской регрессии на едином снимке.

| Пункт | Что проверено | Свидетельство |
| --- | --- | --- |
| F-01 | Независимый ввод для rotate, revoke и recovery учитывает действие, vault, эпоху, версию, цель, новый TableId и отпечатки оставшихся получателей. Подмены P-256, X25519, роли, состава, контекста и сохранённого плана остановлены до публикации | rotation-final.log, EnrollmentWriterTests, test_registry.py |
| F-02 | 410 cursor_expired после TTL и перезапуска, холодное восстановление, потеря ACK, отсутствие двойного учёта. 403, 503 и неверный Problem сохраняют запрос | integrated.log, SyncExchangeTests, HttpSyncChannelTests |
| F-03 | Потеря до и после commit, истечение допуска, явная очистка после подтверждённого enrollment_expired, продолжение после прерывания и новое одобрение. Неоднозначный отказ сохраняет привязку | enrollment.log, node.log |
| F-04 | 11 реальных ответов разобраны клиентом и проверены по обеим схемам. Для 429 проверен единственный положительный Retry-After в секундах | wire.log, HttpSyncChannelTests |
| F-05 | Генерация runtime-контракта сохраняет структуру и локальные ссылки | python/tests-sync_contract.log, test_runtime.py |
| F-06 | Диапазон 1–256, отказы для 0 и 257, исчерпание и отсутствие повторной выдачи слота. Исчерпание проверено на двойнике SDK | node.log, test_runtime.py |
| F-07 | Исправный writer с оставшимся бюджетом дошёл до выведенной из эксплуатации записи в DynamoDB Local и не получил nonce. Это отдельная проверка от отказа локального Failed | rotation-final.log, local.log |

При повторной оценке проверить вместе допуск владельца и сохранённую очередь, публикацию после холодного старта и смены профиля, повтор ACK после частичного применения к файлам, отказ прежнему writer и невозможность получить новое согласие поверх старой очереди. Нужна независимая оценка реестра владельца и канала доставки подтверждения.

## Регрессия и 20 сценариев

| Набор | Итог | Сопоставление |
| --- | --- | --- |
| .NET 10 Release | **376/376** | Сохранены все 335 предыдущего этапа, 354 SP-056, 358 SP-057 и 373 общей копии. Сверены пары testId и testName, включая одинаково сокращённые подписи параметризованных тестов |
| Node 24.24.0 | **91/91** | Сверены имена и число вхождений, включая все прежние 87 |
| Python 3.12.16 | **82 прошли, 6 POSIX пропущены** | Сверены набор, класс, имя и результат всех 88, включая прежние 79 успешных |
| IntegratedSyncSmoke и контракт | PASS | Реальные C# и Node на loopback, перезапуски обеих сторон, конфликты, повтор после потери ответа и контроль HTTP |
| NonceReservationSmoke, SyncEnvelopePrototype | PASS | Аварийный выход после внешнего advance и отказ устаревшему счётчику, контекст AEAD и границы |
| Enrollment, rotation, HPKE, DynamoDB Local 3.3.2 | PASS | HPKE из поставляемой Windows DLL, bootstrap, три логических клиента, квитанции, смена эпох и двух локальных таблиц, потеря ответов |
| TLS LAN и self-hosted | PASS | Отказ для неверного доверия, подмены ключа, имени и перенаправления |
| SyncStatePrototype, SyncWakeSmoke, DevicePresentationSmoke, ConflictHistorySmoke | PASS | Допуск одного исполнителя, смена сеанса, подтверждение списка, защита от устаревшего выбора |
| PostgreSQL 18.6 | PASS | Новый кластер на 127.0.0.1 с SCRAM, 10 000 строк, ROLLBACK, сервер остановлен |
| SBOM и аудит | PASS | 3 native-артефакта, 67 admin и 31 nonce npm-пар. Оба npm audit вернули total=0. В NuGet для Windows, Android и SyncStorage с транзитивными зависимостями замечаний не получено. CycloneDX с SHA-512 для 51, 134 и 6 пакетов соответственно, множества пересекаются |

В матрице сравнения нет пропавших тестов. Три новых случая проверяют истёкший ACK без следующей страницы, утрату активного ключа при двух состояниях записи и нагрузку с восстановлением. Отдельный повтор измерений не прибавлен к числу 376.

| № SP-057 | Проверка и уровень |
| --- | --- |
| 1–3 | Создание и получение пароля, карты и заметки, затем правки в обратную сторону. BothDirectionsAndAllCategoriesReopenWithoutEcho и Windows InstalledChecks с реальным API |
| 4–5 | Удаление всех категорий в Windows и скрытые tombstone. В VaultSyncTests проверены две конкурентные правки, правка против удаления и явный выбор полей |
| 6–8, 12 | Offline и отказ в выдаче nonce, открытие до шифрования, прерывание после записи outbox до снятия dirty, следующая локальная правка до восстановления. OfflineRestartAndUncertainSealingKeepEncryptedDirtyIntent и NewOfflineEditBeforeRecoveryInheritsAlreadySealedParent |
| 9–10 | Потеря ответа на push и ACK после commit, повтор без смены байтов и идентификатора. LostPushRevokeAndRotationNeverDiscardOrReseal, FailedProjectionThenLostAckRetriesOnlyAfterDurableApply и IntegratedSyncSmoke |
| 11, 18 | 101 событие пакетами 100 и 1, повторное чтение с начала без дубликатов. MultipleBatchesDrainAndReplayIsIdempotent |
| 13–14 | Ротация владельца и отзыв редактора с непустыми очередями. Windows InstalledChecks, VaultSyncTests и контроль HTTP до выдачи полномочий |
| 15–16 | Блокировка и смена сеанса при незавершённой операции, отмена и запрет позднего успеха. GenerationChangeCancelsTransportAndFencesLateSuccess с управляемым асинхронным исполнителем |
| 17 | Пять подмен входящего события, откат страницы без ACK. TamperRollsBackWholePageAndPreventsAck |
| 19–20 | Отказ записи, отсутствие ACK до устойчивой проекции, повтор после перезапуска, аварийный выход после выдачи nonce. VaultSyncTests, IntegratedSyncSmoke, NonceReservationSmoke |

## Платформы и очередь при смене эпохи

Собраны отдельные Release с `ApplicationId=com.hillariot.vaultpass.sp057test` и `SP057Acceptance=true`. В обычной сборке автоматическое включение не добавлялось. Для передачи требуется явное согласие. [Опись сборок](SecurePassword.Tests/TestResults/SP057-integration/builds.sha256) содержит и файлы Windows. Сборки сохранены локально в builds/ отдельно от архива для рецензента.

| Артефакт | SHA-256 |
| --- | --- |
| Windows x64, VaultPass.exe | `5551774b5165dcea7092379fac63e8f9fa4504966b627afd5d4ada0832e8a800` |
| Windows x64, VaultPass.dll | `2658114b858925ee6b9155277da45d5ef3ed09ef7cd88050daa95374310b9273` |
| Windows x64, SyncStorage.dll | `528e9871d7fa1667bcec8b32f7f29eba753801b30e3785cad31883ca4f9cbc67` |
| Диагностическая Windows, VaultPass.dll | `4605e1d2347c911564c7f0bbb1864191edf538895a33c92788b504a1e150fc5c` |
| Android APK, тестовая подпись, AOT выключен | `4998d2969003db22eba5043b5b0549d4d9a79b43f3dbea7b8776a25265b32400` |

Windows собрана с 84 предупреждениями, Android с 86, ошибок нет. Проверены обе библиотеки APK arm64-v8a и x86_64 и лицензия. Журналы windows.log, android-final.log и apk.log. После прерывания сеанса сборка Android начата с чистой распаковки того же ZIP. Повторены также rotation и измерения. В итогах использованы завершённые rotation-final.log, measure/scale.log и measure/scale.csv.

**Windows.** Четыре процесса в изолированной диагностической копии прошли bootstrap, enroll, resume и invalidated. Подмена AuthorityId при активации отклонена. Штатный EnableAsync сохранил согласие и создал журнал в неактивном тестовом окне без сетевого пробуждения. Отдельно через VaultSync, реальные workflows, HTTP на loopback и DynamoDB Local проверены создание на стороне владельца, получение редактором, правка редактором, чтение владельцем, удаление владельцем и приём трёх удалений редактором. Для живых версий файлы перечитаны. На уровне приложения проверены события Projected, модели списка, редактирования и блокировки. В стенде два логических клиента используют раздельные файлы и журналы с одним синтетическим локальным DEK. Сквозная работа пользовательских экранов с доверенным HTTPS и физическая пара не подтверждены.

**Проверка сохранности.** После CRUD на каждом клиенте прерван POST до передачи уже подготовленных трёх событий. Затем добавлена одна несформированная offline-заметка. Владелец начал ротацию с отзывом редактора. Следующий процесс завершил переход 1 → 2. Refresh редактора отклонён. У владельца при попытке обработать старую очередь под новой эпохой VaultSync остановился до запроса полномочий и резервирования. Оба клиента сохранили три операции и одну dirty-заметку. В следующем процессе после удаления синтетических значений SecureStorage повторное подключение без защищённой привязки остановлено, новая identity не появилась. Хеши тела обоих пакетов сверены после повторного открытия SQLite в режиме чтения.

**Смена authority.** RotationInteropCheck проверил переход 3 → 4 с независимым ключом и новым TableId, потерей ответа proof и сохранением старого pin до подтверждения. Дополнительный локальный стенд `probe/` открывал копии двух реальных синтетических очередей из InstalledChecks. Канал эпох 2 и 4 отказал пакетам эпохи 1 до получения полномочий. В эпохе 1 смоделирована утрата привязки в обработчике полномочий. Во всех шести опытах число HTTP-отправок равно нулю, сохранены batch ID, упорядоченные operation ID, три неподтверждённые операции и SHA-256 тела. См. queue-probe.log. Переход на другую таблицу и проверка очередей выполнены раздельно. Сквозная смена authority в пользовательском интерфейсе с той же очередью остаётся открытой.

**Отказ nonce authority.** До успешного резервирования правка остаётся в зашифрованном vault. Подготовленный пакет не требует повторного шифрования. Неопределённый ответ при резервировании не разрешает восстановить счётчик догадкой. Проверены отказ повторной выдачи и внешний retirement. Долговечность и идентичность реальной облачной таблицы не устанавливались.

### Процедура безопасной сверки и восстановления

1. Приостановить обмен на затронутых клиентах. Не удалять приложение, локальные файлы, защищённую идентичность, план ротации или SQLite. Не снимать fence и не копировать защищённые ключи между устройствами. Зафиксировать факт отзыва или потери доверия. Отозванное устройство не получает новый доступ от операции восстановления.
2. На доверенном устройстве сверить вне сервера реестр владельца, действие, vault, устройство, роль, версию, эпоху, ключевой commitment, AuthorityId и pin. При recovery сначала подтвердить изоляцию прежней таблицы. Завершить только ранее подтверждённый план с квитанциями всех оставшихся получателей. При расхождении, неизвестном состоянии журнала или утрате привязки остановиться.
3. Под контролем владельца провести сверку в режиме чтения по каждой записи. Различать dirty без события, уже записанную локальную ревизию, подготовленный пакет без квитанции, подтверждённую операцию и pending ACK. Сопоставить record, revision, parents, operation ID, batch ID и хеш точных байтов с достоверными квитанциями и текущими вершинами. Не считать отсутствие ответа доказательством отказа. Не помещать секреты или ключи в отчёт. В приложении нет универсального экрана такой межэпоховой сверки.
4. При неизменных доверии, эпохе, профиле и действующих правах после устранения временного отказа использовать штатный повтор. Для уже подготовленного пакета сохранять те же байты и ID. Для dirty без события требуется действующий writer и новое успешное резервирование. После неопределённой выдачи старый writer не использовать. Проекцию восстановить перед ACK. При подтверждённом cursor_expired заново получить окно.
5. Если эпоха, pin или защищённая привязка изменились, оставить старую очередь заблокированной. Не переносить её в новый профиль, не удалять метку согласия для обхода защиты, не пересоздавать identity автоматически и не отправлять старый ciphertext. При отсутствии доказуемой истории сохранить обе версии для ручного решения. Потеря единственной копии ключа может сделать восстановление содержимого невозможным.
6. **Минимальное предложение для отдельного согласования.** Добавить локальный мастер сверки с защищённым журналом соответствия старой и новой операций. Сначала установить подтверждённый исход старых операций, затем дать владельцу сравнить расшифрованное локальное намерение с актуальными вершинами, включая tombstone. Только для явно выбранной неподтверждённой правки разрешить новую ревизию под текущей эпохой с новой операцией и новым nonce. Удерживать старый пакет до подтверждённого результата, проверенной проекции и завершения сверки. Если текущих квитанций недостаточно, отдельно согласовать минимальный запрос только статуса операции с проверкой ACL и привязкой к истории vault. Реализация мастера и изменение протокола в эту работу не входят.

## Измерения

Один полный запуск отдельного процесса .NET Release, последовательные размеры, синтетические заметки с полем из 128 символов. Время в миллисекундах. Сырые значения [measure/scale.csv](SecurePassword.Tests/TestResults/SP057-integration/measure/scale.csv) идут в порядке размер, этап, мс, working set в байтах, пик процесса в байтах и оценка управляемой памяти в байтах.

| Записей | Шифрование и CommitLocal | Разбор очереди с квитанциями | Проекция | Открытие и повтор ACK | Working set после восстановления, МиБ |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 332 | 29 | 62 | 32 | 853,9 |
| 1 000 | 3 227 | 79 | 47 | 84 | 1 135,3 |
| 10 000 | 102 100 | 978 | 699 | 2 472 | 199,9 |

Первый этап включает сериализацию, AES-GCM и отдельные транзакции SQLite с синтетическими уникальными nonce. Далее измерены чтение и подтверждение готовых пакетов по 100 в памяти, построение проекции из всех вершин журнала до потери ответа ACK и повтор после открытия файлов в том же процессе. В измерение не входят внешняя authority, полный поток сохранения каждой формы, сеть и отрисовка. Отдельная серверная проверка Node для 10 000 изменений на loopback заняла 764 мс для push, pull и ACK.

Пик working set тестового процесса составил 1 138,2 МиБ. Он включает тестовую среду и создание локальных ключей. Память после каждой серии зависит от момента сборки мусора, поэтому эти значения нельзя экстраполировать на мобильное устройство. Этап записи 10 000 событий оказался самым дорогим. Перед оптимизацией отдельно измерить стоимость транзакций и пересчёта размера outbox. По одному прогону причина замедления не установлена. Производственный код ради измерений не менялся.

## Воспроизведение на Windows

Проверенная среда — Windows x64, .NET SDK 10.0.402 с MAUI, Android SDK, JDK 21.0.8, Node 24.24.0, Python 3.12.16 с PyYAML и jsonschema. Понадобятся новые короткие каталоги, чистый тестовый профиль, доверенные локальные инструменты и исключительно синтетические данные. В PowerShell начать из распакованного комплекта SP-012, где находятся sources.zip и probe/. Сверить SHA-256 по таблице выше. Проверка verify.py выполняется без сетевого доступа.

```powershell
$evidence = $pwd.Path
python -B verify.py
$zip = "$evidence/sources.zip"
$root = Join-Path $env:TEMP ("i57-" + [Guid]::NewGuid().ToString('N').Substring(0,6))
$d = "$root-logs"
New-Item $d -ItemType Directory | Out-Null
[IO.Compression.ZipFile]::ExtractToDirectory($zip,$root)
Set-Location $root
node --version
npm.cmd ci --prefix server/sync/nonce-authority --ignore-scripts --no-audit --no-fund
dotnet test SecurePassword.Tests -c Release -p:EnableSourceControlManagerQueries=false --logger "trx;LogFileName=combined.trx" --results-directory $d
$env:SP057_MEASURE = $d
dotnet test SecurePassword.Tests -c Release --no-build --filter FullyQualifiedName~SealedQueueProjectionAndColdAckRecovery --logger "trx;LogFileName=scale.trx" --results-directory $d
$env:SP057_MEASURE = $null
node --test server/sync/test/*.test.mjs server/sync/admin-preview/test/security-headers.test.mjs
python -B scripts/check-sync.py --reports "$d/python"
dotnet build experiments/IntegratedSyncSmoke -c Release
python -B tests/sync_contract/check_wire.py
node server/sync/test-fixtures/integrated-dotnet-smoke.mjs experiments/IntegratedSyncSmoke/bin/Release/net10.0/IntegratedSyncSmoke.dll
foreach ($x in 'NonceReservationSmoke','LanPairingPrototype','SelfHostedConnectionPrototype','SyncEnvelopePrototype','SyncStatePrototype','SyncWakeSmoke','ConflictHistorySmoke','DevicePresentationSmoke') {
    dotnet run --project "experiments/$x" -c Release
}
python -B scripts/verify-supply-chain.py --out "$d/sbom" --audit
```

DynamoDB Local 3.3.2 запускать из каталога эмулятора в отдельной консоли на изолированной тестовой машине командой `java '-Djava.library.path=DynamoDBLocal_lib' -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry -port 18756`. После проверки остановить эмулятор. PostgreSQL запускать только в отдельном свежем кластере с SCRAM на loopback. После `psql -X -w -U sp057_test -d postgres -h 127.0.0.1 -p 28757 -f server/sync/postgresql/smoke.sql` проверить ROLLBACK и остановить тестовый кластер.

```powershell
$env:SP056_DYNAMODB_LOCAL = 'http://127.0.0.1:18756'
node server/sync/nonce-authority/local-integration.mjs
$interop = 'experiments/NativeHpkeInterop'
$dll = "$pwd/native/hpke/win-x64/libcrypto-3-x64.dll"
$server = "$pwd/server/sync/test-fixtures/enrollment-dotnet-server.mjs"
dotnet run --project $interop -c Release -- --packaged "$pwd/native/hpke/win-x64" "$interop/Vectors/auth-x25519-aes256.json" "$d/native.bin"
dotnet run --project $interop -c Release -- --enrollment $dll $server
dotnet run --project $interop -c Release -- --rotation $dll $server
python -B scripts/native/hpke-windows-installed.py --snapshot $zip > "$d/installed.log"
$installed = Get-Content "$d/installed.log" -First 1
dotnet run --project "$evidence/probe/probe.csproj" -c Release "-p:SnapshotRoot=$root" -p:EnableSourceControlManagerQueries=false -- "$installed/synthetic"
```

Для Release использовать свежие распаковки того же ZIP. После каждой сборки сохранить project.assets.json и выполнить отдельный аудит. В тестовой сборке Android используется тестовый сертификат. Совпадение хешей на другом компьютере с другим сертификатом не ожидается.

```powershell
$app = 'SecurePassword/SecurePassword/SecurePassword.csproj'
$id = 'com.hillariot.vaultpass.sp057test'
$common = @('-c','Release',"-p:ApplicationId=$id",'-p:SP057Acceptance=true','-p:EnableSourceControlManagerQueries=false','-p:NuGetAudit=false')
$win = 'net10.0-windows10.0.19041.0'
dotnet build $app @common -f $win "-p:TargetFrameworks=$win" -p:RuntimeIdentifierOverride=win-x64 -p:WindowsPackageType=None
dotnet package list --project $app --no-restore --include-transitive --vulnerable --format json --source https://api.nuget.org/v3/index.json
dotnet build $app @common -f net10.0-android -p:TargetFrameworks=net10.0-android -p:AndroidPackageFormats=apk -p:AndroidKeyStore=false -p:RunAOTCompilation=false
python -B scripts/native/check-hpke-apk.py "SecurePassword/SecurePassword/bin/Release/net10.0-android/$id-Signed.apk"
foreach ($proj in $app,'SecurePassword/SyncStorage/SyncStorage.csproj') {
    dotnet package list --project $proj --no-restore --include-transitive --vulnerable --format json --source https://api.nuget.org/v3/index.json
}
```

## Границы приёмки

ADB не обнаружил устройств, emulator-check accel вернул 6, драйвер гипервизора отсутствует. Запуск объединённой версии Android x86_64 не подтверждён. Предыдущий CI проверял другую версию. WSL не предоставил дистрибутив Linux, Docker недоступен. Шесть POSIX-проверок остались пропусками. Проверки приложения Windows автоматизированы диагностическим кодом. Открыты ручная активация в UI, видимое обновление экранов на двух устройствах, реальные переходы offline/foreground, блокировка в полёте и смена authority с непустой очередью на одной паре.

Сохраняются семь условий итоговой приёмки SP-056. Это Android arm64 runtime, физическая пара Android и Windows, реальная инвалидизация Windows DPAPI, Android API 24 и страницы 16 КиБ, полный Compose, отдельная AWS acceptance и независимая SP-012. Не проверены совместный откат инфраструктуры, дисковый отказ Android SecureStorage и бесшовная миграция старой очереди. Наличие технического комплекта не разрешает включать функцию пользователям.

Commit, push, удалённый CI, merge, выпуск, развёртывание и создание AWS-ресурсов не выполнялись. SP-058 не начата.
