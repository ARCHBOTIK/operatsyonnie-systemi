# SP-056 — продолжение, 12 декабря 2026

**BLOCKED. SP-056 технически не завершена; к SP-057 не готова.**
E и N согласованы пользователем и частично реализованы. Остаются native
Android/Release assets, штатная клиентская операционная стадия, полный rotation
lifecycle и принятие внешней nonce authority. Описание и unit tests этих частей
не считаются устранением оставшихся блокеров.

## Сохранённое состояние

- Работа продолжена в том же дереве и ветке
  `acceptance/securepassword-platform-2026-12-04`, без checkout/reset/stash.
- Исходный и итоговый HEAD: `d0c7ce90d303a0f64852ce18441dcabef904faec`.
  Нового commit нет; commit/push/merge/rebase/deployment не выполнялись.
- На входе 6 modified tracked и 6 новых файлов первого прогона; staged пуст.
  Все **12** записей `TestResults/SP056/source-sha256.csv` совпали с файлами.
  Проверены actual HEAD, status, staged/unstaged/untracked.
- NonceReservationLedger/INonceReservationAnchor, оба первых security test
  набора, NonceReservationSmoke, исправления pairing и preview CI сохранены.
  Ledger не переписан и не заменён новым. Восстанавливать файлы не требовалось.
- До правок создан `SecurePassword.Tests/TestResults/SP056-continuation/`:
  `initial-status.txt`, `initial-tracked.patch`, `initial-staged.patch`,
  `initial-source-sha256.csv`, `initial-source/`. Это копии исходников;
  пользовательские vault/БД/credentials/реальные ключи не копировались.
- Первый SP-056-report.md оставлен без изменений. Два crypto source-файла
  перенесены из experiments в общий модуль с сохранением формата и примитивов;
  история переноса видна через diff, исходники доступны в HEAD.

## Архитектурные решения и согласование

До реализации подготовлена [матрица и проект E/N](documents/sync/SP-056-architecture-proposal.md):
контракт, код, отсутствующая часть, решение, безопасность, offline, ADR/OpenAPI,
проверка для каждого направления. Пользователь явно ответил:
**«Согласовать E»**, **«Согласовать N без deployment»**.
Открытого запроса согласования E/N сейчас нет. Статус BLOCKED связан с
незавершённой реализацией/проверкой, не с отсутствием этих разрешений.

Решения зафиксированы в [ADR-056](documents/sync/ADR-056-security-foundation.md).
Дополнительные cloud resources, реальный AWS account/credentials и платные
сервисы не создавались. Подтверждение архитектуры не считается security sign-off.

## HPKE: выбор и реализованная часть

| Кандидат | Проверенные свойства | Вывод |
| --- | --- | --- |
| OpenSSL 3.5.10 | RFC9180, Auth mode, X25519/HKDF-SHA256/AES-256-GCM; существующий binding и vectors; Apache-2.0; LTS до апреля 2030 | Выбран. Source build проверен на Windows x64; native Release artifacts для приложения пока не приняты |
| BouncyCastle.Cryptography 2.7.0 | Официальный NuGet, .NET targets и MIT-based license; проверены XML API и exported types DLL | HPKE members/types: 0. Не заменяет выбранный HPKE provider; в зависимости проекта не добавлен |

Версии/сопровождение проверены по [официальной странице OpenSSL releases](https://mirror.openssl-library.org/source/),
[lifecycle](https://www.openssl-library.org/roadmap/),
[HPKE API](https://docs.openssl.org/3.5/man3/OSSL_HPKE_CTX_new/),
[BouncyCastle 2.7.0](https://www.nuget.org/packages/BouncyCastle.Cryptography/2.7.0).
Самостоятельные ECDH/HKDF/AEAD примитивы не реализованы.

Сделано:

- Прежние OpenSslHpke и PairingEpochBox перенесены в
  `SecurePassword/SyncStorage/Hpke/`; diagnostics ссылаются на общий модуль.
  Suite, Auth mode, порядок context, AAD и 80/112-byte packet сохранены.
- Добавлены IAuthenticatedHpke и PackagedHpkeProvider: SHA-256/version check,
  отдельный libctx/default provider, ограниченный Windows dependency search,
  блокировка use/dispose races и освобождение native resources.
- Каталог ApprovedHpkeArtifacts **пуст**. Production loader не берёт DLL из
  PATH, host runtime, настройки пользователя или test outputs. Текущий Page
  сообщает недоступность и не создаёт v1-заявку как fallback.
- Workflow при подтверждённом provider создаёт реальную X25519 identity и
  сохраняет private key вместе с P-256 private key в существующее защищённое
  pending state до первого POST. Resume выводит public key заново и сравнивает
  его с сохранённой заявкой. Private byte arrays очищаются в finally.
  Immutable managed strings не объявляются гарантированно очищаемыми.
- В существующий HPKE runner добавлен smoke реального Workflow и provider:
  X25519 generation, v2 request/resume, Auth key+receipt opening и подмена
  recipient identity. HTTP/protected-store doubles используются только в этом
  smoke; native SecureStorage на устройстве он не подтверждает.

Для source build скачан официальный архив OpenSSL 3.5.10, проверен SHA-256:
`809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
Portable Perl 5.42.3.1 проверен по опубликованному SHA-256 и использован локально,
без установки в систему. Windows DLL собрана через VS/nmake с
`no-asm no-makedepend no-autoload-config no-module no-engine no-apps no-tests no-docs`.
Это **диагностическая no-asm сборка**, не production binary: проверки native
supply chain, side channels, signature/provenance и platform packaging не закрыты.

Пройдены RFC Auth vector и взаимное открытие packets OpenSSL 3.5.9 ↔ 3.5.10
на Windows x64. Неправильные sender/recipient/info/tag и zero/low-order recipient
отклонены. Этот результат не является Android ↔ Windows cross-platform evidence.

Android NDK r27c установлен, но две попытки Configure с Windows Perl остановились
на обработке Windows-пути в `Configurations/15-android.conf`:
`Can't find Unicode property definition "R" ... <short-program-path>`.
Исправление формата ANDROID_NDK_ROOT на forward slashes не решило проблему,
так как Windows canonpath вновь меняет разделители. Crypto source для обхода
не патчился. [Официальные NOTES-ANDROID](https://github.com/openssl/openssl/blob/openssl-3.5.10/NOTES-ANDROID.md)
указывают Linux как проверенный host и неопределённость Windows shell.
ADB после штатного запуска daemon доступен; подключённых test devices нет.
Есть не запущенный AVD. Native APK/probe не устанавливались и не запускались.
Android x64/arm64 и Windows ARM64 native artifacts не подтверждены.

## Bootstrap, enrollment, credentials и ACL

Реализован новый opt-in `device-enrollment.mjs`, **без импорта fixture**.
Он использует ту же SQLite connection/transaction/scopes/credentials,
что и verifier настоящих data routes.

- Genesis только из явной доверенной конфигурации процесса: origin, vault,
  device, subject, P-256 и X25519 public keys, kind personal/shared и uniform
  visibility. Существующий непроверенный scope не превращается в genesis;
  смена genesis keys при reopen отвергается. Personal запрещает чужой subject.
- Offer привязан к действующим owner credential, approved/proved v2 request,
  owner key/epoch, subject/role и genesis version. Packet ровно 112 bytes.
- Packet delivery проверяет прежний receiver-proof. Receipt v2 подписывает
  context, secret и SHA-256 заранее сохранённого client-generated enrollment
  bearer. Сервер хранит только digest, не raw bearer.
- Devices POST атомарно потребляет one-use credential и создаёт identity/scope/
  verified-key-epoch и non-secret receipt. First response 201, exact retry 200.
  Body substitution/idempotency mismatch отвергаются; lost response не требует
  нового ключа или нового grant.
- Challenge/register реализуют выдачу и refresh: новый random256 token заранее
  создаёт клиент; P-256 proof связывает его hash с server challenge, origin,
  device, vault, epoch и requestId. Challenge ≤60s, bearer ≤5min. Точный retry
  не продлевает expiry и не возвращает raw token. Старый bearer сам по себе
  не даёт refresh.
- Viewer получает read+ack; editor/owner read+write+ack. Verifier пересекает
  token rights с текущими scopes и проверяет credential/key epoch. HTTP tests
  подтверждают отказ viewer write и чужому vault, разрешённое чтение.
  Pairing review/decision также проверяют current owner credential/key epoch и fence.
- Отзыв убирает credentials и включает общий rotation fence. Без verified
  нового key epoch read/write/ack и credential issue закрываются.
- Пять операционных маршрутов и devices POST согласованы в draft/runtime
  OpenAPI. Все шесть opt-in HTTP methods проверены через actual handler.
  Без enrollment profile они не включаются. Все local $ref проверены.

**Не сделано:** штатный client workflow получения/проверки offer, receipt claim,
devices POST, защищённого хранения/refresh рабочих credentials и активации epoch
key в приложении. Общий PairingEpochBox подтверждает Auth sender только при
отдельно доверенном sender public key; доставка такого trust profile в обычный
UI пока не подключена. Не реализована завершённая owner-driven rotation с
публикацией exact recipient envelopes и подтверждением новых keys устройствами.
Серверный fence намеренно остаётся закрытым. DevicesPage и workspace/key-epoch
catalog не подключены к новой authority. ACL коллекций/записей нельзя включать
под единым vault key; реализация разрешает только явные uniform-vault domains.

## Nonce: реализованный backend и пределы проверки

Existing NonceReservationLedger/INonceReservationAnchor сохранены.
HttpNonceReservationAnchor использует согласованный `/writers/advance` на
отдельно доверенном HTTPS origin, свежий credential и pinned authorityId.
Отказ, redirect, lost response, oversized/invalid JSON, другая epoch/key/writer/
budget/pin/counter не разрешают nonce. Для вызова требуется worker, не UI thread.

DynamoDB backend использует закреплённые AWS SDK JS 3.1188.0 client/document
packages с lockfile, без lifecycle install scripts. Реализованы:

- Таблица создаётся отдельно: backend не имеет CreateTable/restore/reset API.
- Проверка TableId+ARN, ACTIVE, deletion protection, single HASH key и отсутствия
  Global Tables до и после CAS; strongly consistent reads.
- Global actual key commitment не позволяет сбросить state сменой epoch.
- Atomic CAS одной записи содержит version, used/key-wide budget, writer slots,
  counters и persistent device revoke flags. Не более 256 writers/key, slots
  не возвращаются в пул. Registration retry bound к device/requestId.
- Неопределённый advance outcome расходует значение и блокирует старый counter.
  SDK requests имеют timeout; default maxAttempts=1. Альтернативного SQLite/file
  anchor нет. HTTP adapter проверяет write scope и повторяет проверку после body.
- Отдельный OpenAPI: `documents/sync/openapi.nonce.json`; trusted provisioning
  ключей и revoke/retire остаются внутренними control operations, не public API.

**Пока не является принятым штатным anchor:** AWS вызовы/аккаунты/deployment
не использовались. Unit tests на SDK boundary double проверяют команды/CAS
поведение адаптера, не доказывают DynamoDB durability, IAM и restore guarantees.
Нет actual registered writer→protected local ledger provisioning в приложении.
Связь внешнего retire/revoke-before-rotation с серверной БД и её restore fencing
не реализована. Client actual key commitment ещё должен вычисляться внутри
владельца epoch key, а не приниматься как произвольная строка.
Рабочий app не переключён на новый anchor до закрытия этих требований.

## Offline

Согласован A+B: без независимой authority обычные правки остаются в существующем
локальном зашифрованном vault; новых готовых sync events без reservation нет.
Новая схема plaintext/staging не создана. Local repository не изменён и не
обращается к authority; прежние regression tests проходят. Связь local edit →
durable dirty tracking → sealing при возврате сети ещё относится к SP057.
Это не доказательство уже реализованной offline event integration.
Ранее подготовленный ciphertext повторяется с прежними bytes/idempotency,
без нового nonce, только если разрешены current ACL/epoch.

B отдельно не обнаруживает неотличимый rollback/clone всего локального состояния.
После утраты доверия нужен независимый actual epoch key и проверенная rotation;
одного нового номера epoch недостаточно. SecureStorage, Keystore, encrypted
preferences и второй SQLite не представлены как monotonic anchor.

## Проверки

Среда: прежние .NET SDK 10.0.402/runtime 10.0.13, Windows x64,
Node 26.13.1 (preview CI — 24), Python 3.12.16; pinned Python requirements.

| Проверка | Результат | Ограничение |
| --- | --- | --- |
| Полная .NET-серия | 322 passed, 0 failed/skipped | 317 сохранены + 3 HTTP anchor + 2 artifact checks |
| Node API/admin/security | 78 passed, 0 failed/skipped | 62 прежних + 9 production enrollment tests + 7 nonce tests; AWS boundary double |
| Python 11 серий | 79 passed, 4 skipped, 0 failed | POSIX restore tests на Windows пропущены |
| IntegratedSyncSmoke | 3 PASS-сценария | Его исторические fixture issuance/nonce не превращены в production |
| NonceReservationSmoke | PASS | Real child process termination, synthetic file anchor только в harness |
| Native HPKE 3.5.9/3.5.10 Windows x64 | PASS vector, peer packet, negatives, real X25519 Workflow/receipt | No-asm diagnostic source build; не Android proof |
| Windows Release | 0 ошибок, 84 предупреждения | Unpackaged win-x64, без установки/MSIX acceptance |
| Android Release | 0 ошибок, 86 предупреждений | Preview APK/debug SDK key, AOT=false; native HPKE выключен |
| OpenAPI references, Python shape tests, YAML/diff | PASS | CI workflow ещё не запускался в GitHub Actions |
| Supply-chain | 67 прежних admin lock pairs подтверждены; AWS install audit: 0 vulnerabilities | Старый SBOM gate не покрывает новый AWS lockfile; его включение в общий SBOM ещё требуется |

Новые проверки включают: actual genesis proof; personal/shared boundary;
receipt без автоматического доступа; exact retry/restart; invalid token/secret/
signature/packet size; trigger-injected rollback scope+receipt; refresh/revoke/
epoch fencing; actual HTTP read/write scope; concurrent registration/CAS, clone,
lost committed response, replaced table pin, aggregate budget, retired key и
отказ HTTP anchor при network/pin/binding errors. Эти тесты не подменяют
неисполненные end-to-end native/client/cloud сценарии.

Начальные сбои сохранены в истории/логах и не засчитаны как успех:

- Source backups внутри TestResults попадали в default Compile glob: исправлено
  через DefaultItemExcludes, backups сохранены, полная серия повторена.
- Первая загрузка portable Perl оборвалась; неполный архив не исполнялся.
  Resume download и проверка опубликованного SHA-256 завершились успешно.
- Один запуск загрузки OpenSSL не был исполнен из-за HTTP 403 в automatic
  approval review. Штатный повтор разрешён и выполнен; SHA-256 проверен.
- Две Android native Configure attempts не прошли; они не замаскированы
  успешной общей Android MAUI build.
- Первый Windows native build helper неверно вычислил путь при другом cwd;
  повтор с абсолютными путями успешно собрал DLL. Неудачный запуск не был
  засчитан как build evidence.

Не пройдены/не запускались: Android ↔ Windows native HPKE, Android arm64
instrumentation, production native packaging и SecureStorage lifecycle,
реальный DynamoDB/IAM restore acceptance, полный rotation activation,
штатный клиентский enrollment/refresh, self-hosted deployed TLS, PostgreSQL и
независимая security-проверка.

## Context7

Неизменённые MAUI/SQLite зависимости повторно не исследовались без причины.
Для нового выбора/SDK использованы:

- `/openssl/openssl`, requested 3.5.10: Context7 предоставил ближайший
  `openssl-3.5.9`, включая [Windows](https://github.com/openssl/openssl/blob/openssl-3.5.9/NOTES-WINDOWS.md),
  [Android](https://github.com/openssl/openssl/blob/openssl-3.5.9/NOTES-ANDROID.md)
  и license. Точный 3.5.10 проверен по официальному source archive, header/API,
  NOTES и локальным vectors.
- `/bcgit/bc-csharp`, requested 2.7.0: релевантных HPKE docs не найдено;
  fallback вернул несвязанный XChaCha пример, который **не использовался**.
  Проверены официальный NuGet 2.7.0, XML API и exported DLL types.
- `/aws/aws-sdk-js-v3`, requested 3.1188.0: точной версии нет, current docs
  для ConsistentRead, conditional writes и retry configuration. Фактические
  установленные версии закреплены package.json/lockfile и проверены tests.
  Дополнительно: [DynamoDB restore creates a new table](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/PointInTimeRecovery.Tutorial.html),
  [TableId/ARN/deletion protection](https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_TableDescription.html),
  [conditional writes](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ConditionExpressions.html).

## Материалы независимой проверки и продолжение

Это самопроверка автора. Рецензент не назначен, SP-012 не закрыт.
Передать исходный HEAD + полный рабочий diff/новые файлы, E/N approval record,
ADR-056, все OpenAPI и прежние threat/ACL/key ADR, SHA-256 manifest и логи из
`SecurePassword.Tests/TestResults/SP056-continuation/`. Этот каталог ignored:
материалы нужно передавать отдельно от Git. Синтетические public vectors и
локальные toolchains не должны попадать в production package автоматически.

Сначала закрыть следующие блокеры:

1. Воспроизводимый release build OpenSSL для Android x64/arm64 и нужных Windows
   ABI; проверка supply chain, native binary security, license и real vectors;
   только после этого заполнить approved artifact catalog и native packaging.
2. Реальный клиентский offer/receipt/enroll/credential lifecycle с отдельно
   доверенным sender, защищённым хранением credentials/keys, generation-safe lock
   и key invalidation; подключение к Page без выдачи доступа из approval alone.
3. Полная atomic rotation/recipient-set barrier, подтверждение каждого нового
   key epoch и связь с ACL/DevicesPage; external nonce retire/revoke ordering
   и защита восстановления control authority. Fence нельзя снимать вручную
   ради демонстрации успешной синхронизации.
4. Отдельная принятая DynamoDB/IAM/table pin infrastructure, actual cloud
   restore/revoke/concurrency checks и verified writer enrollment в ledger.
   Это потребует отдельно разрешённого стенда; deployment сейчас не выполнялся.
5. Проверка двух штатных Android/Windows клиентов и независимый review.

До этого SP057 не начинать: scheduler/UI sync не подключены. Согласование E/N
получено, но **READY FOR SP-057 не заявляется**.

Список изменённых/новых/перенесённых файлов и хэши приведены в приложении ниже.

## Приложение: файлы и воспроизведение

Изменения относительно HEAD; A включает также сохранённые untracked-файлы
первого прогона. D двух crypto-файлов означает перенос в SyncStorage/Hpke.

```text
M	.github/workflows/securepassword-preview.yml
M	.gitignore
M	SecurePassword.Tests/SecurePassword.Tests.csproj
M	SecurePassword/SecurePassword/Views/Sync/DevicePairingClient.cs
M	SecurePassword/SecurePassword/Views/Sync/DevicePairingPage.cs
M	SecurePassword/SecurePassword/Views/Sync/DevicePairingWorkflow.cs
M	SecurePassword/SyncStorage/AssemblyInfo.cs
M	SecurePassword/SyncStorage/SyncStorage.csproj
M	documents/sync/openapi.runtime.json
M	documents/sync/openapi.yaml
M	experiments/NativeHpkeInterop/Android/InjectHpke.targets
M	experiments/NativeHpkeInterop/InteropCheck.cs
M	experiments/NativeHpkeInterop/NativeHpkeInterop.csproj
D	experiments/NativeHpkeInterop/OpenSslHpke.cs
D	experiments/NativeHpkeInterop/PairingEpochBox.cs
M	experiments/NativeHpkeInterop/Program.cs
M	experiments/NativeHpkeInterop/README.md
M	server/sync/device-access.mjs
M	server/sync/handler.mjs
M	server/sync/provider-profile.mjs
M	server/sync/test/contract.test.mjs
M	tests/sync_contract/test_contract.py
A	SP-056-continuation-report.md
A	SP-056-report.md
A	SecurePassword.Tests/DevicePairingSecurityTests.cs
A	SecurePassword.Tests/HpkeArtifactTests.cs
A	SecurePassword.Tests/HttpNonceReservationAnchorTests.cs
A	SecurePassword.Tests/NonceReservationLedgerTests.cs
A	SecurePassword/SyncStorage/Hpke/IAuthenticatedHpke.cs
A	SecurePassword/SyncStorage/Hpke/OpenSslHpke.cs
A	SecurePassword/SyncStorage/Hpke/PackagedHpkeProvider.cs
A	SecurePassword/SyncStorage/Hpke/PairingEpochBox.cs
A	SecurePassword/SyncStorage/HttpNonceReservationAnchor.cs
A	SecurePassword/SyncStorage/NonceReservationLedger.cs
A	documents/sync/ADR-056-security-foundation.md
A	documents/sync/SP-056-architecture-proposal.md
A	documents/sync/openapi.nonce.json
A	experiments/NativeHpkeInterop/Vectors/auth-x25519-aes256.json
A	experiments/NativeHpkeInterop/WorkflowInteropCheck.cs
A	experiments/NonceReservationSmoke/NonceReservationSmoke.csproj
A	experiments/NonceReservationSmoke/Program.cs
A	server/sync/device-enrollment.mjs
A	server/sync/nonce-authority/README.md
A	server/sync/nonce-authority/dynamodb.mjs
A	server/sync/nonce-authority/handler.mjs
A	server/sync/nonce-authority/package-lock.json
A	server/sync/nonce-authority/package.json
A	server/sync/test/enrollment-production.test.mjs
A	server/sync/test/nonce-authority.test.mjs
```

Логи: `TestResults/SP056-continuation/continuation-full-final.trx`,
`dotnet-full-final.log`, `node-full.log`, `python/`, `integrated-sync.log`,
`nonce-crash.log`, `native-hpke-359.log`, `shared-hpke.log`,
`native-hpke-3510.log`, `windows-build-final.log`, `android-build-final.log`,
`native-build/windows-native-build.log`, `native-build/android-configure.log`.

Для повторения .NET/Node/Python и smoke команд используйте команды первого
SP-056-report.md, предварительно выполнив `npm ci --ignore-scripts --prefix
server/sync/nonce-authority`. HPKE vector теперь сохранён в
`experiments/NativeHpkeInterop/Vectors/auth-x25519-aes256.json`; пятый аргумент
native runner — точная версия `3.5.10` для локально собранной DLL.

`source-sha256.csv`, `native-artifact-sha256.csv`, `final-tracked.patch`,
`final-status.txt` и `new-source/` находятся в том же ignored evidence-каталоге.
Изменённый workflow добавляет SDK dependency install, crash smoke и portable
HPKE harness build; его фактическое исполнение в Actions пока не подтверждено.
