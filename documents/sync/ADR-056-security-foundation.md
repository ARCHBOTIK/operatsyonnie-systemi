# ADR-056: HPKE, operational enrollment и nonce authority

E и N согласованы пользователем в чате 12 декабря 2026:
[точный проект и матрица](SP-056-architecture-proposal.md).
Независимая приёмка остаётся открытой. Результаты [третьего](../../SP-056-completion-report.md)
и [четвёртого](../../SP-056-final-technical-report.md) этапов не меняют решения E и N.

## HPKE

Общий binding и PairingEpochBox перенесены из NativeHpkeInterop в SyncStorage.
Прежние Auth suite 0x20/1/2, context и 80/112-byte packet не меняются.
PackagedHpkeProvider использует отдельный libctx/default provider, проверяет
hash и версию native artifact; Windows dependency search ограничен DLL directory
и System32. В [инвентаре](native-hpke-manifest.json) закреплены хеши Windows x64
и двух сборок Android для API 24. На Android загрузчик использует NativeLibraryDir.
V1 fallback не включается. Workflow при предоставленном provider
создаёт реальную X25519 identity и сохраняет оба private keys атомарно в прежнем
защищённом pending state до сети; восстановление сверяет derived public key.

OpenSSL 3.5.10 выбран как поддерживаемая LTS-линия. Локальная no-asm сборка
Windows предназначена для диагностики, не production artifact. Новая ASM Release
сборка Windows включена в MAUI output и unsigned MSIX, hash/license проверены.
На четвёртом этапе Windows DLL пересобрана с no-filenames. Доказательства прежнего
unsigned MSIX относятся к прежнему хешу. Для Android раздельно учитывать анализ
ELF, сверку байтов Release APK и выполнение на каждой ABI. Сценарий hpke-native
запускается на согласованной ветке по явной метке коммита или вручную при
доступности workflow_dispatch.

## Операционная стадия E

Включается только явным `enrollment:{origin,owners}` вместе с согласованным
pairing profile. Owner genesis задаётся доверенной конфигурацией процесса,
не HTTP. Запись существующего непроверенного scope в genesis запрещена.
Поддерживаются только `visibility=uniform-vault`, явный kind personal/shared и
epoch 1 для новой genesis. Personal не даёт grant другому subject.
Генезис связывает vault/device/subject/P-256/X25519. Повтор старта не меняет ключи.

Реализованы opt-in маршруты, одинаково описанные в draft/runtime OpenAPI:

| POST | Назначение |
| --- | --- |
| `/sync/v1/pairing/offer` | Активный владелец прикрепляет opaque HPKE packet, commitment, subject и viewer/editor role к approved v2 request |
| `/sync/v1/pairing/packet` | Получатель повторяет существующий receiver proof, получает bound packet/device/epoch |
| `/sync/v1/pairing/receipt` | Подпись receipt v2 подтверждает secret и hash заранее сохранённого client-generated one-use bearer |
| `/sync/v1/vaults/{vaultId}/devices` | One-use bearer, bound SPKI, стабильный Idempotency-Key; 201 при создании, 200 для точного retry, только non-secret receipt |
| `/sync/v1/credentials/challenge` | Bound random256 challenge ≤60s для нового заранее сохранённого client-generated token hash |
| `/sync/v1/credentials/register` | P-256 proof; атомарные consume challenge, token hash и epoch; точный retry не продлевает срок |

Receipt v2 transcript: ASCII LF без final LF: `SecurePassword pairing receipt`,
`2`, origin, vault, requestId, epoch, secret, SHA256(ASCII canonical enrollmentToken) в base64url.
Fixture transcript v1 не меняется. Credential transcript зафиксирован в
согласованном проекте и `credentialTranscript` реализации. Raw token передаётся
только по TLS в теле register, хранится сервером только как SHA-256 digest.
TokenHash в challenge/register также считается по ASCII canonical token.
Ключи vault сервер не получает. Ответ register не содержит token.

Scopes/identity/receipt consumption и credentials используют одну БД и
транзакции authority. Действующие data routes проверяют эти же scopes:
viewer read+ack; editor/owner read+write+ack. Смена epoch не переносит token
на новый key: проверяется отдельный credential epoch и verified key epoch.
`approval_recorded` не создаёт доступа. Отзыв включает общий rotation fence;
без завершённого нового key lifecycle выдача/read/write/ack закрываются.

Это не готовая интеграция ACL коллекций/записей. Такой профиль нельзя подключать
к ограниченным коллекциям под общим vault key. Для разных видимостей выделяются
разные vault/key domains. Client receipt/credential workflow, first-owner bootstrap,
защищённая активация/refresh и rotation подключены к существующим Page/DevicesPage.
Случайный opaque packet или increment epoch не открывает fence: owner создаёт
независимый ключ, публикует packets ровно reviewed recipients, каждый подписывает
receipt v2, и только после всех receipts новая epoch активируется. Epoch/key/profile
переход сохраняется одним защищённым значением. Owner identity и её текущее
состояние хранятся одним primary bundle, без fallback к старому genesis state.

При потере ответа devices клиент сначала восстанавливает существующий результат
enrollment. Во время fence это разрешено только ранее принятому устройству,
которое осталось в составе. Доступ к данным остаётся закрыт. Перед публикацией
owner сверяет с защищённым журналом version и SHA-256 отсортированных записей
получателей, включая оба ключа и роль. Отказ 403 для старой эпохи сам по себе
не подтверждает смену ключа. Запись нового профиля и ключа происходит после
подтверждения proof новой эпохи.

## Nonce N

Existing NonceReservationLedger сохранён. HttpNonceReservationAnchor подключает
его Advance к отдельно доверенному HTTPS origin. Ответ обязан точно совпасть
с pinned authorityId, vault/epoch/keyId/writer/budget и expectedCounter+1;
потеря сети, ответа или несоответствие запрещают выдачу nonce.

DynamoDB backend использует AWS SDK v3, один регион и заранее созданную таблицу.
TableId+ARN, single HASH key `id`, deletion protection и отсутствие Global Tables
проверяются до и после CAS. Нет CreateTable/restore/reset API. Actual key
commitment — глобальный ключ записи: переименование epoch не создаёт счётчик.
CAS одной записи содержит общий budget, used, version, непереиспользуемые slots
и persistent revoke flags. Не более 256 writers/key; насыщение требует нового
независимого ключа. Registration идемпотентна по requestId; неопределённый
результат advance закрывает sealing. SDK requests имеют timeout; нет скрытого
fallback в SQLite/file/SecureStorage. Серверный nonce HTTP handler требует
активный device write credential и повторяет проверку после чтения body.

Production backend требует отдельной доверенной инфраструктуры и проверки IAM,
restore/delete policy и невозможности ручного rollback данных рабочей identity.
Её компрометация не покрыта гарантиями. Unit doubles AWS не являются доказательством
cloud durability. В этой задаче deployment не разрешён и не выполнялся.

Retire/revoke фиксируются во внешней authority **до** durable SQLite commit
локального fence/revoke. Control-транзакция удерживает ACL write lock через
ограниченные SDK calls, чтобы recipients не изменились между review и внешним CAS;
остальные транзакции временно fail closed. Потеря ответа/SQLite rollback после
внешнего commit не возвращают старый ключ. Внешняя запись навсегда закрепляет
одного successor и recipients; activation/retire retries не сбрасывают счётчики.
Новый ключ не включается до receipts и внешней activation. Data verifier читает
внешнюю authority и повторно локальную ACL; restored SQLite не оживляет retired
key. HTTP writer binding сверяет actual current keyId/budget, device и epoch.

NonceWriterSession вычисляет commitment через ActiveSyncEpoch, защищённо сохраняет
requestId/writer, provisioning ledger выполняет вне UI thread и использует
HttpNonceReservationAnchor. Неопределённый reservation сохраняет failed marker,
уничтожает активный ключ и не угадывает counter. Продолжение требует новой epoch.
Сквозной тест трёх клиентов с реальным DynamoDB Local пройден; эмуляторные
TableId/deletion-protection metadata синтетические и AWS guarantees не подтверждают.
Штатный механизм ещё не принят для реальных vault до platform/cloud/SP-012 проверок.

## Offline

Согласован вариант A+B: без authority обычные правки остаются в существующем
локальном зашифрованном vault; новых готовых sync events не создают. Plaintext
staging и диапазоны nonce для offline не вводятся. Ранее подготовленный ciphertext
повторяется byte-exact, если разрешены current ACL/epoch, без нового reservation.
Dirty tracking/cutover/sealing из локального vault относится к SP057; сейчас
он не подключён и не считается реализованным этим ADR.

После snapshot/clone/утраты доверия нужен новый независимый key epoch и
проверенная rotation, не новый номер прежнего key. При потере последнего
доверенного owner действует ADR011; серверного E2EE recovery bypass нет.

### Замена утраченной authority в рамках N

Обычная rotation использует прежний TableId. Для замены доверенный оператор
сначала изолирует старый сервис, проверяет актуальность ACL независимо от
восстановленной БД и готовит пустую таблицу с отдельно проверенными ARN и
TableId. HTTPS origins сохраняются. Не принимать TableId из сетевого ответа.
При отсутствии доверенного состава устройств или незавершённой предыдущей
операции остановиться. Требуются сохранённые identity и доступный control plane.

Владелец вводит новый TableId на странице подключения, сверяет состав
получателей и готовит свежий ключ. Публичный AuthorityRecovery передаётся по
доверенному каналу оператору и каждому участнику до публикации конвертов.
Он фиксирует старый и новый TableId, operation, обе привязки vault/epoch/keyId/budget
и devices. На новой authority доверенный `provisionRecovery` без HTTP записывает
только неактивный retired predecessor с единственным допустимым successor.
Счётчики старой таблицы никогда не переносятся. Повтор разрешён для того же
плана. Включение нового ключа проходит обычный барьер всех receipts. Участник
предварительно подтверждает план локально. Смена pin сохраняется атомарно
с новой эпохой после proof. Смена origins и автоматическое принятие restore
не поддерживаются. Проверка двух таблиц DynamoDB Local не подтверждает
фактическую изоляцию старой инфраструктуры или права IAM.

## Уточнение E и N от 13 декабря 2026 года · SP-056, этап 5

Владелец одобрил [изменения F-01, F-03 и F-04](SP-056-remediation-decisions.md). Остальные условия E и N сохранены. Повторная независимая оценка открыта.

### Реестр и ротация

Владелец хранит актуальный JSON на отдельном доверенном устройстве под контролем доступа и с защитой от отката. При bootstrap он записывает собственные публичные данные. Для каждой регистрации он сверяет заявку по независимому каналу и после регистрации получает ID, роль и оба отпечатка с экрана подключённого устройства. Проверяет соответствие ранее одобренной роли и ключей. Не копировать реестр из inspect, begin или списка на сервере. Номер версии вести по подтверждённым операциям. Начальная версия 1, регистрация увеличивает её на 1, начало и активация ротации добавляют по 1. При расхождении, утрате реестра, неопределённом результате или подозрении на откат остановиться и восстановить доверенные сведения.

Формат файла показан ниже. Строки в угловых скобках заменяются действительными значениями. Ключи и токены хранить в этом файле запрещено.

```json
{
  "vault": "<UUID>",
  "epoch": 1,
  "version": 2,
  "devices": [
    {"id":"<UUID владельца>","role":"owner","p256":"<64 hex>","x25519":"<64 hex>"},
    {"id":"<UUID устройства>","role":"editor","p256":"<64 hex>","x25519":"<64 hex>"}
  ]
}
```

Запускать проверенную копию [офлайн-инструмента](../../scripts/review-rotation.py) на доверенном устройстве. Для одной операции выбрать одну команду.

```text
python scripts/review-rotation.py inventory.json rotate
python scripts/review-rotation.py inventory.json revoke --target UUID
python scripts/review-rotation.py inventory.json recovery --replacement TABLE_UUID
```

Сверить контекст, оставшиеся ID, роли owner/editor/viewer и SHA-256 декодированных P-256 SPKI DER (91 байт) и X25519 (32 байта). Ввести полученный digest на устройстве владельца. Одобрение recovery также требует изоляции прежней таблицы. После активации обновить реестр, включая отзыв, версию и новую эпоху.

Канонизация использует ASCII, LF между строками без завершающего LF, UUID в нижнем регистре с дефисами, десятичные целые без ведущих нулей и строчный hex. Исключить ровно указанную цель отзыва. Отсортировать оставшиеся строки `id|role|p256|x25519` по ID и вычислить их SHA-256. Внешний SHA-256 охватывает восемь строк в порядке `SP056 recipient review v1`, vault, epoch, version, action, цель либо `-`, новый TableId либо `-`, внутренний SHA-256.

Защищённый журнал связывает введённый digest и формат 1 с профилем, версией, целью, составом, данными recovery и локальным UUID ротации. Проверка выполняется до begin при возобновлении, перед упаковкой для возвращённого плана и перед publish после повторного чтения журнала. Старые незавершённые журналы без подтверждения блокируют публикацию. Их нельзя автоматически переоформить по данным сервера или удалять для обхода fence. Ручное восстановление таких операций остаётся отдельной задачей. Защита предполагает честную сверку владельцем и доверенную опись.

### Одноразовый допуск

При первом проверенном receipt v2 зафиксировать body_hash от сериализации массива [deviceId, deviceBinding, 1] вместе с хешем токена и сроком допуска. Повтор receipt не продлевает TTL. Сначала искать точную квитанцию уже созданного grant. При её отсутствии проверить токен, vault, устройство, привязку, отсутствие scope и identity и истечение срока. Только после COMMIT транзакции с enrollment_expires=0 разрешён 410 enrollment_expired. Для старой записи без доказуемой привязки сохранить 403. Это решение опирается на доверенную БД регистрации без потери истории.

Неопределённый ответ сохраняет identity, токен и ключ идемпотентности. При терминальном отказе клиент стирает ключ эпохи из сохранённого состояния, оставляет признак завершения и запрашивает явное согласие на удаление identity и затем самой записи. После прерывания удаления требуется новое подтверждение. Следующая заявка создаётся пользователем и требует нового approval. Потеря защищённого состояния и сбой до сохранения подтверждённого receipt остаются за пределами этого перехода.

### Профиль N

В формате writer32 + counter64 старшие 32 бита по-прежнему кодируют writer. Выдаются только номера 1–256 на домен ключа. Отзыв не освобождает слот. Неопределённый результат локальной reservation и подтверждение внешнего retirement проверяются раздельно.
