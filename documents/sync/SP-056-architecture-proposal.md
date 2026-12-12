# SP-056: дополнения для согласования

Статус: **E и N согласованы пользователем 12 декабря 2026 в этом чате**.
Согласована реализация проекта ниже, без deployment/создания платных ресурсов.
Это разрешение на реализацию, не security sign-off и не подтверждение cloud
гарантий. Действующие ADR/OpenAPI дополняются по мере реализации.

## Матрица реализации

| Область | Контракт и код | Чего нет | Конкретное решение | Безопасность | Offline | ADR/OpenAPI | Проверка |
| --- | --- | --- | --- | --- | --- | --- | --- |
| HPKE | RFC9180 Auth, suite 0x20/1/2; OpenSslHpke, PairingEpochBox | Release adapter и assets | Перенести существующий binding в общий модуль, изолированный OpenSSL libctx/default provider, загрузка только app-bundled approved artifact; те же 80/112 bytes | Не менять suite/context; не искать DLL в PATH; неподтверждённые assets выключают provider | Сеть для HPKE не нужна | Дополнение реализации ADR-008 без изменения wire | Публичный vector, wrong sender/recipient/info/tag, platform probe |
| Recipient identity | v2 public key binding уже описан pairing-v1 | Сохранённый X25519 private key и связь с request | Общий disposable key owner; отдельное защищённое значение на request, запись до первого POST, повтор использует прежний ключ | Ошибки чтения/несовпадение запрещают замену; private buffers очищаются | Можно создать identity offline, pairing требует сервер | Wire без изменений | Lost response/restart, substituted key, storage failure |
| Bootstrap | ADR-008/024 требуют уже доверенного владельца | Проверяемая genesis configuration | E: вне HTTP доверенно provisioned owner signing+HPKE public keys, vault, subject, ACL domain, epoch; первая identity сверяется локально; никакого TOFU по ответу сервера | Серверный оператор не создаёт доверенный HPKE sender из сети | Genesis material локально, регистрация онлайн | E: явная genesis schema и server provisioning API, не публичный admin route | Wrong owner/origin/domain, повтор genesis, другой vault |
| Enrollment/credentials | Draft devices POST с one-use bearer; fixture receipt, authority mint | Операционные endpoints, refresh proof | E: offer → verified receipt → one-use enrollment bearer → devices POST → proof-bound token registration; отдельные server challenges | Receipt/ACL/device binding атомарны, refresh без proof запрещён, bearer ≤5min | Просроченный credential не разрешает сеть; vault локально доступен | E: новые endpoints и transcripts, draft/runtime согласуются только после approval | Crash/lost response/replay/expiry, refresh/revoke |
| ACL/rotation | ADR041/043; workspace/key-epoch модели | Одна authority для data routes | E: один key domain = один uniform-visibility vault; ACL ограничения требуют отдельных vault, выдача общего ключа при record ACL запрещена; scope+epoch проверяются read/write/ack | Никакой выдачи ключа более широкой области; отозванные device IDs не оживают | Изменения старой эпохи требуют нового безопасного sealing перед сетью | E: связать subject/domain/recipient set, rotation version fence | ACL isolation, exact recipients, revoke/rotate races |
| Nonce | Ledger, Advance(binding,expected), ADR007 | Независимый CAS и writer registration | N: A+B: внешняя DynamoDB authority, один регион/таблица, pinned TableId+ARN, CAS по actual key commitment, общий budget и writers; потеря доверия → независимый key epoch | Restore в новую таблицу не принимается; локальный snapshot/clone не возвращает counter; compromised infrastructure вне модели | Нет нового sync sealing без authority. Существующее локальное зашифрованное редактирование сохраняется; SP057 отдельно сформирует events | N: ADR007/017 и новый authority API, явно изменяется offline promise | Concurrency/crash/clone/restore/network loss/budget; реальный backend acceptance отдельно |

## E — минимальный операционный контракт

1. **Genesis вне HTTP.** Администратор доверенно задаёт точные owner device,
   subject, signing SPKI и HPKE public key, origin, vault и epoch. Клиент имеет
   тот же отдельно подтверждённый sender key. Ни TLS-сертификат, ни сетевой
   approval не заменяют доверие к HPKE sender. Bootstrap не извлекает vault key
   из пароля и не передаёт серверу открытые E2EE keys.
2. **Offer.** Новый `POST /sync/v1/pairing/offer` принимает от действующего owner
   credential requestId, epoch, receipt SHA-256 commitment и 112-byte packet.
   Packet/context строго прежние, из PairingEpochBox. Сервер связывает offer с
   уже proved и approved v2 request, owner/current epoch и ACL snapshot version.
   Повтор разрешён только с идентичными bytes/commitment/context.
3. **Receipt.** Новый `POST /sync/v1/pairing/receipt`: клиент заранее создаёт и
   защищённо сохраняет random256 enrollment bearer, чтобы потерянный ответ не
   терял секрет. Предлагается расширение receipt transcript версии **2**:
   `SecurePassword pairing receipt\n2\norigin\nvault\nrequestId\nepoch\nsecret\nenrollmentTokenHash`.
   Последнее поле — SHA256 bearer в canonical base64url. Это изменение требует
   согласования; fixture transcript версии 1 не меняется. Сервер принимает bearer
   в TLS body, сохраняет только hash, сверяет commitment, scope/expiry, owner,
   epoch и подпись receiver P-256, фиксирует claim и one-use credential атомарно.
   Точный retry возвращает прежний non-secret receipt, не новый bearer/expiry;
   замена tokenHash на том же requestId отклоняется.
   Этот шаг сам не открывает data routes. Packet читается отдельным bounded
   receiver-proof запросом; один requestId без proof не даёт нового допуска.
4. **Enrollment.** Draft `POST /sync/v1/vaults/{vaultId}/devices` использует
   purpose-bound one-use bearer, bound deviceId/deviceBinding/schemaVersion и
   Idempotency-Key. В одной транзакции создаются device/ACL-domain binding,
   consumes credential/receipt, сохраняется прежний non-secret EnrollmentReceipt.
   Повтор с тем же binding/idempotency возвращает тот же результат, другой body
   отклоняется. Срок/отзыв/epoch повторно проверяются перед grant.
5. **Credentials.** Новые `POST /sync/v1/credentials/challenge` и `/register`.
   Серверный random256 challenge действует ≤60s и bound к origin/vault/device,
   epoch, requestId и SHA256 нового random256 token, который **генерирует и
   заранее защищённо сохраняет клиент**. Register подписывает P-256 transcript
   `SecurePassword device credential`, `1`, origin, vault, device, epoch,
   challengeId, challenge, expiresAt, tokenHash, requestId (ASCII LF, без final LF).
   Сервер хранит только hash bearer и non-secret receipt; в register token
   передаётся по TLS в теле и не журналируется. Назначаемые rights вычисляет
   сервер из действующей ACL: owner/editor read+write+ack, viewer read+ack.
   Запрос клиента не расширяет rights. Bearer ≤5min. Refresh — новый challenge
   и proof той же активной device identity, не предъявление старого bearer.
   Потерянный ответ не теряет token: клиент уже хранит его, точный request retry
   возвращает receipt без нового token/продления expiry. Challenge одноразовый.
6. **Grant и key lifecycle.** Проверенный receipt не даёт write без текущей ACL
   и epoch. Все data routes читают ту же authority, включая ACK и повтор после
   чтения request body. Отзыв убирает credentials и включает rotation fence.
   Активация только после независимого fresh key и envelopes ровно оставшимся
   recipients, compare-and-swap по reviewed recipient-set version.
   Исторические epoch keys новым участникам автоматически не выдаются.

Точные request/response JSON schemas, rate limits и лимиты новых маршрутов
должны быть приложены к OpenAPI при реализации E. Предложенный credential
transcript и endpoints — **новые части протокола**, их нельзя включать до
согласования. Источники crypto trust и ACL не берутся из client claims.

## N — nonce и offline: A+B

### A: внешняя authority

Не очередная SQLite рядом с Sync API. Предлагается DynamoDB в одном регионе,
без Global Tables, с независимой IAM/service identity. Таблица/её TableId+ARN
pin задаются доверенной deployment configuration. PITR/backup restore создаёт
другую таблицу: её идентичность не принимается автоматически. Право удаления
и замены таблицы отсутствует у рабочей service identity. Внешняя authority
остаётся доверенной инфраструктурой; её компрометация или ручное нарушение
политики администратором не покрываются гарантиями.

По фактическому key commitment хранится одна CAS state/version с budget,
used, writer allocation и revocation. Writer slot никогда не возвращается
в пул. Проверенный caller не может выбрать чужой writer/key. Registration
дедуплицируется по requestId; разные requests получают разные slots.
Reservation сверяет binding, expectedCounter, epoch, revoke state и key-wide
budget атомарно. Успех расходует counter до ответа; неопределённый результат
закрывает sealing. Продолжение без гарантированного результата не пытается
угадать counter. Ciphertext retry не обращается к authority за новым nonce.

Предлагаемые authority endpoints: `/writers/register`, `/writers/advance`,
`/writers/revoke`, bound к device/vault/current key commitment и отдельно
аутентифицированной service identity. Это новая operational API, не включена.
Сначала нужна реализация и независимая проверка cloud IAM/TableId pin/restore
policy; in-memory/SQLite mocks этого не доказывают. Развёртывание cloud services,
создание учётных записей, затраты и использование реальных credentials этим
предложением не авторизуются.

### B: восстановление доверия

При старом snapshot, clone, потерянном anchor outcome, invalidated device key
или утраченном authority pin запрещается sealing старым epoch key. Доверенный
owner создаёт новый независимый random epoch key и выполняет existing rotation
barrier с точным набором devices. Нельзя просто increment epoch или переименовать
commitment прежнего key. При потере последнего доверенного owner действует
ADR011 recovery, сервер не получает способ восстановить E2EE secrets.

### Offline

Без сети разрешено обычное редактирование в **существующем локальном
зашифрованном хранилище**. Sync event ещё не sealed и не готов к отправке.
Новая схема plaintext/staging не вводится. Связь локального commit с durable
dirty tracking и последующим sealing относится к SP057; её нельзя объявлять
реализованной в SP056. Уже prepared ciphertext можно повторить с теми же bytes,
если текущая ACL/epoch это разрешает. Нельзя терять локальную запись из-за
недоступности authority или помечать такую запись отправленной.

B отдельно не обнаруживает неотличимый restore/clone всех локальных данных
на обычных Android/Windows. Резервирование диапазона nonce для offline тоже
не решает повторное использование диапазона клоном. Поэтому B без A/доказанного
аппаратного antirollback не выбран. A+B сохраняет локальный offline vault,
но меняет обещание создания готовых sync-событий без сети — нужно согласование.

## Требуемые решения пользователя

- **E:** согласовать проект операционного enrollment/credentials/ACL lifecycle
  выше до изменения сетевого протокола. HPKE suite/packet остаются прежними.
- **N:** согласовать A+B с внешней DynamoDB authority и offline local-only edits;
  никакое cloud deployment или платные ресурсы пока не создавать.

Положительный ответ E/N получен. Реализация новых маршрутов/transcripts/backend
разрешена в описанных пределах. Ни утверждение проекта, ни локальные тесты
не заменяют финальную независимую security-приёмку.
