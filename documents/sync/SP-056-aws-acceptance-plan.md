# SP-056: изолированная AWS-приёмка

Статус: **не разрешена и не запускалась**. Согласование N без deployment не
разрешает этот стенд. Ниже конкретный объём отдельного разрешения, проверенный
12 декабря 2026. Только синтетические UUID/ключи/счётчики, без пользовательских vault.
Пользователь отдельно выбрал «Пока без AWS, сохранить план»; ресурсы и credentials
AWS не используются. Повторный запуск требует нового явного разрешения.

## Ресурсы и границы

- Существующий выделенный AWS test account, `us-east-1`; новый account не создавать.
- Одна таблица Standard/on-demand `sp056-<run-uuid>`, partition key `id` String,
  без sort key, indexes, Streams, replicas/Global Tables. AWS-owned encryption key.
- Deletion protection включена. Одна on-demand backup и одна временная restore
  table для отрицательной проверки pin. Никаких EC2, Lambda, S3, NAT, KMS CMK,
  публичных endpoints или production deployment. Тестовый runner работает локально.
- Максимум 24 часа, 10 MiB синтетических данных, 10 000 CAS attempts, 256 writers,
  не более 64 KiB на тестовую key-row. Таймаут каждого SDK request 10s; SDK
  `maxAttempts=1`, ограниченный CAS retry. TTL для nonce rows **не включать**:
  удаление counter/retired/revoked state не является допустимой очисткой.
- Перед началом записать разрешённые account ID, role ARN, region, TableArn и
  TableId в локальную доверенную конфигурацию. Не брать pin из HTTP-ответа клиента.
  TableId+ARN независимо сверить через provisioning identity и `DescribeTable`.

## IAM и сеть

Две отдельные временные роли, session duration 1h, MFA для provisioning/cleanup.
Рабочая nonce identity получает **только** `dynamodb:DescribeTable`,
`dynamodb:GetItem`, `dynamodb:PutItem` на точный ARN исходной таблицы. Запретить
DeleteItem/BatchWriteItem, Scan, CreateTable, DeleteTable, UpdateTable,
RestoreTableFromBackup/PointInTime, UpdateContinuousBackups и IAM изменения.
Sync API и устройства не получают AWS credentials. В развёрнутом сервисе эти
права принадлежат доверенной nonce service identity; HTTP callers проходят
scope/epoch проверки, а control operations — доверенную service границу.

Отдельная provisioning/cleanup identity получает CreateTable, DescribeTable,
TagResource, ListTagsOfResource, UpdateTable (только параметры этого стенда),
CreateBackup/DescribeBackup/ListBackups/DeleteBackup, RestoreTableFromBackup,
DeleteTable для exact test names/ARNs и backup ARN. IAM создаёт администратор
существующего test account; широкую AdministratorAccess агенту не выдавать.
Service identity не может снимать deletion protection или менять pin.

Только TLS AWS DynamoDB endpoint региона, без endpoint override/proxy с логами
тел запросов. Ограничить исходящую сеть runner и IAM условием `aws:SourceIp`
одним согласованным статическим egress IP `/32`; дополнительно
`aws:SecureTransport=true`, `aws:RequestedRegion=us-east-1`. Если такого IP нет,
сначала пересогласовать сетевую границу. Новые VPC/endpoint resources не создавать.
Логи содержат статусы/синтетические IDs, без bearer, receipt secrets и SDK
credential headers. Сохранить только обезличенный test report и pin metadata.

## Последовательность испытаний

1. Provision table, дождаться ACTIVE, независимо закрепить ARN+TableId. Проверить
   deletion protection и отсутствие Global Tables. Service role пытается
   DeleteTable/UpdateTable/Restore/чтение другой таблицы — ожидается AccessDenied.
2. Через `createDynamoNonceAuthority` provision только synthetic epoch 1 с
   фактическим SHA-256 нового ключа. 32 конкурентных writer requests, exact retry,
   чужой requestId/device, cloned expectedCounter. При contention допустим
   fail-closed; повторно использованных released nonce быть не должно.
3. Потерять ответ после committed Put; старый counter повторить — отказ. Проверить
   key-wide budget, revoked device, retired key и запрет прежнего commitment в
   другой эпохе. Повтор control operation не сбрасывает rows/counters.
4. Снять backup ДО revoke/retire. Выполнить owner rotation: два конкурирующих
   плана, partial external commit, перезапуск, receipts, повтор activation. Только
   один successor; произвольное снятие local fence не используется.
5. Восстановить старую SQLite authority: read/write/ACK и writers со старой
   epoch должны отказать по внешнему состоянию. Затем restore AWS backup в НОВУЮ
   таблицу; оригинальная pin configuration её не принимает, независимо от имени.
   Не менять pin и не подключать restored table к рабочему backend.
6. Отключить сеть/разрешение на таблицу: нет нового reservation/ciphertext;
   существующая локальная encrypted-vault запись сохраняется. Восстановить сеть:
   неопределённый reservation не угадывается, требуется независимая новая эпоха.
7. Отдельно записать AWS SDK версии, реальные TableId/ARN, IAM negative results,
   число операций, расходы, concurrency results и restore rejection. DynamoDB
   Local отчёт этим протоколом не заменяется; абсолютную durability одним тестом
   не доказываем, проверяем поведение и заявленные гарантии сервиса/политики.

## Стоимость и остановка

Публичный пример AWS для `us-east-1` даёт $0.625 / миллион WRU и $0.125 /
миллион RRU; WRU округляется по 1 KiB, strongly consistent RRU — по 4 KiB.
При 10 000 writes по 64 KiB расчёт writes ≈ $0.40, reads ≈ $0.02 плюс backup,
restore, storage и возможные налоги. Плановая оценка **до $2**, разрешаемый
операционный предел **$5**. Перед созданием проверить актуальные regional rates
и minimum billing backup/restore в calculator; при оценке выше $5 не начинать.
Free Tier в расчёт не закладывать. Бюджетное уведомление не считать жёстким cap:
runner останавливается по числу запросов/времени, расходы проверяются оператором.
[AWS pricing](https://aws.amazon.com/dynamodb/pricing/),
[read/write units](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/read-write-operations.html).

## Безопасное удаление

Остановить runner и nonce service, отозвать временные sessions; сохранить
обезличенный отчёт. Provisioning identity сверяет account, region, exact tags,
run UUID, исходный TableId и ARN обоих **тестовых** ресурсов. Только после этой
проверки снять deletion protection с этих двух таблиц, удалить restore table,
оригинальную table и единственную test backup, дождаться отсутствия ресурсов.
Удалить только созданные для прогона роли/inline policies, проверить остаточные
backup/resources и billing. Ни одной существующей таблицы или backup не трогать.
Все synthetic epoch keys стенда навсегда вывести из использования. Автоматически
пересоздавать таблицу или принимать новый TableId запрещено.

Разрешение должно явно покрывать эти ресурсы, один test account/egress IP,
24 часа, предел $5 и удаление **только** созданных этим прогоном ресурсов.
