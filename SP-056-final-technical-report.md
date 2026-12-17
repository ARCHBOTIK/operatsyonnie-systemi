# SP-056 · Итоговый технический отчёт

**BLOCKED ENVIRONMENT** · 13 декабря 2026 года · ветка `acceptance/securepassword-platform-2026-12-04`.

Проверяемый код — `560c6bde34e414f6cca8f5a9642b5be5ec865665`. Отчёт и [пакет SP-012](documents/sync/SP-056-independent-review.md) фиксируют результаты авторских проверок. Независимого заключения нет. Переход к SP-057 и выпуск остаются закрыты.

Доступная часть приёмки пройдена. Windows x64 и Android x86_64 обменялись пакетами, на обеих системах проверен перезапуск. В Android Release APK включены обе библиотеки. Для завершения нужны выполнение на arm64, проверка двух физических клиентов и потери ключа Windows, отдельные стенды Compose и AWS, затем независимая оценка. [Команды для тестового устройства](#воспроизведение-обмена-на-arm64) приведены в конце отчёта.

## Что сохранено

До промежуточного коммита HEAD был `d0c7ce90d303a0f64852ce18441dcabef904faec`, индекс пуст, 29 файлов изменены, два удалены, 59 не отслеживались. Совпали 88 из 88 хешей предыдущего манифеста. Все 55 интегрированных SHA из третьего столбца [карты задач](documents/sync/integration/clean-ref-map.csv) достижимы из HEAD. Доказательства хранятся локально в `SecurePassword.Tests/TestResults/SP056-stage4/`. До правок сделаны копия исходников `before/`, `before.csv`, статус, два patch-файла и перечень `intermediate-files.txt`. Для проверяемого коммита локальный `stage4-source-sha256.csv` охватывает 121 изменённый или добавленный файл из git archive (SHA-256 манифеста `4f7e63463e6b4beb1a0563afdbe3da0dff700e62442f5f2aec285f06aa6aacd3`). После ревизии локальный коммит d0c7ce9 и промежуточный 8a9e4c1 переданы в согласованную ветку.

В совокупном diff с `bb4922072b312f7ceaa74663f419bfa05496d783` проверены имена, текст и назначение бинарных файлов. Не обнаружены реальные credentials, пользовательские vault, базы, закрытые ключи пользователей, пакеты приложений, SDK или несвязанные файлы. Ключи опубликованного RFC-вектора и генерируемые данные тестов синтетические. Из DLL удалены локальные пути, из Android CFLAGS исключён путь runner. В Git входят только три native runtime-файла, лицензии и материалы сборки. Журналы, копии, APK и стенды остаются вне Git.

```powershell
git status --short --branch
git diff --cached --name-only
git diff --check bb4922072b312f7ceaa74663f419bfa05496d783 HEAD
$history = git rev-list HEAD
(Get-Content documents/sync/integration/clean-ref-map.csv | Where-Object { ($_ -split ',')[2] -in $history }).Count
```

Согласованные push выполнялись без force, тегов, изменения main и публикаций. В [hpke-native](.github/workflows/hpke-native.yml) пять jobs, `contents: read`, action SHA закреплены, checkout без сохранения credentials. Для исполнения требуется acceptance-ветка и метка `[sp056-ci]` в сообщении push либо ручной dispatch при наличии workflow на основной ветке. У [preview](.github/workflows/securepassword-preview.yml) события pull_request и ручной dispatch, Compose только вручную. В проверенных цепочках нет production environments, передачи production secrets, reusable deployment и release signing. Релизные workflows требуют отдельных тегов. Метка `[packaged-only]` вместе с `[sp056-ci]` выбирает повторную проверку поставленных файлов и пропускает повторное построение OpenSSL. Локальная виртуализация не изменялась. На одноразовом runner используется существующий KVM с восстановлением владельца устройства.

## Поставка HPKE и проверка APK

[Исходник OpenSSL 3.5.10](https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz) — `809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`. Apache-2.0, SHA-256 текста `7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a`. [Инвентарь](documents/sync/native-hpke-manifest.json) и `native/hpke/*/provenance.json` фиксируют хеши и происхождение.

| Платформа | SHA-256 поставляемого файла | Охват |
| --- | --- | --- |
| Windows x64 DLL | `b133d3380942aadaa80ef3453c7eb883a63fb5d246660e10dbf13fbfc264fc85` | ASM Release, no-filenames, ASLR, DEP, high entropy VA, CFG, каталог и выполнение |
| Android arm64-v8a | `ef23117ed6f038202b63afec6e663eaeeb466a1108aada8c1bd55df295bb5925` | Сборка, ELF, APK. Выполнение на arm64 не подтверждено |
| Android x86_64 | `c6847ebb6bab7b820145bfb953e73e8d354e9c589eb218707a019f910eb4ed2f` | Сборка, ELF, APK. На Android x86_64 API 36 прошли Auth-вектор, негативные проверки и обмен с Windows в обе стороны. |

[Первая сборка](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49004365394) выявила несовместимость Configure с передачей макроса API через отдельный -D. [Вторая](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49004849311) собрала ABI, но runner не имел доступа к KVM. [Третья](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49047734559) подтвердила доступ к KVM. [Четвёртая](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49047892096) дала проверенные файлы без пути runner, артефакт 16648491372 с SHA-256 `73a4e7034f53f2d8cd9ed0339dab68af62f9d40d62c79d3a9773f6f3093dbfc4`. Третий и четвёртый запуски остановились на поиске AVD до тестов. Для avdmanager и emulator задан общий каталог и проверка наличия профиля. [Пятый запуск](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49048980933) повторно собрал обе библиотеки и подтвердил побайтовое совпадение с Git. Эмулятор загрузился и установил APK, затем проверка запуска Activity завершилась до векторов.

Сборка Linux x86_64, NDK r27c 27.2.12479018, Clang 18.0.3. Проверка `scripts/native/check-android-elf.py` пройдена. Локально повторены llvm-readelf и llvm-nm из r27c и сравнены отчёты. Обе ELF имеют Android note API 24, 16 экспортов по `experiments/NativeHpkeInterop/exports.map`, GNU_RELRO, BIND_NOW, стек RW, LOAD 0x4000, без RPATH/RUNPATH/TEXTREL. NEEDED ограничены libc.so, libdl.so и liblog.so. Сверка версионированных импортов через llvm-nm с заглушками API 24 в sysroot r27c дала 154 из 154 для arm64 и 152 из 152 для x64. В отдельной копии цель VerifyHpkeAndroidArtifacts отклонила повреждение одного байта каждой библиотеки. Свойства LOAD не доказывают запуск на устройстве с размером страницы 16 КиБ.

Изменены `scripts/native/build-hpke-android.sh`, `scripts/native/build-hpke-windows.ps1`, `scripts/native/check-hpke-apk.py`, `SecurePassword/SyncStorage/Hpke/PackagedHpkeProvider.cs` и `SecurePassword/SecurePassword/SecurePassword.csproj`. Хеш проверяется при сборке и перед загрузкой. Локальный Release APK `com.hillariot.vaultpass.preview-Signed.apk` с тестовым Android Debug сертификатом, minSdk 24, target 36, SHA-256 `0cfab17174ba13d4819871e98fe33f49fbb5045548068cb4e6217257bdc0bae8`. Сборка дала 86 предупреждений и 0 ошибок. После распаковки хеши двух библиотек и лицензии совпали. Production MSIX не создавался. Прежняя проверка unsigned MSIX относится к старой DLL.

```bash
bash scripts/native/build-hpke-android.sh "$ARCHIVE" "$ANDROID_NDK_ROOT" "$OUT"
python3 scripts/native/check-android-elf.py "$OUT/arm64-v8a" "$OUT/x86_64"
cmp "$OUT/arm64-v8a/libsecurepassword_hpke.so" native/hpke/android-arm64/libsecurepassword_hpke.so
cmp "$OUT/x86_64/libsecurepassword_hpke.so" native/hpke/android-x64/libsecurepassword_hpke.so
```

```powershell
$app = 'SecurePassword/SecurePassword/SecurePassword.csproj'
dotnet build $app -c Release -f net10.0-android -p:TargetFrameworks=net10.0-android -p:AndroidPackageFormats=apk -p:AndroidKeyStore=false -p:RunAOTCompilation=false -p:ApplicationId=com.hillariot.vaultpass.preview -p:EnableSourceControlManagerQueries=false
$apk = 'SecurePassword/SecurePassword/bin/Release/net10.0-android/com.hillariot.vaultpass.preview-Signed.apk'
.venv-preview/Scripts/python.exe -B scripts/native/check-hpke-apk.py $apk
apksigner verify --print-certs $apk
aapt dump badging $apk
```

## Криптография и установленные клиенты

[Проверяемый протокол](documents/sync/ADR-056-security-foundation.md) и контракты [runtime](documents/sync/openapi.runtime.json), [nonce](documents/sync/openapi.nonce.json), [основной](documents/sync/openapi.yaml) сохранены. `InteropCheck.cs` проверяет опубликованный первый single-shot Auth-вектор RFC 9180 (X25519/HKDF-SHA256/AES-256-GCM), round trip, неверного отправителя и получателя, испорченный tag, другой info, ключи 0 и 1, fingerprint и epoch. Windows x64 прошла с закреплённой DLL. В [запуске 49049956855](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49049956855) на AVD x86_64 API 36 прошли тот же вектор, негативные проверки, расшифровка Windows → Android и создание ответа. После сбоя следующего этапа автоматический шаг обратного направления был пропущен. Для проверки Android → Windows скачан архив 16648744954 с SHA-256 `7adb4a511748bb59df188c3007da8bb0e9bbf8ecfa7e9393ec5a201162fd362f`, проверено совпадение .so с каталогом. Пакет `android.bin` с SHA-256 `a351301a3e1770aeb0a0fdbf72440687ff882eeee221fbf88095fbd889576dc5` открыт локальной DLL командой `--packaged` с проверкой ожидаемого plaintext. Лог `reverse6.log`.

`experiments/NativeHpkeInterop/Android/InstalledChecks.cs` вызывается только из тестовых сборок. Windows запущена четырежды через `scripts/native/hpke-windows-installed.py`. Скрипт собирает из git archive отдельную unpackaged Release-копию с отдельным каталогом и префиксом защищённых ключей, подключает проверку в Window.Created. 84 предупреждения, ошибок нет. Проверены открытие окна, загрузка catalog provider, создание и редактирование зашифрованной заметки до запуска сервера, повторное чтение с диска, OwnerBootstrap, защищённые identity и credential, refresh, pairing v2, подтверждение и enrollment второго логического клиента. Журнал перехода записан перед выходом, следующий процесс завершил отзыв и переход 1 → 2. Refresh отозванного устройства отвергнут. Новый writer получил два различных 12-байтовых nonce. Блокировка и повторный вход не оживили старый ключ. Удаление тестовых значений SecureStorage проверено при четвёртом запуске. Отдельный прогон SecureStorage сохранил и после перезапуска сверил SHA-256 сериализованного образца ProtectedRotation с 256 синтетическими конвертами. Это тест размера записи, без отправки образца на сервер. Реальная инвалидизация Windows DPAPI при смене системного профиля не воспроизводилась.

В первом Android-прогоне с рабочим AVD и instrumentation прошёл bootstrap, но следующий процесс завершился с InvalidDataException при enrollment. В [реализации MAUI 10.0.41](https://github.com/dotnet/maui/blob/10.0.41/src/Essentials/src/SecureStorage/SecureStorage.android.cs) обнаружена асинхронная запись через Apply. В `SyncProtectedStorage.WriteAsync` добавлены ожидание через [Commit](https://developer.android.com/reference/android/content/SharedPreferences.Editor#commit()) пустого редактора того же контейнера и повторное чтение. Имя контейнера сверено с установленной сборкой. `DevicePairingPage.cs` и `HttpDeviceAccessSource.cs` используют тот же путь. Нет гарантий сохранности при произвольной аппаратной аварии. При обновлении MAUI повторно проверить имя контейнера и семантику записи.

В [следующем запуске](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49050914053) повторно прочитан профиль после bootstrap. Отказ локализован в Register во время owner proof. Потеря профиля в предыдущем прогоне не доказана. Отдельно прошли проверка обеих библиотек и лицензии в CI Release APK, установка и старт Activity со статусом ok. Процесс оставался жив после пяти секунд. Прогон с instrumentation и обычный Release используют разные идентификаторы.

Детерминированный тест воспроизвёл отказ при отставании клиента на пять секунд. У прежней реализации уже первая проверка срока challenge превышала разрешённые 60 секунд по часам клиента. Теперь `server/sync/device-enrollment.mjs` выдаёт challenge на 55 секунд и bearer на 295 секунд. Пределы E (60 и 300 секунд), проверка срока на сервере и формат подписей сохранены. В точке истечения проверены отказ в регистрации и недействительность bearer. При большей рассинхронизации возможен безопасный отказ. Нужны синхронизированные часы. Локально повторно прошли enrollment, rotation и четыре запуска Windows. Сбой на прежнем AVD не содержит измерения часов, поэтому его единственная причина не установлена.

[Итоговый CI на проверяемом SHA](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49052174888) завершился успешно. Пройдены четыре задания. Режим packaged-only пропустил повторную сборку Windows OpenSSL. Для обмена использована именно DLL из Git.

| Проверка | Фактический результат |
| --- | --- |
| [Windows → Android](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49052174888/job/150883898540) | AVD x86_64 API 36 открыл пакет Windows, прошёл вектор, round trip и негативные проверки. SHA-256 архива Windows peer 16649718934 — `955e4b9cfbbf22adfcc171c10250100a815bb5cc6787e7dcb91aa52ffa996c15` |
| [Android → Windows](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49052174888/job/150886700811) | Поставляемая DLL успешно открыла ответ Android. SHA-256 архива Android 16650526383 — `c38e7ee1cdad07eaeadaddcba25f4190ea4caaafc5c55d2dd01a4b4cc7ce3606` |
| Установленный тестовый пакет Android | В четырёх отдельных процессах пройдены bootstrap, enroll, resume и invalidated. Подтверждены чтение профиля и credentials, pairing v2, refresh, холодное восстановление ротации, отзыв, writer, блокировка и смена сеанса. Образец журнала из 256 конвертов вернулся без изменения хеша |
| Потеря ключа | После удаления единственного нового ключа Keystore тестового пакета следующий процесс не получил прежние identity, enrollment, запись второго участника и writer. Локальная зашифрованная заметка сохранилась и открылась с синтетическим паролем |
| Штатная сборка | В Release APK совпали обе .so и лицензия. Установка и запуск Activity прошли, процесс оставался жив после пяти секунд. Криптографические сценарии выполнены в изолированном Debug-пакете с теми же байтами .so и загрузчиком каталога |

Оба архива итогового CI сохранены в локальном каталоге доказательств как `sp056-android-final.zip` и `sp056-peer-final.zip`. Хеши сверены с метаданными GitHub. Библиотека x86_64 из архива совпала с каталогом. Оба пакета длиной 77 байт дополнительно открыты локальной Windows DLL. Во время enroll часы эмулятора отставали от хоста на 84–130 мс. Это наблюдение относится только к итоговому запуску. Прежние ошибки нельзя однозначно приписать расхождению часов.

Клиенты генерируют разные identity в изолированных записях одного приложения. Для теста реальных обработчиков Node применяется синтетический loopback transport через `server/sync/test-fixtures/enrollment-dotnet-server.mjs` без внешних адресов. Доверенный genesis передаётся до HTTP. Это не испытание двух отдельных пользователей через внешний TLS endpoint. Тесты TLS вынесены отдельно. Обычная синхронизация, scheduler и двусторонний CRUD SP-057 не добавлялись.

### Повторение на Windows и локальная authority

Требуются .NET 10 с MAUI, Node 24, JDK 21 и чистый профиль. В каталоге DynamoDB Local 3.3.2 (ZIP SHA-256 `667cde09f96f4785cede4d107d8066011e5eeceb5dd4566ea8c74c0d378fe919`) на изолированной машине выполнить `java -Djava.library.path=DynamoDBLocal_lib -jar DynamoDBLocal.jar -inMemory -sharedDb -disableTelemetry -port 18756`. Далее из корня проекта в PowerShell выполнить команды ниже. После проверки закрыть только тестовый процесс.

```powershell
$env:SP056_DYNAMODB_LOCAL = 'http://127.0.0.1:18756'
$d = 'SecurePassword.Tests/TestResults/SP056-stage4'
New-Item -ItemType Directory -Force $d | Out-Null
$interop = 'experiments/NativeHpkeInterop'
$vector = "$interop/Vectors/auth-x25519-aes256.json"
$dll = "$pwd/native/hpke/win-x64/libcrypto-3-x64.dll"
$server = "$pwd/server/sync/test-fixtures/enrollment-dotnet-server.mjs"
npm ci --ignore-scripts --prefix server/sync/nonce-authority
node server/sync/nonce-authority/local-integration.mjs
dotnet run --project $interop -c Release -- --packaged "$pwd/native/hpke/win-x64" $vector "$d/windows.bin"
dotnet run --project $interop -c Release -- --enrollment $dll $server
dotnet run --project $interop -c Release -- --rotation $dll $server
.venv-preview/Scripts/python.exe -B scripts/native/hpke-windows-installed.py
```

`RotationInteropCheck.cs` прошёл с реальными клиентскими workflows и локальными таблицами. Проверены потеря ответов после offer, begin, receipt, activate и proof, перезапуск, отзыв, ротация 1 → 2 → 3, замена authority и независимый ключ эпохи 4. Экземпляр с identity и credentials, но без журнала, не активировал ключ и не снял барьер. Это безопасная остановка. Автоматического восстановления утраченного журнала нет. В `server/sync/test/enrollment-production.test.mjs` часы переведены на 30 дней с перезапуском SQLite. Старый receipt отвергнут, замена подтверждённого конверта запрещена, только обновление просроченного неподтверждённого конверта и новый receipt открыли активацию. Недоступный обязательный получатель может блокировать ротацию бессрочно.

DynamoDB Local проверяет конкурентный CAS, клон, неопределённый исход, отказ старому writer, общий бюджет нескольких writer, частичную ротацию и невозможность оживить прежний ключ одной восстановленной SQLite. В local adapter метаданные TableId, ARN и deletion protection синтетические. Локальный журнал при потере подтверждения блокирует выдачу. Гарантия уникальности требует сохранной внешней authority и верного pin. В offline доступно редактирование имеющегося зашифрованного vault. Новое sync-шифрование требует reservation, а готовые байты не дают права обойти актуальные ACL и epoch.

## Регрессия и сервер

| Проверка | Результат и граница |
| --- | --- |
| .NET Release | 335 из 335, пропусков нет, `stage4-release.trx` и повтор `stage4-storage.trx` |
| NuGet | По project.assets.json созданы локальные инвентари CycloneDX с SHA-512. В Android 134 пакета, в Windows 51, в SyncStorage 6. Списки пересекаются. `dotnet package list --project PROJECT --no-restore --include-transitive --vulnerable --format json --source https://api.nuget.org/v3/index.json` не вернул известных уязвимостей для этих трёх сборок |
| Node 24 | 87 из 87 на Windows и Linux, включая тесты месяца отсутствия и отставания часов. |
| Python | 79 успешных на Windows, шесть POSIX пропущены на Windows и пройдены на Linux |
| IntegratedSyncSmoke | Создание и правка, конфликты, tombstone, повтор после перезапуска, отзыв и потерянный ACK прошли |
| NonceReservationSmoke | Аварийный выход после advance, повтор старого счётчика запрещён. Файловый anchor этого smoke сам по себе не подтверждает устойчивость внешней authority |
| Backup | Четыре исходных и две новые проверки `server/sync/backup/test_snapshot.py` прошли. Проверены round trip событий, receipts и cursors, отказ при порче или смешении credentials, права 0600, владелец, порядок file/directory fsync, сбой fsync и выход до публикации без повреждения рабочей БД |
| TLS | LAN и self-hosted прошли на Linux и Windows. Воспроизведены Schannel 0x8009030E и затем 0x80090304. Для синтетических Windows leaf-сертификатов используется P-384 и временный импорт в UserKeySet в `experiments/LoopbackServerCertificate.cs` и двух проектах прототипов. Политики клиента, pin, hostname, доверие и запрет redirect сохранены. [Диагностика Microsoft](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-troubleshooting) |
| PostgreSQL | `server/sync/postgresql/smoke.sql` на одноразовом Linux-кластере через закрытый Unix socket с peer, 10 000 строк и ROLLBACK. Полный Compose отдельно |
| SBOM и audit | `scripts/verify-supply-chain.py` сверил три runtime и лицензии. В `sbom/` CycloneDX для native, 67 admin и 31 nonce npm name/version. На дату проверки оба npm audit дали ноль замечаний. В [бюллетенях OpenSSL 3.5](https://openssl-library.org/news/vulnerabilities-3.5/) не обнаружено опубликованного диапазона, включающего 3.5.10. Это проверка известных записей на указанную дату |

```powershell
dotnet test SecurePassword.Tests/SecurePassword.Tests.csproj -c Release -p:EnableSourceControlManagerQueries=false --logger trx --results-directory $d
node --test server/sync/test/*.test.mjs server/sync/admin-preview/test/security-headers.test.mjs
.venv-preview/Scripts/python.exe -B scripts/check-sync.py --reports "$d/python-repeat"
dotnet build experiments/IntegratedSyncSmoke -c Release
node server/sync/test-fixtures/integrated-dotnet-smoke.mjs experiments/IntegratedSyncSmoke/bin/Release/net10.0/IntegratedSyncSmoke.dll
dotnet run --project experiments/NonceReservationSmoke -c Release
dotnet run --project experiments/LanPairingPrototype -c Release
dotnet run --project experiments/SelfHostedConnectionPrototype -c Release
.venv-preview/Scripts/python.exe -B scripts/verify-supply-chain.py --out "$d/sbom-repeat" --audit
```

Для Linux выполнить `(cd server/sync/backup && python3 -B -m unittest -v test_snapshot.BackupChecks)`. Точный сценарий временного PostgreSQL приведён в `linux_checks` workflow. Локальные логи тестов и SBOM не публикуются, артефакты GitHub Actions хранятся семь дней.

## Незакрытые проверки и действия

1. **Android arm64 и физические устройства.** Локально `adb devices -l` пуст, у AVD `pixel_7_-_api_36_0` код ускорения 6. Драйверы и гипервизор не устанавливались. Требуется отдельное очищенное устройство arm64-v8a с Android API 24+ или доступный arm64 AVD. Включить USB debugging только в тестовом профиле, подключить к тестовой машине, подтвердить её RSA-отпечаток, проверить `adb devices -l`, `adb shell getprop ro.product.cpu.abi` и `adb shell getprop ro.build.version.sdk`. Оставить ровно одно устройство в состоянии device без ранее установленного `com.hillariot.vaultpass.hpkeinterop1205`. Для проверки границ совместимости отдельно нужны API 24 и среда с `adb shell getconf PAGE_SIZE` равным 16384. Тест намеренно теряет ключ только в отдельном пакете. На личном телефоне не запускать. Нужны помощь с тестовым устройством и подтверждение, что профиль изолирован. Передавать личные данные и ключи не требуется.
2. **Платформенная приёмка.** Нужны два отдельных тестовых профиля для физической пары Windows и Android, отдельный одноразовый профиль Windows для проверки потери ключа ОС и восстановления защищённого хранилища. Повторить запуск с `dotnet build` выше и `adb install "$apk"` на чистом устройстве, определить `$activity` по полю launchable-activity из `aapt dump badging`, затем `adb shell am start -W -n "com.hillariot.vaultpass.preview/$activity"`. Для Windows использовать unpackaged тестовую копию. Согласовать синтетический genesis, передать публичный профиль по доверенному каналу, сверить fingerprint до approval. Проверить холодный вход, lock, смену сеанса, обновление прав, отзыв и новый writer. После потери ключа подтвердить отказ без автоматической замены identity. Одновременная работа 256 реальных получателей и восстановление профиля ОС остаются открыты. Файлы сценариев — `InstalledChecks.cs`, `HpkeInstrumentation.cs` и `scripts/native/hpke-*.py`.
3. **Полный Compose.** Отдельный smoke PostgreSQL прошёл. В локальной среде нет Docker Compose и подготовленного pilot checkout. Для полного прогона нужен изолированный Linux Docker host с доступным `cc17ca03511aba65536337550d3240732437f633` и проверенными digest образов `SP_TEST_NODE_IMAGE` и `SP_TEST_CADDY_IMAGE`. Воспроизвести шаги `compose-preview` из `.github/workflows/securepassword-preview.yml` на отдельном стенде, включая `python3 preflight.py internet`, `docker compose --project-name sp-preview -f compose.yaml -f compose.internet.yaml --profile internet config --quiet`, запуск и проверку health. Результат Compose не заявляется. Приложения и образы не публиковались.
4. **AWS.** Пользователь отложил стенд. [Сохранённый план](documents/sync/SP-056-aws-acceptance-plan.md) описывает отдельное решение о тестовом аккаунте, egress IP, ресурсах и лимитах. Без него никаких облачных команд. Не проверены реальные TableId, IAM, изоляция сети, durability, deletion protection, fencing прежней таблицы и backup/restore. Это не единственный блокер.
5. **SP-012.** Назначить независимого рецензента для [проверки](documents/sync/SP-056-independent-review.md) указанного SHA, артефактов и остаточных рисков. Собственная проверка не заменяет заключения рецензента.

### Воспроизведение обмена на arm64

На Windows сформировать `windows.bin` командой `--packaged` выше. На тестовой Linux-машине нужны .NET 10 и maui-android, Android SDK 36 с aapt, adb, Node 24, Python 3 и запущенный DynamoDB Local. Передать только тестовый пакет `windows.bin`. Подготовить `ANDROID_HOME`, PATH и выполнять из корня репозитория.

```bash
set -euo pipefail
rid=android-arm64
lib="$PWD/native/hpke/$rid/libsecurepassword_hpke.so"
npm ci --ignore-scripts --prefix server/sync/nonce-authority
dotnet build SecurePassword/SecurePassword/SecurePassword.csproj -c Debug -f net10.0-android \
  -p:TargetFrameworks=net10.0-android -p:RuntimeIdentifier="$rid" \
  -p:ApplicationId=com.hillariot.vaultpass.hpkeinterop1205 \
  -p:CustomAfterMicrosoftCommonTargets="$PWD/experiments/NativeHpkeInterop/Android/InjectHpke.targets" \
  -p:HpkeProbeLibrary="$lib" -p:AndroidPackageFormats=apk -p:RunAOTCompilation=false \
  -p:EmbedAssembliesIntoApk=true -p:AndroidUseApkSigner=true
apk="SecurePassword/SecurePassword/bin/Debug/net10.0-android/$rid/com.hillariot.vaultpass.hpkeinterop1205-Signed.apk"
bash scripts/native/hpke-device.sh "$apk" "$lib" windows.bin android.bin
SP056_DYNAMODB_LOCAL=http://127.0.0.1:18756 python3 -B scripts/native/hpke-installed.py
```

Вернуть только `android.bin` на Windows в `$d`. Проверить его командой `dotnet run --project $interop -c Release -- --packaged "$pwd/native/hpke/win-x64" $vector "$d/verified.bin" "$d/android.bin"`. Зафиксировать SHA, ABI, версию ОС, результаты обеих сторон и название этапа при любом отказе. Не включать в отчёт vault, содержимое SecureStorage, токены или секретные журналы.

## Границы доказательств · дополнение этапа 5

[Исторический packaged-only CI](https://github.com/ARCHBOTIK/operatsyonnie-systemi/actions/runs/49052174888) относится к 560c6bd. В нём пропущены весь job windows с пересборкой OpenSSL и локальными проверками DynamoDB, а также шаг пересборки Android ELF. Использование поставленных библиотек проверялось отдельно. Android x86_64 API 36 выполнял HPKE и сценарии процессов через Debug instrumentation. Штатный Release проверяли по содержимому APK, установке, запуску Activity и наличию процесса через пять секунд. Работа всей цепочки после trimming остаётся открытой.

MAUI SecureStorage на Android применяет Apply. Последующий пустой Commit ждёт предыдущие записи, а повторное чтение может вернуть данные из памяти процесса. Даже успешные результаты обоих действий не подтверждают запись предыдущего значения при дисковой ошибке. Проверки холодного старта и сбоя диска различаются. См. [Android Editor](https://developer.android.com/reference/android/content/SharedPreferences.Editor#commit()) и [реализацию MAUI](https://github.com/dotnet/maui/blob/10.0.41/src/Essentials/src/SecureStorage/SecureStorage.android.cs). Дополнение не устраняет платформенный риск.

Результаты исправлений и контрольной пересборки с SOURCE_DATE_EPOCH приведены в [отчёте этапа 5](SP-056-remediation-report.md).
