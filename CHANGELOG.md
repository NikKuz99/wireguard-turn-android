# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.9.5] - 2026-12-10

### Исправлено

- Исправлен QR-перенос входа между устройствами: QR-код теперь совместим
  с любыми сканерами (раньше камера могла прочитать его неправильно, и
  перенос не работал). Старые QR, созданные в версии 1.9.4, по-прежнему
  читаются.
- Из настроек туннеля убран устаревший пункт «ссылка на звонок»: поле
  больше не используется. Существующие конфиги по-прежнему поддерживаются
  и открываются без ошибок.

## [1.9.4] - 2026-12-09

### Добавлено

- QR-перенос входа VK между устройствами (задача TZ99-QR): экспорт входа
  по QR-коду с шифрованием паролем (AES-256-GCM), импорт сканом или
  файлом; устраняет повторные входы VK при смене устройства
  (вход выполняется один раз, без повторного обращения к экрану входа VK).
- Защита от повторения инцидента обновлений (задача TZ98): обновление
  поверх версий ≤1.7.0 падало с INSTALL_FAILED_UPDATE_INCOMPATIBLE —
  те релизы были подписаны debug-ключом, а с 1.9.0 используется релизный
  (CN=wg-turn). Теперь в сборке стоит guard монотонности versionCode
  (> 1930), а в документе обновления описан миграционный путь: старые
  установки ставят 1.9.4 только после uninstall (данные конфига
  экспортируются в .zip через редактор и импортируются обратно).

### Исправлено

- Краш при открытии настроек на устройствах с коротким идентификатором
  ANDROID_ID (встречается на тест-стендах): идентификатор используется
  как метка устройства при QR-переносе и теперь дополняется до
  стандартной длины вместо падения.

## [1.9.3] - 2026-12-08

### Исправлено

- Сохранение конфига из редактора больше не теряет ключ SRTP-wrap
  (задача TZ97, найдено по репорту оператора): изменение исключений
  приложений (или любое сохранение в редакторе) ломало туннель навсегда.
  Причина: TurnSettingsStore не хранил wrapKey/endpointIp, а сериализация
  редактора не переносила аннотации #@wgt: из пира — после первого же
  сейва WrapKey исчезал из конфига, и TURN-клиент молча подменял его
  умолчальным ключом, с которым AEAD-wrap ломал DTLS-хендшейк (ошибка
  "no TURN stream became ready"). Теперь: wrapKey хранится в store и
  переживает любые сейвы; недостающие поля добираются из аннотаций .conf
  при загрузке (самовосстановление уже сломанных конфигов); тихая подмена
  ключа убрана. Юнит-тесты roundtrip-сериализации (3) + 5 прежних —
  зелёные; живой стенд: исключение и снятие исключения при поднятом
  туннеле переживаются без обрыва, сессия VK и wrapKey целы после
  рестарта приложения.

- Планировщик keepalive переработан (задача TZ93.7, GPL-фикс): в 1.9.2
  в turn_liveness.go использовались производные от GPL-кода MRTT
  (go_client/liveness.go) структуры и комментарии планировщика, что
  не соответствовали заявлению «GPL-код MRTT не копировался» ниже в
  этом файле. В 1.9.3 планировщик написан заново под тем же поведением:
  собственные имена и структура выражений (pingScheduler/pingTick,
  tickPeriod/pingIdle/pingIdleDim/wakeGap), свои комментарии; числа
  (1 с тик, 5 с / 20 с интервалы, порог 5 с) — факты протокола и
  сохранены. Поведение и тесты (7 liveness) — без изменений.

- Счётчики тестов релиза: vkauth 17, риг Go (dispatch/liveness/
  transport) 19, JVM 8 (5 сессия-синк + 3 roundtrip-сериализации
  настроек); go vet чист. Живой стенд 1.9.3: исключение приложения
  и снятие исключения при поднятом туннеле — 0% потерь (RTT 83/82
  мс), сессия VK сохраняется при install -r, wrapKey в конфиге
  после обоих сейвов, 4 DTLS-стрима SUCCESS.

## [1.9.2] - 2026-12-08

### Добавлено

- Вход в VK и авторизованная выдача TURN-кредов (задача TZ93.1). VK закрыл
  анонимный вход в звонки (VK API 9005), поэтому клиент с входом в VK сам
  создаёт звонок (calls.start, без peer_id — как MRTT v1.4) и получает креды
  авторизованной цепочкой: web_token → calls.getSettings →
  messages.getCallToken → auth.anonymLogin (client_version внутри
  session_data) → calls.start → vchat.joinConversationByLink. Схема — канон
  исследования (задачи 98d/99/92.2, Доп.78); реализация собственная — новый
  пакет vkauth без cgo, 17 юнит-тестов
  гоняются на любом хосте.
- Экран входа — обычный WebView (VK ID): без перехвата трафика, без
  SSL-обхода и без инъекций JS; вход подтверждается появлением сессионной
  cookie remixsid. Открывается автоматически при подключении, если сессии
  нет или она истекла; сессия хранится только в приватном каталоге
  приложения (0600) и переживает перезапуск. web_token кэшируется на 12
  часов и перевыпускается автоматически при VK API error 5.

  Вход дольше дедлайна ожидания (280 с) не теряет сессию: cookie
  сохраняется приложением сразу при подтверждении входа, и следующее
  подключение идёт без повторного входа.
- Анонимная цепочка по ссылке из конфига остаётся фолбэком (терминальная
  ошибка 9005 — как в задаче 98d).

- Техники MRTT в транспорте (задача TZ93.3, реализация своя по мотивам
  исследования MRTT; планировщик keepalive в 1.9.2 содержал производные от
  GPL-кода MRTT структуры — переработан в 1.9.3, см. TZ93.7 выше):
  - адаптивная чанковая раздача пакетов по стримам вместо чистого round-robin
    (32/16/8/4/1 пакетов на чанк по размеру; пауза >100 мс или удержание
    чанка >500 мс — новый чанк на следующем стриме; мелкие пакеты ≤160 Б —
    через приоритетный канал стрима, чтобы ACK/keepalive не застревали за
    объёмными чанками на медленном релее);
  - keepalive стримов при простое туннеля (5 с, при выключенном экране —
    20 с) + Doze-liveness: провал монотонных часов (заморозка/сон) —
    немедленный keepalive на все стримы; кадры 1–16 Б полезной нагрузки
    (в wrap-режиме на проводе ~41–56 Б — мелкий OPUS-кадр) держат NAT
    и TURN-разрешения живыми и выглядят как активный звонок;
  - TURN-over-TCP фолбэк: 3 транспортных сбоя подряд (dial / allocate /
    DTLS-хендшейк) на UDP — стрим переходит на TURN-over-TCP
    (однонаправленно: ручной выбор TCP в настройках не переключается
    обратно).
- Отступления от письма TZ93.3 (обоснование): закрепление отдельных
  UDP-потоков (flow-pinning, как в rawtun-режиме MRTT) неприменимо в нашем
  WG-режиме — весь трафик туннеля один зашифрованный UDP-поток WireGuard,
  внутрь диспетчер не заглядывает; obfs.go из MRTT не копировался — это
  другой wire-формат обфускации, требующий серверной поддержки, а наш
  wrap.go уже реализует ту же MIT-линию (RTP-заголовок + ChaCha20-Poly1305).

## [1.9.0] - 2026-12-01

### Добавлено

- Экран прогресса подключения: при включении туннеля видно, на каком этапе он
  находится — поиск сервера, вход в VK, проверка капчи, соединение с релеем,
  защищённый канал (DTLS), запуск туннеля. Ошибки описаны человеческим языком.
- Три варианта оформления экрана прогресса: «Шаги» (список стадий),
  «Радар» (пульсирующие кольца с дугой прогресса) и «Терминал» (живой журнал
  в моноширинном стиле). Переключение — чипами внизу экрана или долгим
  нажатием на логотип; выбор запоминается. В debug-сборке двойное нажатие на
  логотип запускает демонстрацию всех стадий без реальной сети.

### Исправлено

- Туннель теперь стартует в мобильных сетях, где оператор выборочно фильтрует
  исходящие соединения к части IP-адресов VK/mail.ru: раньше клиент выбирал
  один адрес и при таймауте терял всю попытку (капча не проходила, туннель
  не поднимался). Теперь адреса пробуются по очереди, метрики доступности
  сходятся, мёртвый адрес быстро выводится из ротации.

## [1.8.1] - 2026-11-12

### Исправлено

- После сбоя при запуске из-за проблем с сетью туннель снова включается без
  перезапуска приложения. Раньше, если DNS был недоступен (частая ситуация на
  слабой мобильной сети), все последующие попытки заканчивались той же
  ошибкой, пока приложение не перезапустить: внутренний флаг «DNS не работает»
  оставался в этом состоянии навсегда. Теперь DNS перепробуется автоматически —
  сразу, если для сервера нет известного адреса, или через 30 секунд после
  последнего отказа.
- Если DNS не отвечает, а кэш адреса пуст, туннель стартует по адресу,
  который приходит вместе с конфигурацией (строка `#@wgt:EndpointIP` в
  выданном конфиге). Адрес хранится только у клиента, в коде приложения
  никаких адресов серверов нет. Конфигурация без этой строки работает как
  раньше — через обычный поиск по DNS.
- Запуск туннеля больше не зависает на «Соединение…», если соединение
  установить не получается. Раньше при мёртвой сети или отвергнутых
  креденциалах попытка запуска длилась бесконечно: внутренние процессы
  повторялись без конца, а интерфейс оставался в состоянии подключения, и
  повторное включение вставало в очередь. Теперь запуск прекращается с
  ошибкой, как только каждая из попыток соединения провалилась первый раз
  (или после жёсткого лимита в 60 секунд), и приложение повторяет запуск
  само, как только сеть возвращается. Служебные ресурсы раннего выхода
  тоже освобождаются сразу, а не доживают до следующего запуска.

## [1.8.0] - 2026-10-09

### Fixed

- TURN startup errors now name the cause (DNS/network, busy local port,
  DTLS certificate) instead of a bare "error -1", with matching Go/Kotlin
  error codes (-11..-14).
- Initial TURN start retries with a network gate instead of failing
  instantly when connectivity is down (2026-10-09 incident class).
- Redundant TURN proxy restart when tunnel restore raced a manual toggle.

## [1.7.0] - 2026-10-04

### Fixed

- **BUG-016**: TURN allocation socket was not protected by the VPN service — on
  Android 16 the system blocked it with EPERM, the transport lived ~30 seconds
  and died ("connected but no internet"). All transport sockets are now created
  through a single protected dial point, the protection result is checked
  (`wgProtectSocket` failures no longer pass silently), and an early failure
  retries with backoff until the tunnel is fully established.
- **BUG-017**: after three failed restarts the handshake watchdog left the
  tunnel UP with a dead TURN proxy, silently blackholing all device traffic
  behind a live VPN icon. Give-up now performs a full teardown (tunnel DOWN)
  so the failure is visible and a simple toggle restores the connection.

## [1.6.0] - 2026-10-02

### Changed

- Captcha architecture: tokenizer-based powInput extraction. A custom JS lexer
  (`jstoken`) plus structural classification of the IIFE call arguments
  (ladder L1a marker → L1b structural fingerprint → L1c whole-HTML pseudo-JS →
  L1d HTML-unescape retry) replaces the regex-first approach. Legacy regex
  patterns are kept as a safety net. Immune to VK obfuscation changes:
  single/double quotes, template literals, hex numbers, argument reordering,
  renamed markers, bare IIFE.

### Added

- 8 behavioral fixtures + negative tests for the extraction ladder
  (false-positive guard on settings pages).

## [1.5.3] - 2026-09-25

### Fixed

- BUG-013: VK changed the BFF obfuscation quotes (double → single) in powInput —
  added the 11th regex pattern (superseded architecturally in 1.6.0).

## [1.5.2] - 2026-09-11

### Fixed

- BUG-012: stdlib captcha client was unusable on Android — custom dialer
  (vkHosts cascading DNS + `protect()` for sockets) and bundled CA certificates.

## [1.5.1] - 2026-09-10

### Fixed

- BUG-011: VK captcha API overhaul — settings from initSession, stdlib HTTP for
  captcha calls, dynamic debug_info, adFp, telemetry PoW.

## [1.8.0] - 2026-10-09

### Added

- Diagnostics screen (Task 25): 10 channel-check stages — device network, DNS,
  VK session, TURN relay, DTLS, WireGuard, tunnel, internet through the tunnel,
  latency, re-handshake — each with timing and PASS/WARN/FAIL/SKIP status.
  Passive mode while connected (no disruption), full mode otherwise. One-button
  report sharing as text or JSON.
- Socket-protection error counters (BUG-016) in the diagnostics report:
  eperm_classified_total, protect_fail_total.

### Changed

- EPERM classification in the TURN client now recognizes the string form of
  errors from network libraries.
