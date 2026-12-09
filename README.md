# wg-turn

**wg-turn** — Android-клиент туннеля WireGuard поверх TURN: весь трафик
туннеля инкапсулируется в DTLS/TURN-потоки инфраструктуры VK Calls с
AEAD-обфускацией под RTP-трафик (SRTP-mimicry wrap). Форк клиента
[WireGuard Android](https://git.zx2c4.com/wireguard-android), package
`com.wgturn.android`.

> **Проект создан в учебных и исследовательских целях.** Использование
> инфраструктуры VK Calls (TURN-серверов) без разрешения правообладателя
> может нарушать условия сервиса VK. Авторы не отвечают за последствия
> нецелевого использования. См. [раздел об ограничениях](#известные-ограничения).

Текущий релиз: **[1.9.3](https://github.com/NikKuz99/wireguard-turn-android/releases/tag/v1.9.3)**
(versionCode 1930, 2026-12-08). Все релизы — на странице
[Releases](https://github.com/NikKuz99/wireguard-turn-android/releases)
(сборки универсальные: armeabi-v7a / arm64-v8a / x86 / x86_64, подписаны
release-ключом `CN=wg-turn`, minSdk 24 / targetSdk 36).

## Что умеет 1.9.x

### Авторизация VK (с 1.9.2)

VK закрыл анонимный вход в звонки (терминальная ошибка VK API **9005**),
поэтому клиент умеет входить в VK и получать TURN-креды авторизованной
цепочкой (как MRTT v1.4):

- **Вход через VK ID WebView** — обычный системный WebView на странице VK ID:
  без перехвата трафика, без SSL-обхода, без инъекций JS. Подтверждение входа —
  появление сессионной cookie `remixsid`; сессия хранится только в приватном
  каталоге приложения (0600) и переживает перезапуск.
- Авторизованная цепочка: `web_token → calls.getSettings →
  messages.getCallToken → auth.anonymLogin → calls.start →
  vchat.joinConversationByLink`.
- `web_token` кэшируется на 12 часов, перевыпускается при VK API error 5.
  Вход дольше 280 с не теряет сессию: cookie сохраняется сразу при входе.
- **Звонок создаётся автоматически**: после входа в VK клиент сам создаёт
  звонок VK Calls и получает TURN-креды — никаких ссылок на звонок от
  пользователя не требуется. Единственный ручной шаг — вход в VK (один
  раз, дальше сессия сохраняется); при терминальной ошибке 9005 клиент
  показывает экран входа.

### Техники доставки MRTT в транспорте (с 1.9.2)

- **Адаптивная чанковая раздача по стримам** — вместо чистого round-robin:
  чанки 32/16/8/4/1 пакетов по размеру; пауза >100 мс или удержание чанка
  >500 мс — новый чанк на следующем стриме.
- **Приоритетный канал** — мелкие пакеты (≤160 Б: ACK/keepalive) идут в обход
  объёмным чанкам, чтобы не застревать за ними на медленном релее.
- **Keepalive + Doze-liveness** — keepalive стримов 5 с (20 с при выключенном
  экране); провал монотонных часов (сон/заморозка) — немедленный keepalive на
  все стримы. Кадры 1–16 Б полезной нагрузки (в wrap-режиме на проводе ~41–56 Б
  — мелкий OPUS-кадр) держат NAT и TURN-разрешения живыми и выглядят как
  активный звонок.
- **TURN-over-TCP фолбэк** — после 3 транспортных сбоев подряд (dial /
  allocate / DTLS-хендшейк) на UDP стрим переходит на TURN-over-TCP
  (однонаправленно; ручной выбор TCP в настройках не переключается обратно).

### Остальное

- **SRTP-mimicry wrap (AEAD)**: обфускация DTLS-пакетов под RTP-трафик
  (RFC 3550) с AEAD ChaCha20-Poly1305 — обходит контент-фильтр VK TURN,
  троттлящий не-RTP UDP.
- **Экран прогресса подключения** (с 1.9.0): стадии — поиск сервера, вход в
  VK, капча, релеи, DTLS, туннель; три оформления (Шаги / Радар / Терминал),
  ошибки человеческим языком.
- **Многопоточная балансировка**: параллельные DTLS-потоки, MTU 1280,
  рестарт при смене сети с debounce.
- **Исключения приложений** (split-tunneling) — переживают сохранение
  конфига без обрыва туннеля (фикс 1.9.3), сессия VK и wrapKey целы.
- **QR-импорт туннелей** `.conf` с аннотациями `#@wgt:`.

## Серверная часть

Для работы клиента нужен сервер `vk-turn-proxy-server`. Рекомендуется форк
[NikKuz99/vk-turn-proxy](https://github.com/NikKuz99/vk-turn-proxy)
(ветка `fix/captcha-tls-auto-solver`): HARICA TLS Root CA, доменные имена в
`-connect`, Playwright-солвер капчи (опционально), флаги `-wrap` и `-wrap-key`.

Пошаговый гайд — [info/CONFIG_GENERATION_GUIDE.md](info/CONFIG_GENERATION_GUIDE.md).

## Сборка

```bash
# Требуется: Go 1.25+, Android NDK 27+, JDK 17
git clone --recurse-submodules https://github.com/NikKuz99/wireguard-turn-android
cd wireguard-turn-android
./gradlew -PbuildTarget=ui :ui:assembleRelease
```

- APK: `ui/build/outputs/apk/release/`, 4 ABI (armeabi-v7a / arm64-v8a /
  x86 / x86_64).
- **Подпись**: сборка ищет `/root/keystores/wg-turn-release.jks`; при его
  отсутствии откатывается на debug-подпись (для локальной разработки это
  нормально, для релиза — нет; проверяйте `apksigner verify --print-certs`).
- **Guard versionCode**: сборка падает, если `wireguardVersionCode` ≤ 1930 —
  защита от downgrade-релизов (инцидент TZ98; см. CHANGELOG).

## Настройка туннеля

Параметры TURN задаются в `.conf` аннотациями `#@wgt:` в секции `[Peer]`
(полная таблица полей — [info/config_example.conf](info/config_example.conf)):

```ini
[Interface]
Address = 10.99.0.3/32
PrivateKey = <приватный ключ клиента>
MTU = 1280
DNS = 1.1.1.1, 8.8.8.8

[Peer]
PublicKey = <публичный ключ сервера>
AllowedIPs = 0.0.0.0/0
Endpoint = <ip-сервера>:51830
PersistentKeepalive = 25

#@wgt:EnableTURN = true
#@wgt:IPPort = <ip-сервера>:56001
#@wgt:PeerType = proxy_v1
#@wgt:StreamNum = 4
#@wgt:WrapKey = <64 hex символа>  # 32-байтный ключ AEAD wrap (пусто = wrap отключен)
```

Режимы PeerType: **proxy_v1** (DTLS-хендшейк, рекомендуется) и **wireguard**
(прямой UDP relay, без обфускации). Proxy v2 скрыт из UI (несовместим с
эталонным сервером; конфиги с `proxy_v2` нормализуются в `proxy_v1`) —
детали: [info/ANALYSIS_v1_vs_v2.md](info/ANALYSIS_v1_vs_v2.md).

## Известные ограничения

- **Обновление с ≤1.7.0 требует переустановки.** Исторические релизы ≤1.7.0
  были подписаны debug-ключом, релизный ключ `CN=wg-turn` используется только
  с 1.9.0 — поверх них обновление падает с
  `INSTALL_FAILED_UPDATE_INCOMPATIBLE` (разные подписи). **Миграционный путь**:
  экспортировать конфиг (редактор → экспорт `.zip`), удалить старое
  приложение, установить 1.9.x, импортировать конфиг. В релиз-нотах 1.9.4
  это будет названо явно.
- Сессия VK привязана к одному устройству; повторный вход на другом —
  заново через VK ID WebView (перенос кредов между устройствами пока не
  реализован; см. план TZ99-QR в ROADMAP).
- Требуется сервер `vk-turn-proxy-server`; без wrap-ключа туннель работает,
  но без обфускации под RTP.

## Документация

- [CHANGELOG.md](CHANGELOG.md) — история изменений (Keep a Changelog).
- [info/CONFIG_GENERATION_GUIDE.md](info/CONFIG_GENERATION_GUIDE.md) — гайд
  по генерации `.conf` от WireGuard-сервера до QR-кода.
- [info/ANALYSIS_v1_vs_v2.md](info/ANALYSIS_v1_vs_v2.md) — почему proxy_v2
  скрыт.
- [info/TURN_INTEGRATION_DETAILS.md](info/TURN_INTEGRATION_DETAILS.md) —
  детали интеграции TURN для разработчиков.
- [docs/release_checklist.md](docs/release_checklist.md) — предрелизный
  чек-лист (шаблон; обязательный гейт актуализации README).

## Благодарности

1. [Official WireGuard Android](https://git.zx2c4.com/wireguard-android) —
   основное VPN-приложение и UI.
2. [cacggghp/vk-turn-proxy](https://github.com/cacggghp/vk-turn-proxy) —
   автор оригинальной идеи.
3. [kiper292/wireguard-turn-android](https://github.com/kiper292/wireguard-turn-android) —
   базовый форк с интеграцией TURN.

При обнаружении технических ошибок, связанных с интеграцией TURN или wrap,
создавайте Issue в этом репозитории.
