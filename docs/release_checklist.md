# Предрелизный чек-лист wg-turn

Живой шаблон для каждого релиза (канон — `docs/release_checklist.md` в
ветке wgturn/mrtt-port; копия на стенде srv0 обновляется при релизе).
Чек-листы конкретных релизов хранятся рядом с артефактами релиза.

Правило: **ничего из «push/тег/рассылка» не делается без явной команды
оператора.** Статусы гейтов фиксируются в отчёте релиза.

## 0. Входные условия

- [ ] Все задачи релиза закрыты и приняты оператором.
- [ ] **README актуализирован под релиз** — гейт: фичи/версия/ограничения
      README соответствуют CHANGELOG этого релиза; версия/ссылка на Releases
      указывают на новый тег; скриншоты (если есть) не устарели. README
      правится отдельным docs-коммитом ДО тега.
- [ ] CHANGELOG: секция `[x.y.z] - <дата>` заполнена (перенос из Unreleased).

## 1. Гейты сборки (повторить на финальном коммите)

- [ ] `git log` на wgturn/mrtt-port: ожидаемая цепочка коммитов, дерево чистое.
- [ ] Go: `go vet` + `go test` (vkauth, риг dispatch/liveness/transport) —
      счётчики в CHANGELOG сходятся.
- [ ] JVM: `./gradlew -PbuildTarget=ui :ui:testReleaseUnitTest` — зелёные.
- [ ] `./gradlew --no-daemon -PbuildTarget=ui assembleRelease` — BUILD
      SUCCESSFUL.
- [ ] versionCode/Name = финальные (aapt2); **guard монотонности versionCode
      (>1930) не роняет сборку**.
- [ ] Строки в libwg-go.so (wgTurnSetVkLogin / onVkLoginRequired /
      requestVkLogin / wgTurnSetLowPower) присутствуют (R8 keep).

## 2. Подпись

- [ ] `/root/keystores/wg-turn-release.jks` есть; fallback на debug-подпись
      НЕ сработал.
- [ ] `apksigner verify --print-certs`: SHA-256 сертификата = цепочке 1.8.x+
      (upgrade без сноса; для миграции с ≤1.7.0 — путь через uninstall +
      экспорт/импорт конфига, см. README «Известные ограничения»).

## 3. Push и тег (только по команде оператора)

- [ ] `git push origin wgturn/mrtt-port` (не main!); ревью оператором.
- [ ] Мерж в main — решение оператора.
- [ ] Тег `vX.Y.Z` на финальном коммите.
- [ ] Release page: ноты из CHANGELOG; APK-ассет + контрольная сумма.

## 4. После публикации

- [ ] README: ссылка на новый тег/версию актуальна (пост-чек п.0).
- [ ] Копия чек-листа + артефакты: стенд srv0 и шара.
- [ ] Мониторинг 24–48 ч: подключения, медиана скорости, повторные входы.
