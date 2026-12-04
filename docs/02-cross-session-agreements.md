# Договорённости с соседними проектами (04.12.2026)

Свод того, что согласовано с сессиями rdcli, rdpanel и rdweb. Полные тексты лежат в общей папке
заметок сессий: `rdcli-library-api-draft.md`, `rdpanel-fleet-design.md`, `rdweb-for-rdmcp.md`.
Пока ничего из этого не запушено.

## rdcli → библиотека `github.com/bropines/rdcli/pkg/...`

Локальный коммит `4f44988`. Переиспользуемые пакеты переехали в `pkg/`: peer, rendezvous, wire,
crypto, pb, files, forward, api, config, term и **testpeer**. testpeer — фейковые hbbs, hbbr и
устройство; его берём для тестов RdMCP.

**Что RdMCP берёт из rdcli:**
- `config.Store` — общий кэш конфига, `Update` под файловой блокировкой.
- `api.PeerCache` — адресная книга с TTL, singleflight и выдачей устаревшей копии при ошибке.
- `rendezvous.QueryOnline(ctx, srv, ids, timeout)` — онлайн батчами до 5000 ID.
- `rdclient.Client` с методами `Resolve`, `Dial`, `Terminals`, `Files`, `Online`:
  - `SecretSource` — интерфейс, плюс необязательный `Rejected(t, s)`, через который RdMCP
    сбрасывает кэш пароля;
  - `Classify(err) Status`;
  - `rdclient.NewTarget(id, profile)` — запросили конструктор цели без конфига rdcli.
- `pkg/caps`: возможности устройства по фактам из PeerInfo, у каждого unsupported есть причина.
  Также запросили поле `Unattended`.
- `pkg/selector`: синтаксис из черновика rdcli. Ключи RdMCP `fact:`, `strategy:`, `owner:`
  подключаются через `Options.Keys`.

**Что ещё запросили:**
- статусы `declined` и `unsupported` в `Classify`;
- автовыбор Windows-сеанса (`selected_sid`);
- честная реакция на отмену ctx;
- позже — перенос `ScreenshotRequest`.

**CLI на несколько машин (этап B):** `-t SELECTOR`, `-T FILE`, `--parallel`, `--json` и т.д.

## rdpanel

**Раскатка на 50–500 ПК: профили подключения (enrollment profiles).**
- Админ выдаёт ключ профиля, его можно отозвать, у него есть срок и счётчик использований.
- `install.ps1`/`install.sh` с `?profile=` локально генерируют случайный постоянный пароль и
  отправляют `POST /api/enroll`.
- Панель назначает группу, стратегию и владельца и пишет уникальный пароль машины в shared
  книгу.
- Для Android вместо этого: QR с профилем и `unattended: false`, если постоянного пароля нет.

**Права агента.** Отдельной сущности «уровни» на сервере нет. Агент — отдельный пользователь
**без роли админа**: на админа ACL не действует. Его права задаются ACL и control roles по
группам устройств. Соответствие возможностей роли уровням RdMCP:

| возможность роли | уровень RdMCP |
|---|---|
| terminal | exec, facts |
| file_transfer | чтение и запись файлов |
| tunnel | forward |
| restart | dangerous |

Точное деление внутри (runbook или свободная команда, чтение или запись) делает локальная
политика RdMCP: сервер E2E-канал не видит.

**Новые эндпоинты (в работе у rdpanel, по порядку):**
1. `preset-strategy-name` и `--assign strategy_name`.
2. `GET /api/v1/admin/auth/me/access` — инвентарь агента и его эффективные права. Обычный
   конверт `{items, total, page, page_size}`. Скоуп токена `connect` и
   `POST /auth/client-token` — короткоживущий клиентский JWT без пароля пользователя.
3. `RDPANEL_HBBS_AUTHZ_FAIL_CLOSED`.
4. Профили подключения.
5. Этап 4: `POST /approvals` (агент создаёт запрос, одобряет человек, но не автор запроса),
   `consume` с проверкой args_sha256 и targets_sha256; приём аудита
   `POST /audit/external`.

**Что это значит для RdMCP:**
- провайдер rdpanel переходит на `me/access`, когда эндпоинт появится. Сейчас он читает
  admin `/devices`, поэтому временно требует агента-админа;
- `pkg/policy.Remote` строится из `capabilities` в ответе `me/access`;
- RustDesk Pro серверного слоя не даёт, там решает только локальная политика.
- **Просмотр экрана (04.12.2026).** `me/access` считается для обычной remote-сессии, и роль
  запретить её не может: `connTypeDenied` режет только файлы, tcp_tunneling и терминал. Поэтому
  уровень `screen` даётся на любое устройство из списка. Если в ролях появится переключатель
  remote desktop, панель сначала добавит в capabilities флаг `remote_view`; при
  `remote_view: false` RdMCP уже сейчас снимает `screen`.

## rdweb

- **Матрица по ОС.** iOS управляемым не бывает. На Android терминала нет. Решаем по
  `features`, `platform_additions` и ошибкам входа, а не по версии.
- **Скриншот** — `ScreenshotRequest`/`ScreenshotResponse`: устройство само присылает PNG,
  декодер видео не нужен. Сначала сообщения появятся в proto rdweb, потом rdcli перенесёт их
  к себе. Это этап 5.
- **Вежливый режим** — параметр `polite: none|notify|ask|idle-only`:
  - chat_message работает и из terminal-соединения;
  - Request approval поддерживается с 1.5.3;
  - простой проверяется командами `quser`, `loginctl` и `ioreg`.
