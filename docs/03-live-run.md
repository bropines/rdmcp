# Живой прогон RdMCP

Что нужно сделать один раз, чтобы агент в Claude Code увидел парк и выполнил первые действия.
На всё уходит минут 15.

## 1. Учётка агента в RD Panel

Агент ходит в панель отдельным пользователем, **не админом**: правила подключения панели на
админов не действуют, и второй слой политики тогда выключен.

1. Создай пользователя, например `rdmcp-agent`, без роли admin.
2. Дай ему доступ правилом к тестовой группе машин (одной-двум машинам). В роли включи
   `terminal`: без этого `fleet_exec` и `facts_collect` панель не разрешит. Просмотр экрана
   разрешён для любой машины из правила.
3. Положи тестовые машины в **общую** адресную книгу, которую видит `rdmcp-agent`, и сохрани в
   ней постоянные пароли этих машин. Без пароля машина ответит `approval_required`: агент не
   ждёт, пока человек нажмёт «Принять».
4. Выпусти этому пользователю API-токен со scope **connect** (read не подходит: из него нельзя
   получить клиентский токен для входа на машины).
5. Сохрани токен в файл, например `%APPDATA%\rdmcp\panel.token`. Токен не попадает ни в конфиг,
   ни в репозиторий.

## 2. Профиль сервера RustDesk для rdcli

rdmcp берёт адрес сервера и ключ из конфига rdcli. Если RustDesk на этой машине уже настроен на
твой сервер:

```powershell
rdcli server import
```

Иначе: `rdcli server add home --id-server <hbbs> --key <ключ id_ed25519.pub> --api <адрес панели>`.

## 3. Конфиг rdmcp

Скопируй [rdmcp.example.yaml](rdmcp.example.yaml) в `%APPDATA%\rdmcp\rdmcp.yaml` и поправь:

- `inventory.rdpanel.url` — адрес панели, `token_file` — путь к файлу токена из шага 1;
- `policy.rules` — на первый раз хватит одного правила на тестовую группу:

```yaml
policy:
  max_targets_without_approval: 5
  rules:
    - targets: 'group:"Тест"'
      allow: [exec, screen]
    - targets: all
      allow: ["runbook:facts"]
```

## 4. Сборка и проверка

```powershell
go build -o F:\bropi\programs\rdmcp\rdmcp.exe ./cmd/rdmcp
F:\bropi\programs\rdmcp\rdmcp.exe check
```

`check` печатает число машин, учётку панели (`role` не должна быть admin, scope должен быть
connect), режим `access`, профиль сервера с пометкой «panel client token (minted ok)» и
правила политики. Код выхода 1 и строки `WARNING` показывают, что не так.

## 5. Подключение к Claude Code

```powershell
claude mcp add rdmcp -- F:\bropi\programs\rdmcp\rdmcp.exe serve
```

rdmcp ходит в панель через `HTTPS_PROXY`, если он задан. Если панель доступна только по
внутренней сети (Tailscale и т.п.), а прокси туда не достаёт, добавь хост панели в `NO_PROXY`
только для процесса rdmcp: `claude mcp add rdmcp -e NO_PROXY=localhost,127.0.0.1,<хост панели> -- …`.
Для `check` то же самое: `$env:NO_PROXY='<хост панели>'` в той же консоли перед запуском.

Что попросить агента, по нарастающей:

1. «Покажи сводку парка» → `fleet_summary`.
2. «Собери факты с машины X» → `facts_collect`, потом `device_get` X.
3. «Выполни `hostname` на X» → `fleet_exec`.
4. «Сделай скриншот X» → `device_screenshot`.
5. «Выполни `hostname` на всей группе Тест». Если машин больше
   `max_targets_without_approval`, Claude Code покажет форму подтверждения. Её можешь
   подтвердить только ты, агент ответить на неё не может.

Журнал всех вызовов лежит в `%APPDATA%\rdmcp\audit.jsonl`, собранные факты — в `facts.json` рядом.
