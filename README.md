# RdMCP

MCP-сервер, через который ИИ-агент управляет целым парком ПК на RustDesk.
Агент получает сводку по парку и карточку каждой машины. Команды, файлы и
проброс портов работают на одной машине или сразу на группе: запросы идут
параллельно, результаты агрегируются. Безопасность обеспечивает сервер,
а не промпт.

Статус: ранняя разработка, этап 1. План и архитектура:
[docs/01-research-and-plan.md](docs/01-research-and-plan.md).

## Пакеты

| Пакет | Что делает |
|---|---|
| `pkg/inventory` | Модель устройства, склейка данных из нескольких провайдеров, кэш с TTL, откат на последний удачный снимок |
| `pkg/inventory/rdpanel` | Инвентарь из admin API RD Panel: устройства с онлайном, группы, теги адресных книг. Нужен API-токен, хватает scope `read` |
| `pkg/inventory/rdpro` | Инвентарь из API RustDesk Server Pro по токену консоли |
| `pkg/policy` | Уровни доступа read / runbook / exec / write / forward / dangerous. Проверка в два слоя (локальные правила и права аккаунта в панели), порог массовых действий, одобрения |
| `pkg/audit` | Журнал действий: только дозапись, JSONL, редакция секретов, sha256 вместо вывода, ротация |
| `pkg/targets` | Выбор машин селекторами rdcli (+ ключи `strategy:`, `owner:`, `fact:`), снимки целей с `targets_sha256` |
| `pkg/report` | Сводка fan-out: итог по статусам, таблица, одинаковый вывод склеен в кластеры, бюджет на вывод |
| `pkg/jobs` | Фоновые задачи: прогресс, отмена, аварийная остановка всех |
| `pkg/config` | `rdmcp.yaml`; секреты в файле запрещены, только `token_file`/`token_env` |
| `pkg/server` | MCP-инструменты: `fleet_summary`, `fleet_devices`, `device_get`, `targets_resolve`, `job_*` |
| `cmd/rdmcp` | Бинарь: `rdmcp serve` (stdio), `rdmcp check` |

Подключение к устройствам идёт через `github.com/bropines/rdcli/pkg` (пока
через `replace ../rdcli`, пока rdcli не опубликован). Инструменты действий
(`fleet_exec`, `fleet_push`/`fleet_pull`, `facts_collect`) появятся, когда rdcli
вынесет общий раннер в `pkg/`.

## Запуск

Пример конфига: [docs/rdmcp.example.yaml](docs/rdmcp.example.yaml).

```
rdmcp check --config rdmcp.yaml
claude mcp add rdmcp -- rdmcp serve --config /path/to/rdmcp.yaml
```

## Разработка

```
go vet ./... && go test ./...
```

Go 1.27. Зависимости: rdcli, MCP go-sdk, go.yaml.in/yaml/v3.
