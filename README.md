# AEXVA VPN

Коммерческий VPN-сервис: Backend, VPN-узлы, Android-приложение, сайт и Telegram-бот. iOS подключается позже к тому же API.

Фундамент `apps/api` запускается: PostgreSQL через Compose, процесс API, `/healthz`, `/readyz` и Goose. Таблиц продукта ещё нет.

| Документ | О чём |
| --- | --- |
| [docs/DEVELOPMENT_GUIDE.md](docs/DEVELOPMENT_GUIDE.md) | Как устроен репозиторий и какие правила нельзя обходить |
| [docs/SYSTEM_ARCHITECTURE.md](docs/SYSTEM_ARCHITECTURE.md) | Модули, сессии, lease, агент, оплата |
| [docs/DATABASE_SCHEMA.md](docs/DATABASE_SCHEMA.md) | Проект схемы PostgreSQL до первой миграции |

```text
apps/api          Go, control plane
apps/bot          Go, Telegram-бот
apps/web          Next.js, сайт и кабинет
apps/admin        Next.js, административная панель
apps/mobile       Flutter и нативный Android VpnService
apps/node-agent   Go, агент VPN-узла
api               OpenAPI-контракт
deploy/compose    Control plane
deploy/node       systemd-единицы узла
docs              Документация
```
