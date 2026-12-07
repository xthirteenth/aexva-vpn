# Node Agent

Самостоятельный процесс VPN-узла. Он собирается отдельно от Backend и говорит с ним только по HTTP из [contracts/node-agent/openapi.yaml](../../contracts/node-agent/openapi.yaml).

Агент не импортирует `apps/api`, не открывает PostgreSQL и не читает `DATABASE_URL`. Секрет и журнал хранятся в файлах с правами `0600`. Рядом с журналом создаётся lock-файл: второй процесс с тем же журналом не запускается. Неизвестная команда сообщается как `unsupported_type`. Если процесс оборвался во время выполнения и исход нельзя восстановить по состоянию машины, команда остаётся локально `uncertain` и не запускается повторно вслепую.

## Сборка и тесты

Из этого каталога:

```bash
go build -o node-agent ./cmd/node-agent
go test ./...
```

`go test ./...` не требует Backend и PostgreSQL. Проверка против живого API в этот набор не входит.

## Запуск

```bash
AGENT_BACKEND_URL=https://api.example.com \
AGENT_NODE_ID=11111111-1111-4111-8111-111111111111 \
AGENT_CREDENTIAL_FILE=/var/lib/aexva/credential.json \
AGENT_STATE_FILE=/var/lib/aexva/state.json \
AGENT_ENROLLMENT_TOKEN=... \
./node-agent enroll
```

`enroll` записывает постоянный секрет и не печатает его. Дальше процесс без подкоманды шлёт heartbeat и забирает команды, пока не получит SIGINT или SIGTERM.

`http://` допустим только для `127.0.0.1` и `localhost`. Для другого сервера нужен `https`.

NaiveProxy включается двумя файлами вместе: `AGENT_COMMAND_KEY_FILE` и `AGENT_NAIVE_CONFIG`. Ключ — JSON `{"version":1,"key":"<base64 32 байта>"}` с правами `0600`. Это производный ключ `aexva/node-secrets/v1`, не корневой ключ Backend. Конфиг описывает каталоги, бинарник `caddy-naive`, `systemctl` и параметры сайта. `service_user` и `service_group` оставляют пустыми: агент работает не от root и не меняет владельца файла. Каталог Caddyfile создаётся как `aexva:caddy` с режимом `2750`, чтобы новая запись наследовала группу `caddy` и была читаема службой при режиме `0640`. Без обоих файлов агент запускается как раньше и отвечает на `naive.*` кодом `naive_unconfigured`.

Управление службой не требует root у агента. `NoNewPrivileges` в unit остаётся. Пользователь `aexva` получает через polkit только `start`, `stop`, `restart`, `reload` и `reset-failed` для `caddy-naive.service`: [deploy/polkit/49-aexva-caddy.rules](deploy/polkit/49-aexva-caddy.rules). Другие unit это правило не открывает. `systemctl` вызывается с `--no-ask-password`, поэтому отсутствие правила завершается ошибкой, а не ожиданием пароля.

Пример единицы systemd: [deploy/aexva-node-agent.service](deploy/aexva-node-agent.service).
