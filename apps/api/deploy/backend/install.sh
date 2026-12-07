#!/usr/bin/env bash
# Install the AEXVA backend on Ubuntu 24.04 or newer (amd64).
# The default database is local PostgreSQL on this machine, reached through
# the Unix socket as the OS user aexva-api (peer authentication, no password).
# A DATABASE_URL in the environment selects an existing database instead and
# does not install or reconfigure PostgreSQL.
# Re-running the installer does not replace /etc/aexva/backend.env, does not
# generate a new encryption key, and does not drop or recreate the database.
set -euo pipefail

ENV_FILE=/etc/aexva/backend.env
ENV_DIR=/etc/aexva
BACKUP_DIR=/var/backups/aexva
BIN_PATH=/usr/local/bin/aexva-api
API_USER=aexva-api
DB_NAME=aexva
LOCAL_URL='postgres://aexva-api@/aexva?host=/var/run/postgresql'

die() {
  printf 'install: %s\n' "$*" >&2
  exit 1
}

log() {
  printf 'install: %s\n' "$*"
}

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    die "нужны права root"
  fi
}

require_ubuntu() {
  local id version
  [[ "$(uname -s)" == "Linux" ]] || die "нужна Ubuntu 24.04 или новее, архитектура amd64"
  [[ -r /etc/os-release ]] || die "нужна Ubuntu 24.04 или новее, архитектура amd64"
  id=$(awk -F= '$1 == "ID" { gsub(/"/, "", $2); print $2 }' /etc/os-release)
  version=$(awk -F= '$1 == "VERSION_ID" { gsub(/"/, "", $2); print $2 }' /etc/os-release)
  [[ "$id" == "ubuntu" ]] || die "нужна Ubuntu 24.04 или новее, архитектура amd64"
  [[ "$(uname -m)" == "x86_64" ]] || die "нужна Ubuntu 24.04 или новее, архитектура amd64"
  if ! printf '%s\n%s\n' "24.04" "$version" | sort -C -V; then
    die "нужна Ubuntu 24.04 или новее, архитектура amd64"
  fi
}

script_dir() {
  CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd
}

api_dir() {
  CDPATH='' cd -- "$(script_dir)/../.." && pwd
}

env_quote() {
  local value=$1
  value=${value//\\/\\\\}
  value=${value//\"/\\\"}
  printf '"%s"' "$value"
}

unquote_env() {
  local value=$1 out="" index=0 char next
  if [[ ${value:0:1} == '"' && ${value: -1} == '"' && ${#value} -ge 2 ]]; then
    value=${value:1:${#value}-2}
    while (( index < ${#value} )); do
      char=${value:index:1}
      if [[ "$char" == \\ ]]; then
        next=${value:index+1:1}
        out+=$next
        index=$((index + 2))
      else
        out+=$char
        index=$((index + 1))
      fi
    done
    printf '%s' "$out"
    return 0
  fi
  printf '%s' "$value"
}

read_env_value() {
  local file=$1 key=$2 line
  line=$(grep -E "^${key}=" "$file" | tail -n 1 || true)
  [[ -n "$line" ]] || return 0
  unquote_env "${line#*=}"
}

valid_socket_dir() {
  local path=$1 segment
  local -a segments
  [[ "$path" == /* && ${#path} -ge 2 && ${#path} -le 128 ]] || return 1
  [[ "$path" =~ ^/[A-Za-z0-9._/-]+$ && "$path" != *//* ]] || return 1
  IFS=/ read -r -a segments <<<"${path#/}"
  [[ ${#segments[@]} -ge 1 ]] || return 1
  for segment in "${segments[@]}"; do
    [[ -n "$segment" && "$segment" != "." && "$segment" != ".." ]] || return 1
  done
}

valid_ipv4() {
  local ip=$1 octet
  local -a octets
  [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || return 1
  IFS=. read -r -a octets <<<"$ip"
  for octet in "${octets[@]}"; do
    [[ ${#octet} -eq 1 || "$octet" != 0* ]] || return 1
    [[ "$octet" -le 255 ]] || return 1
  done
}

ipv6_groups() {
  local text=$1 group
  local -a groups=()
  if [[ -z "$text" ]]; then
    printf '0'
    return 0
  fi
  IFS=: read -r -a groups <<<"$text"
  [[ ${#groups[@]} -ge 1 ]] || return 1
  for group in "${groups[@]}"; do
    [[ "$group" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
  done
  printf '%s' "${#groups[@]}"
}

valid_ipv6() {
  local ip=$1 left right left_count right_count total
  [[ "$ip" =~ ^[0-9A-Fa-f:]+$ && "$ip" != *::*::* ]] || return 1
  if [[ "$ip" == *::* ]]; then
    left=${ip%%::*}
    right=${ip#*::}
    left_count=$(ipv6_groups "$left") || return 1
    right_count=$(ipv6_groups "$right") || return 1
    total=$((left_count + right_count))
    [[ "$total" -le 7 ]] || return 1
    return 0
  fi
  left_count=$(ipv6_groups "$ip") || return 1
  [[ "$left_count" -eq 8 ]]
}

valid_dns_name() {
  local name=$1 label
  local -a labels
  [[ ${#name} -ge 1 && ${#name} -le 253 && "$name" =~ ^[A-Za-z0-9.-]+$ ]] || return 1
  [[ "$name" != .* && "$name" != *. && "$name" != *..* ]] || return 1
  IFS=. read -r -a labels <<<"$name"
  [[ ${#labels[@]} -ge 1 ]] || return 1
  for label in "${labels[@]}"; do
    [[ "$label" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$ ]] || return 1
  done
}

known_db_host() {
  local host=$1
  if [[ "$host" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    valid_ipv4 "$host"
    return
  fi
  if [[ "$host" == *:* ]]; then
    valid_ipv6 "$host"
    return
  fi
  valid_dns_name "$host"
}

valid_port() {
  local port=$1 number
  [[ "$port" =~ ^[0-9]+$ && ${#port} -le 5 ]] || return 1
  number=$((10#$port))
  [[ "$number" -ge 1 && "$number" -le 65535 ]]
}

# Prints local or remote. Does not print the URL.
url_class() {
  local url=$1 rest query authority hostport host port dbpath
  local part name value sslmode="" host_param="" host_count=0 ssl_count=0
  local -a parts
  local target="" socket=0
  [[ -n "$url" && "$url" != *$'\n'* && "$url" != *$'\r'* && "$url" != *" "* ]] || die "DATABASE_URL не распознан"
  case "$url" in
    postgres://* | postgresql://*) ;;
    *) die "DATABASE_URL не распознан" ;;
  esac
  rest=${url#*://}
  if [[ "$rest" == *\?* ]]; then
    query=${rest#*\?}
    rest=${rest%%\?*}
  else
    query=""
  fi
  [[ "$rest" == */* ]] || die "DATABASE_URL не распознан"
  authority=${rest%%/*}
  dbpath=${rest#*/}
  dbpath=${dbpath%%/*}
  [[ "$dbpath" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "DATABASE_URL не распознан"
  hostport=${authority##*@}
  port=""
  if [[ "$hostport" == \[* ]]; then
    [[ "$hostport" == *\]* ]] || die "DATABASE_URL не распознан"
    host=${hostport#\[}
    host=${host%%\]*}
    port=${hostport#*\]}
    if [[ -n "$port" ]]; then
      [[ "$port" == :* ]] || die "DATABASE_URL не распознан"
      port=${port#:}
    fi
  elif [[ "$hostport" == *:* ]]; then
    host=${hostport%%:*}
    port=${hostport#*:}
  else
    host=$hostport
  fi
  if [[ -n "$port" ]]; then
    valid_port "$port" || die "DATABASE_URL не распознан"
  fi
  if [[ -n "$query" ]]; then
    IFS='&' read -r -a parts <<<"$query"
    for part in "${parts[@]}"; do
      [[ -n "$part" && "$part" == *=* ]] || die "DATABASE_URL не распознан"
      name=${part%%=*}
      value=${part#*=}
      case "$name" in
        host)
          host_count=$((host_count + 1))
          host_param=$value
          ;;
        sslmode)
          ssl_count=$((ssl_count + 1))
          sslmode=$value
          ;;
      esac
    done
  fi
  [[ "$host_count" -le 1 && "$ssl_count" -le 1 ]] || die "DATABASE_URL не распознан"
  if [[ "$host_count" -eq 1 ]]; then
    if valid_socket_dir "$host_param"; then
      socket=1
    elif known_db_host "$host_param"; then
      target=$host_param
    else
      die "DATABASE_URL не распознан"
    fi
  elif [[ -n "$host" ]]; then
    known_db_host "$host" || die "DATABASE_URL не распознан"
    target=$host
  else
    die "DATABASE_URL не распознан"
  fi
  if [[ "$socket" -eq 1 || "$target" == "localhost" || "$target" == "127.0.0.1" || "$target" == "::1" ]]; then
    printf 'local\n'
    return 0
  fi
  if [[ "$target" == "0.0.0.0" || "$target" == "::" ]]; then
    die "DATABASE_URL не распознан"
  fi
  if [[ "$sslmode" == "disable" ]]; then
    die "для удалённой базы нельзя использовать sslmode=disable"
  fi
  printf 'remote\n'
}

loopback_http_addr() {
  local addr=$1 host port
  [[ -n "$addr" && "$addr" != *" "* && "$addr" != *\"* && "$addr" != *\$* ]] || return 1
  if [[ "$addr" == \[*\]:* ]]; then
    host=${addr#\[}
    host=${host%%\]:*}
    port=${addr##*\]:}
    [[ "$addr" == "[$host]:$port" ]] || return 1
  elif [[ "$addr" == *:* && "$addr" != *:*:* ]]; then
    host=${addr%%:*}
    port=${addr#*:}
  else
    return 1
  fi
  valid_port "$port" || return 1
  case "$host" in
    127.0.0.1 | localhost | ::1) return 0 ;;
  esac
  return 1
}

require_loopback_http() {
  loopback_http_addr "$1" || die "API_HTTP_ADDR должен указывать на 127.0.0.1, localhost или ::1"
}

require_go() {
  local need have raw
  command -v go >/dev/null 2>&1 || die "Go не найден. Установите Go не старше версии из go.mod либо задайте AEXVA_API_BIN. Установщик не скачивает Go."
  need=$(awk '/^go [0-9]/ { print $2; exit }' "$(api_dir)/go.mod")
  [[ -n "$need" ]] || die "не удалось прочитать версию Go из go.mod"
  raw=$(go version 2>/dev/null || true)
  have=${raw#* go}
  have=${have%% *}
  [[ -n "$have" ]] || die "не удалось прочитать версию Go"
  if ! printf '%s\n%s\n' "$need" "$have" | sort -C -V; then
    die "установленный Go старше версии ${need} из go.mod"
  fi
}

generate_key() {
  local key count
  key=$(head -c 32 /dev/urandom | base64 -w 0)
  count=$(printf '%s' "$key" | base64 -d | wc -c | tr -d '[:space:]')
  [[ "$count" == "32" ]] || die "не удалось создать ключ шифрования"
  printf '%s' "$key"
}

render_env_file() {
  local dest=$1 url=$2 key=$3
  {
    printf '%s\n' '# AEXVA backend. Повторный запуск установщика этот файл не заменяет.'
    printf 'API_HTTP_ADDR=%s\n' "$(env_quote "127.0.0.1:8080")"
    printf 'DATABASE_URL=%s\n' "$(env_quote "$url")"
    printf 'DATA_ENCRYPTION_KEY=%s\n' "$(env_quote "$key")"
    printf 'DATA_ENCRYPTION_KEY_VERSION=%s\n' "$(env_quote "1")"
    printf 'DATA_ENCRYPTION_KEY_PREVIOUS=\n'
    printf 'DATA_ENCRYPTION_KEY_PREVIOUS_VERSION=\n'
    printf 'LOG_LEVEL=%s\n' "$(env_quote "info")"
    printf 'ACCESS_TTL=%s\n' "$(env_quote "15m")"
    printf 'REFRESH_TTL=%s\n' "$(env_quote "720h")"
    printf 'REFRESH_REUSE_GRACE=%s\n' "$(env_quote "10s")"
    printf 'LOGIN_PAIR_LIMIT=%s\n' "$(env_quote "5")"
    printf 'LOGIN_IP_LIMIT=%s\n' "$(env_quote "30")"
    printf 'LOGIN_WINDOW=%s\n' "$(env_quote "15m")"
    printf 'WEB_ORIGINS=\n'
    printf 'COOKIE_SECURE=%s\n' "$(env_quote "true")"
  } >"$dest"
  chmod 0600 "$dest"
}

ensure_os_user() {
  if ! getent group "$API_USER" >/dev/null; then
    groupadd --system "$API_USER"
  fi
  if ! getent passwd "$API_USER" >/dev/null; then
    useradd --system --gid "$API_USER" --no-create-home --shell /usr/sbin/nologin --comment "AEXVA API" "$API_USER"
    log "создан системный пользователь ${API_USER}"
  else
    log "системный пользователь ${API_USER} уже есть"
  fi
}

ensure_directories() {
  install -d -m 0750 -o root -g "$API_USER" "$ENV_DIR"
  install -d -m 0700 -o root -g root "$BACKUP_DIR"
}

ensure_packages() {
  export DEBIAN_FRONTEND=noninteractive
  export NEEDRESTART_MODE=a
  apt-get update
  apt-get install -y "$@"
}

ensure_postgres() {
  if ! dpkg -s postgresql >/dev/null 2>&1; then
    log "PostgreSQL не найден, устанавливается из репозитория Ubuntu"
    ensure_packages postgresql postgresql-contrib
  else
    log "PostgreSQL уже установлен"
  fi
  systemctl enable postgresql
  systemctl start postgresql
  wait_postgres
  if ! postgres_listen_is_local; then
    die "PostgreSQL слушает не только локальные адреса"
  fi
  log "PostgreSQL запущен и не слушает внешние адреса"
}

wait_postgres() {
  local attempt=0
  while (( attempt < 30 )); do
    attempt=$((attempt + 1))
    if runuser -u postgres -- psql -w -d postgres -tAc "SELECT 1" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  die "PostgreSQL не готов к подключениям"
}

postgres_listen_is_local() {
  local raw token
  local -a tokens
  raw=$(runuser -u postgres -- psql -d postgres -tAc "SHOW listen_addresses")
  raw=${raw//[[:space:]]/}
  if [[ -z "$raw" ]]; then
    return 0
  fi
  IFS=',' read -r -a tokens <<<"$raw"
  for token in "${tokens[@]}"; do
    case "$token" in
      localhost | 127.0.0.1 | ::1) ;;
      *) return 1 ;;
    esac
  done
  # 5432 is 0x1538. Reject listeners on 0.0.0.0 and [::] even when ss is absent.
  local file
  for file in /proc/net/tcp /proc/net/tcp6; do
    [[ -r "$file" ]] || return 1
    if awk '
      NR > 1 && $4 == "0A" {
        split($2, addr, ":")
        if (toupper(addr[2]) == "1538" && addr[1] ~ /^0+$/) found = 1
      }
      END { exit found ? 0 : 1 }
    ' "$file"; then
      return 1
    fi
  done
  return 0
}

psql_at() {
  runuser -u postgres -- psql -d postgres -v ON_ERROR_STOP=1 -tAc "$1"
}

psql_exec() {
  runuser -u postgres -- psql -d postgres -v ON_ERROR_STOP=1 -c "$1" >/dev/null
}

require_existing_role() {
  local attrs is_super is_createdb is_createrole can_login
  attrs=$(psql_at "SELECT rolsuper::text || ',' || rolcreatedb::text || ',' || rolcreaterole::text || ',' || rolcanlogin::text FROM pg_roles WHERE rolname = '${API_USER}'")
  attrs=${attrs//[[:space:]]/}
  IFS=, read -r is_super is_createdb is_createrole can_login <<<"$attrs"
  case "$is_super" in
    false | f) ;;
    *) die "существующая роль ${API_USER} является суперпользователем; роль не изменяется" ;;
  esac
  case "$is_createdb" in
    false | f) ;;
    *) die "существующая роль ${API_USER} может создавать базы; роль не изменяется" ;;
  esac
  case "$is_createrole" in
    false | f) ;;
    *) die "существующая роль ${API_USER} может создавать роли; роль не изменяется" ;;
  esac
  case "$can_login" in
    true | t) ;;
    *) die "существующая роль ${API_USER} не имеет права LOGIN; роль не изменяется" ;;
  esac
  log "роль PostgreSQL ${API_USER} уже есть, пароль не изменяется"
}

require_existing_database_owner() {
  local owner
  owner=$(psql_at "SELECT pg_catalog.pg_get_userbyid(datdba) FROM pg_database WHERE datname = '${DB_NAME}'")
  owner=${owner//[[:space:]]/}
  if [[ "$owner" != "$API_USER" ]]; then
    die "база ${DB_NAME} принадлежит не роли ${API_USER}; владелец не изменяется"
  fi
  log "база ${DB_NAME} уже есть, пересоздание не выполняется"
}

ensure_role_and_database() {
  local found_role found_db
  found_role=$(psql_at "SELECT 1 FROM pg_roles WHERE rolname = '${API_USER}'")
  found_role=${found_role//[[:space:]]/}
  found_db=$(psql_at "SELECT 1 FROM pg_database WHERE datname = '${DB_NAME}'")
  found_db=${found_db//[[:space:]]/}
  if [[ "$found_role" == "1" ]]; then
    require_existing_role
  fi
  if [[ "$found_db" == "1" ]]; then
    require_existing_database_owner
  fi
  if [[ "$found_role" != "1" ]]; then
    psql_exec "CREATE ROLE \"${API_USER}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT"
    log "создана роль PostgreSQL ${API_USER} без пароля"
  fi
  if [[ "$found_db" != "1" ]]; then
    psql_exec "CREATE DATABASE ${DB_NAME} OWNER \"${API_USER}\" TEMPLATE template0"
    psql_exec "REVOKE ALL ON DATABASE ${DB_NAME} FROM PUBLIC"
    psql_exec "GRANT CONNECT, TEMP ON DATABASE ${DB_NAME} TO \"${API_USER}\""
    log "создана база ${DB_NAME}"
  fi
  if ! runuser -u "$API_USER" -- psql -w -d "$DB_NAME" -tAc "SELECT current_database()" >/dev/null; then
    die "локальное подключение к базе ${DB_NAME} не удалось"
  fi
}

stage_binary() {
  local dest=$1
  if [[ -n "${AEXVA_API_BIN:-}" ]]; then
    [[ -f "$AEXVA_API_BIN" ]] || die "файл AEXVA_API_BIN не найден"
    install -m 0755 -o root -g root "$AEXVA_API_BIN" "$dest"
    log "используется готовый бинарник AEXVA_API_BIN"
    return 0
  fi
  require_go
  log "сборка API с GOTOOLCHAIN=local"
  (
    cd "$(api_dir)"
    export GOTOOLCHAIN=local
    export CGO_ENABLED=0
    go build -trimpath -o "$dest" ./cmd/api
  )
  chown root:root "$dest"
  chmod 0755 "$dest"
}

run_api() {
  local env_file=$1 bin=$2
  shift 2
  systemd-run --quiet --wait --collect --pipe \
    --uid="$API_USER" --gid="$API_USER" \
    --property=EnvironmentFile="$env_file" \
    -- "$bin" "$@"
}

wait_ready() {
  local addr=$1 attempt=0
  if [[ -z "$addr" || "$addr" == *[[:space:]]* || "$addr" == *\"* || "$addr" == *\$* ]]; then
    die "API_HTTP_ADDR в конфигурации не задан"
  fi
  if ! command -v curl >/dev/null 2>&1; then
    ensure_packages curl
  fi
  while (( attempt < 30 )); do
    attempt=$((attempt + 1))
    if curl -fsS -o /dev/null "http://${addr}/readyz" 2>/dev/null; then
      log "readyz отвечает"
      return 0
    fi
    sleep 1
  done
  die "readyz недоступен"
}

BIN_TMP=""
BIN_STAGED=""
ENV_TMP=""

cleanup_install() {
  if [[ -n "${BIN_TMP}" && -f "${BIN_TMP}" ]]; then
    rm -f -- "${BIN_TMP}"
  fi
  if [[ -n "${BIN_STAGED}" && -f "${BIN_STAGED}" ]]; then
    rm -f -- "${BIN_STAGED}"
  fi
  if [[ -n "${ENV_TMP}" && "${ENV_TMP}" != "${ENV_FILE}" && -f "${ENV_TMP}" ]]; then
    rm -f -- "${ENV_TMP}"
  fi
}

install_binary_atomic() {
  local src=$1 dest=$2 dir staged
  [[ -f "$src" ]] || die "не удалось подготовить бинарник"
  dir=$(dirname -- "$dest")
  [[ -d "$dir" ]] || die "каталог для бинарника не найден"
  staged=$(mktemp "$dir/.aexva-api.XXXXXX")
  BIN_STAGED=$staged
  cp -f -- "$src" "$staged"
  chown root:root "$staged"
  chmod 0755 "$staged"
  mv -f -- "$staged" "$dest"
  BIN_STAGED=""
}

install_main() {
  local passed_url="" mode url class env_for_run key addr found_role found_db
  trap cleanup_install EXIT
  require_root
  require_ubuntu
  if [[ $# -ne 0 ]]; then
    die "аргументы не принимаются; существующая база задаётся переменной DATABASE_URL"
  fi
  passed_url=${DATABASE_URL-}
  unset DATABASE_URL || true

  if [[ -f "$ENV_FILE" ]]; then
    mode=existing
    url=$(read_env_value "$ENV_FILE" DATABASE_URL)
    [[ -n "$url" ]] || die "в существующем backend.env нет DATABASE_URL"
    class=$(url_class "$url")
    require_loopback_http "$(read_env_value "$ENV_FILE" API_HTTP_ADDR)"
    log "используется существующий backend.env, секреты не заменяются"
  elif [[ -n "$passed_url" ]]; then
    mode=explicit
    url=$passed_url
    class=$(url_class "$url")
    require_loopback_http "127.0.0.1:8080"
    log "используется переданный DATABASE_URL, локальная PostgreSQL не настраивается"
  else
    mode=local
    url=$LOCAL_URL
    class=local
    require_loopback_http "127.0.0.1:8080"
  fi

  ensure_os_user
  ensure_directories

  if [[ "$mode" == "local" ]]; then
    ensure_postgres
    ensure_role_and_database
  elif [[ "$mode" == "existing" && "$class" == "local" ]]; then
    if systemctl cat postgresql.service >/dev/null 2>&1; then
      systemctl start postgresql
      wait_postgres
      if ! postgres_listen_is_local; then
        die "PostgreSQL слушает не только локальные адреса"
      fi
      found_role=$(psql_at "SELECT 1 FROM pg_roles WHERE rolname = '${API_USER}'")
      found_role=${found_role//[[:space:]]/}
      if [[ "$found_role" == "1" ]]; then
        require_existing_role
      fi
      found_db=$(psql_at "SELECT 1 FROM pg_database WHERE datname = '${DB_NAME}'")
      found_db=${found_db//[[:space:]]/}
      if [[ "$found_db" == "1" ]]; then
        require_existing_database_owner
      fi
    fi
  fi

  BIN_TMP=$(mktemp)
  chmod 0755 "$BIN_TMP"
  stage_binary "$BIN_TMP"

  if [[ "$mode" == "existing" ]]; then
    env_for_run=$ENV_FILE
  else
    key=$(generate_key)
    ENV_TMP=$(mktemp)
    chmod 0600 "$ENV_TMP"
    render_env_file "$ENV_TMP" "$url" "$key"
    key=""
    env_for_run=$ENV_TMP
  fi

  if ! run_api "$env_for_run" "$BIN_TMP" check; then
    die "проверка конфигурации не пройдена"
  fi

  if [[ "$env_for_run" != "$ENV_FILE" ]]; then
    if [[ -e "$ENV_FILE" ]]; then
      die "backend.env уже существует и не заменяется"
    fi
    chown root:"$API_USER" "$ENV_TMP"
    chmod 0640 "$ENV_TMP"
    mv -- "$ENV_TMP" "$ENV_FILE"
    ENV_TMP=""
    env_for_run=$ENV_FILE
  fi

  if ! run_api "$ENV_FILE" "$BIN_TMP" migrate up; then
    die "миграция не выполнена"
  fi

  install_binary_atomic "$BIN_TMP" "$BIN_PATH"
  rm -f -- "$BIN_TMP"
  BIN_TMP=""
  install -m 0644 -o root -g root "$(script_dir)/aexva-api.service" /etc/systemd/system/aexva-api.service
  addr=$(read_env_value "$ENV_FILE" API_HTTP_ADDR)
  require_loopback_http "$addr"
  systemctl daemon-reload
  systemctl enable aexva-api
  systemctl restart aexva-api

  wait_ready "$addr"
  log "установка завершена"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  install_main "$@"
fi
