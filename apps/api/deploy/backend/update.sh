#!/usr/bin/env bash
# Update an installed AEXVA backend on Ubuntu 24.04 or newer (amd64).
# The script keeps one previous binary, takes a local pg_dump before changing
# the database, and does not roll the schema back.
set -euo pipefail

UPDATE_SOURCE=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=install.sh
source "$UPDATE_SOURCE/install.sh"

die() {
  printf 'update: %s\n' "$*" >&2
  exit 1
}

log() {
  printf 'update: %s\n' "$*"
}

PREV_PATH="${BIN_PATH}.prev"
LOCK_PATH=/run/aexva-update.lock
DUMP_GROUP=aexva-pgdump
SERVICE_NAME=aexva-update

UPDATE_LOCK_FD=""
UPDATE_SVC_DIR=""
UPDATE_DIAG_DIR=""
UPDATE_DUMP=""
UPDATE_DUMP_TMP=""
UPDATE_DUMP_OK=0
UPDATE_CHILD=""
NEW_BIN=""
SWITCHED=0
BREAKING=0
ACK=0
HTTP_ADDR=""
SCAN_PASSWORD=""
SCAN_SSL_PASSWORD=""
SCAN_URL=""
MIGRATION_NAMES=""

URL_REASON=""
DECODED=""
SVC_KEYS=()
SVC_VALS=()

cleanup_update() {
  local rc=$?
  if [[ -n "${UPDATE_CHILD}" ]]; then
    kill -- "-${UPDATE_CHILD}" 2>/dev/null || true
    kill "${UPDATE_CHILD}" 2>/dev/null || true
    wait "${UPDATE_CHILD}" 2>/dev/null || true
    UPDATE_CHILD=""
  fi
  if [[ -n "${UPDATE_SVC_DIR}" && -d "${UPDATE_SVC_DIR}" && ! -L "${UPDATE_SVC_DIR}" ]]; then
    run_without_update_lock rm -rf -- "${UPDATE_SVC_DIR}"
  fi
  if [[ -n "${UPDATE_DIAG_DIR}" && -d "${UPDATE_DIAG_DIR}" && ! -L "${UPDATE_DIAG_DIR}" ]]; then
    run_without_update_lock rm -rf -- "${UPDATE_DIAG_DIR}"
  fi
  if [[ "${UPDATE_DUMP_OK}" -ne 1 ]]; then
    discard_dump_temp
  fi
  if [[ -n "${NEW_BIN}" && -f "${NEW_BIN}" ]]; then
    run_without_update_lock rm -f -- "${NEW_BIN}"
  fi
  if [[ -n "${BIN_STAGED}" && -f "${BIN_STAGED}" ]]; then
    run_without_update_lock rm -f -- "${BIN_STAGED}"
    BIN_STAGED=""
  fi
  if [[ "$rc" -ne 0 && "${SWITCHED}" -eq 1 && -f "${PREV_PATH}" ]]; then
    place_binary "${PREV_PATH}" "${BIN_PATH}" || true
    run_without_update_lock systemctl reset-failed aexva-api >/dev/null 2>&1 || true
    run_without_update_lock systemctl restart aexva-api >/dev/null 2>&1 || true
    SWITCHED=0
  fi
  run_without_update_lock cleanup_install
  exit "$rc"
}

percent_decode() {
  local input=$1 out="" i=0 len char hex byte
  len=${#input}
  while (( i < len )); do
    char=${input:i:1}
    if [[ "$char" != "%" ]]; then
      out+=$char
      i=$((i + 1))
      continue
    fi
    if (( i + 2 >= len )); then
      return 1
    fi
    hex=${input:i+1:2}
    [[ "$hex" =~ ^[0-9A-Fa-f]{2}$ ]] || return 1
    hex=${hex^^}
    [[ "$hex" != "00" ]] || return 1
    printf -v byte '%b' "\\x${hex}"
    out+="$byte"
    i=$((i + 3))
  done
  printf '%sX' "$out"
}

decode_into() {
  local decoded
  if ! decoded=$(percent_decode "$1"); then
    URL_REASON=bad
    return 1
  fi
  DECODED=${decoded%X}
}

representable_value() {
  local key=$1 value=$2 last line
  [[ "$value" != *$'\n'* ]] || return 1
  if [[ -n "$value" ]]; then
    last=${value: -1}
    case "$last" in
      ' ' | $'\t' | $'\v' | $'\f' | $'\r') return 1 ;;
    esac
  fi
  line="${key}=${value}"
  (( ${#line} <= 1021 )) || return 1
}

valid_abs_path() {
  local path=$1 segment
  local -a segments=()
  [[ "$path" == /* && ${#path} -ge 2 && ${#path} -le 512 && "$path" != *//* ]] || return 1
  IFS=/ read -r -a segments <<<"${path#/}"
  [[ ${#segments[@]} -ge 1 ]] || return 1
  for segment in "${segments[@]}"; do
    [[ -n "$segment" && "$segment" != "." && "$segment" != ".." ]] || return 1
  done
}

add_param() {
  local key=$1 value=$2
  representable_value "$key" "$value" || {
    URL_REASON=represent
    return 1
  }
  SVC_KEYS+=("$key")
  SVC_VALS+=("$value")
}

parse_database_url() {
  local url=$1 rest hier query at_only at_count
  local userinfo="" hostpart="" have_userinfo=0
  local -a parts=()
  URL_REASON=""
  SVC_KEYS=()
  SVC_VALS=()
  HAVE_HOST=0
  HAVE_PORT=0
  HAVE_USER=0
  HAVE_PASSWORD=0
  HAVE_DB=0
  HAVE_SSLMODE=0
  HAVE_SSLROOT=0
  HAVE_SSLCERT=0
  HAVE_SSLKEY=0
  HAVE_SSLPASS=0
  HAVE_SSLSNI=0
  HAVE_TIMEOUT=0
  HAVE_APP=0
  HAVE_TSA=0
  HAVE_KRB=0
  HAVE_PASSFILE=0
  VAL_HOST=""
  VAL_PORT=""
  VAL_USER=""
  VAL_PASSWORD=""
  VAL_DB=""
  VAL_SSLMODE=""
  VAL_SSLROOT=""
  VAL_SSLCERT=""
  VAL_SSLKEY=""
  VAL_SSLPASS=""
  VAL_SSLSNI=""
  VAL_TIMEOUT=""
  VAL_APP=""
  VAL_TSA=""
  VAL_KRB=""
  VAL_PASSFILE=""

  [[ -n "$url" && "$url" != *$'\n'* && "$url" != *$'\r'* && "$url" != *$'\t'* && "$url" != *" "* && "$url" != *"#"* && "$url" != *\\* ]] || {
    URL_REASON=bad
    return 1
  }
  case "$url" in
    postgres://*) rest=${url#postgres://} ;;
    postgresql://*) rest=${url#postgresql://} ;;
    *)
      URL_REASON=bad
      return 1
      ;;
  esac
  if [[ "$rest" == *\?* ]]; then
    query=${rest#*\?}
    hier=${rest%%\?*}
  else
    query=""
    hier=$rest
  fi
  if [[ "$query" == *+* ]]; then
    URL_REASON=ambiguous
    return 1
  fi
  at_only=${hier//@/}
  at_count=$((${#hier} - ${#at_only}))
  if (( at_count > 1 )); then
    URL_REASON=ambiguous
    return 1
  fi
  hostpart=$hier
  if (( at_count == 1 )); then
    userinfo=${hier%%@*}
    hostpart=${hier#*@}
    have_userinfo=1
  fi
  if (( have_userinfo == 1 )); then
    if [[ "$userinfo" == *:* ]]; then
      decode_into "${userinfo%%:*}" || return 1
      VAL_USER=$DECODED
      decode_into "${userinfo#*:}" || return 1
      VAL_PASSWORD=$DECODED
      HAVE_PASSWORD=1
    else
      decode_into "$userinfo" || return 1
      VAL_USER=$DECODED
    fi
    [[ -n "$VAL_USER" ]] || {
      URL_REASON=bad
      return 1
    }
    HAVE_USER=1
  fi
  parse_authority "$hostpart" || return 1
  if [[ "$HAVE_AUTH_HOST" -eq 1 ]]; then
    decode_into "$AUTH_HOST" || return 1
    VAL_HOST=$DECODED
    HAVE_HOST=1
  fi
  if [[ "$HAVE_AUTH_PORT" -eq 1 ]]; then
    decode_into "$AUTH_PORT" || return 1
    VAL_PORT=$DECODED
    HAVE_PORT=1
  fi
  if [[ -n "$AUTH_DB" ]]; then
    decode_into "$AUTH_DB" || return 1
    VAL_DB=$DECODED
    HAVE_DB=1
  fi
  if [[ -n "$query" ]]; then
    parse_query "$query" || return 1
  fi
  finish_database_url || return 1
}

parse_authority() {
  local hostpart=$1 hostport rest port
  AUTH_HOST=""
  AUTH_PORT=""
  AUTH_DB=""
  HAVE_AUTH_HOST=0
  HAVE_AUTH_PORT=0
  if [[ -z "$hostpart" || "$hostpart" == /* ]]; then
    if [[ "$hostpart" == /* ]]; then
      AUTH_DB=${hostpart#/}
    fi
    return 0
  fi
  if [[ "$hostpart" == *","* ]]; then
    URL_REASON=ambiguous
    return 1
  fi
  if [[ "$hostpart" == \[* ]]; then
    [[ "$hostpart" == *"]"* ]] || {
      URL_REASON=bad
      return 1
    }
    AUTH_HOST=${hostpart#\[}
    AUTH_HOST=${AUTH_HOST%%\]*}
    rest=${hostpart#*\]}
    [[ -n "$AUTH_HOST" ]] || {
      URL_REASON=bad
      return 1
    }
    HAVE_AUTH_HOST=1
    if [[ -z "$rest" ]]; then
      return 0
    fi
    if [[ "$rest" == :* ]]; then
      port=${rest#:}
      if [[ "$port" == */* ]]; then
        AUTH_DB=${port#*/}
        port=${port%%/*}
      fi
      AUTH_PORT=$port
      HAVE_AUTH_PORT=1
      return 0
    fi
    if [[ "$rest" == /* ]]; then
      AUTH_DB=${rest#/}
      return 0
    fi
    URL_REASON=bad
    return 1
  fi
  if [[ "$hostpart" == */* ]]; then
    AUTH_DB=${hostpart#*/}
    hostport=${hostpart%%/*}
  else
    hostport=$hostpart
  fi
  if [[ "$hostport" == *:*:* ]]; then
    URL_REASON=bad
    return 1
  fi
  if [[ "$hostport" == *:* ]]; then
    AUTH_HOST=${hostport%%:*}
    AUTH_PORT=${hostport#*:}
    HAVE_AUTH_PORT=1
  else
    AUTH_HOST=$hostport
  fi
  [[ -n "$AUTH_HOST" ]] || {
    URL_REASON=bad
    return 1
  }
  HAVE_AUTH_HOST=1
}

parse_query() {
  local query=$1 part key value seen="|"
  local -a parts=()
  IFS='&' read -r -a parts <<<"$query"
  for part in "${parts[@]}"; do
    [[ -n "$part" && "$part" == *=* ]] || {
      URL_REASON=bad
      return 1
    }
    key=${part%%=*}
    value=${part#*=}
    decode_into "$key" || return 1
    key=$DECODED
    decode_into "$value" || return 1
    value=$DECODED
    [[ -n "$key" && "$key" != *'|' ]] || {
      URL_REASON=bad
      return 1
    }
    case "$seen" in
      *"|${key}|"*)
        URL_REASON=ambiguous
        return 1
        ;;
    esac
    seen+="${key}|"
    case "$key" in
      host)
        VAL_HOST=$value
        HAVE_HOST=1
        ;;
      port)
        VAL_PORT=$value
        HAVE_PORT=1
        ;;
      user)
        [[ -n "$value" ]] || {
          URL_REASON=bad
          return 1
        }
        VAL_USER=$value
        HAVE_USER=1
        ;;
      password)
        VAL_PASSWORD=$value
        HAVE_PASSWORD=1
        ;;
      dbname)
        VAL_DB=$value
        HAVE_DB=1
        ;;
      sslmode)
        VAL_SSLMODE=$value
        HAVE_SSLMODE=1
        ;;
      sslrootcert)
        VAL_SSLROOT=$value
        HAVE_SSLROOT=1
        ;;
      sslcert)
        VAL_SSLCERT=$value
        HAVE_SSLCERT=1
        ;;
      sslkey)
        VAL_SSLKEY=$value
        HAVE_SSLKEY=1
        ;;
      sslpassword)
        VAL_SSLPASS=$value
        HAVE_SSLPASS=1
        ;;
      sslsni)
        VAL_SSLSNI=$value
        HAVE_SSLSNI=1
        ;;
      connect_timeout)
        VAL_TIMEOUT=$value
        HAVE_TIMEOUT=1
        ;;
      application_name)
        VAL_APP=$value
        HAVE_APP=1
        ;;
      target_session_attrs)
        VAL_TSA=$value
        HAVE_TSA=1
        ;;
      krbsrvname)
        VAL_KRB=$value
        HAVE_KRB=1
        ;;
      passfile)
        VAL_PASSFILE=$value
        HAVE_PASSFILE=1
        ;;
      *)
        URL_REASON=unsupported
        return 1
        ;;
    esac
  done
}

finish_database_url() {
  local local_host=0
  if [[ "$HAVE_PASSWORD" -eq 1 && -z "$VAL_PASSWORD" ]]; then
    URL_REASON=empty-password
    return 1
  fi
  if [[ "$HAVE_HOST" -ne 1 || -z "$VAL_HOST" ]]; then
    URL_REASON=bad
    return 1
  fi
  if [[ "$HAVE_DB" -ne 1 || ! "$VAL_DB" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    URL_REASON=no-db
    return 1
  fi
  if [[ "$VAL_HOST" == /* ]]; then
    valid_socket_dir "$VAL_HOST" || {
      URL_REASON=bad
      return 1
    }
    local_host=1
  elif [[ "$VAL_HOST" == "0.0.0.0" || "$VAL_HOST" == "::" ]]; then
    URL_REASON=bad
    return 1
  else
    known_db_host "$VAL_HOST" || {
      URL_REASON=bad
      return 1
    }
    if [[ "$VAL_HOST" == "localhost" || "$VAL_HOST" == "127.0.0.1" || "$VAL_HOST" == "::1" ]]; then
      local_host=1
    fi
  fi
  if [[ "$HAVE_PORT" -eq 1 ]]; then
    valid_port "$VAL_PORT" || {
      URL_REASON=bad
      return 1
    }
  fi
  if [[ "$HAVE_SSLMODE" -eq 1 ]]; then
    case "$VAL_SSLMODE" in
      disable | allow | prefer | require | verify-ca | verify-full) ;;
      *)
        URL_REASON=bad
        return 1
        ;;
    esac
    if [[ "$VAL_SSLMODE" == "disable" && "$local_host" -ne 1 ]]; then
      URL_REASON=remote-ssl
      return 1
    fi
  fi
  if [[ "$HAVE_SSLCERT" -ne "$HAVE_SSLKEY" ]]; then
    URL_REASON=ssl-pair
    return 1
  fi
  if [[ "$HAVE_SSLROOT" -eq 1 ]]; then
    if [[ "$VAL_SSLROOT" != "system" ]]; then
      valid_abs_path "$VAL_SSLROOT" || {
        URL_REASON=bad
        return 1
      }
    fi
  fi
  if [[ "$HAVE_SSLCERT" -eq 1 ]]; then
    valid_abs_path "$VAL_SSLCERT" || {
      URL_REASON=bad
      return 1
    }
    valid_abs_path "$VAL_SSLKEY" || {
      URL_REASON=bad
      return 1
    }
  fi
  if [[ "$HAVE_SSLSNI" -eq 1 ]]; then
    case "$VAL_SSLSNI" in
      0 | 1) ;;
      *)
        URL_REASON=bad
        return 1
        ;;
    esac
  fi
  if [[ "$HAVE_TIMEOUT" -eq 1 ]]; then
    [[ "$VAL_TIMEOUT" =~ ^[0-9]+$ && ${#VAL_TIMEOUT} -le 18 ]] || {
      URL_REASON=bad
      return 1
    }
  fi
  if [[ "$HAVE_TSA" -eq 1 ]]; then
    case "$VAL_TSA" in
      any | read-write | read-only | primary | standby | prefer-standby) ;;
      *)
        URL_REASON=bad
        return 1
        ;;
    esac
  fi
  if [[ "$HAVE_PASSFILE" -eq 1 ]]; then
    valid_abs_path "$VAL_PASSFILE" || {
      URL_REASON=bad
      return 1
    }
  fi
  if [[ "$HAVE_APP" -eq 1 && -z "$VAL_APP" ]]; then
    URL_REASON=bad
    return 1
  fi
  if [[ "$HAVE_KRB" -eq 1 && -z "$VAL_KRB" ]]; then
    URL_REASON=bad
    return 1
  fi
  if [[ "$HAVE_SSLPASS" -eq 1 && -z "$VAL_SSLPASS" ]]; then
    URL_REASON=empty-password
    return 1
  fi
  add_param host "$VAL_HOST" || return 1
  if [[ "$HAVE_PORT" -eq 1 ]]; then
    add_param port "$VAL_PORT" || return 1
  fi
  if [[ "$HAVE_USER" -eq 1 ]]; then
    add_param user "$VAL_USER" || return 1
  fi
  if [[ "$HAVE_PASSWORD" -eq 1 ]]; then
    add_param password "$VAL_PASSWORD" || return 1
  fi
  add_param dbname "$VAL_DB" || return 1
  if [[ "$HAVE_SSLMODE" -eq 1 ]]; then
    add_param sslmode "$VAL_SSLMODE" || return 1
  fi
  if [[ "$HAVE_SSLROOT" -eq 1 ]]; then
    add_param sslrootcert "$VAL_SSLROOT" || return 1
  fi
  if [[ "$HAVE_SSLCERT" -eq 1 ]]; then
    add_param sslcert "$VAL_SSLCERT" || return 1
    add_param sslkey "$VAL_SSLKEY" || return 1
  fi
  if [[ "$HAVE_SSLPASS" -eq 1 ]]; then
    add_param sslpassword "$VAL_SSLPASS" || return 1
  fi
  if [[ "$HAVE_SSLSNI" -eq 1 ]]; then
    add_param sslsni "$VAL_SSLSNI" || return 1
  fi
  if [[ "$HAVE_TIMEOUT" -eq 1 ]]; then
    add_param connect_timeout "$VAL_TIMEOUT" || return 1
  fi
  if [[ "$HAVE_APP" -eq 1 ]]; then
    add_param application_name "$VAL_APP" || return 1
  fi
  if [[ "$HAVE_TSA" -eq 1 ]]; then
    add_param target_session_attrs "$VAL_TSA" || return 1
  fi
  if [[ "$HAVE_KRB" -eq 1 ]]; then
    add_param krbsrvname "$VAL_KRB" || return 1
  fi
  if [[ "$HAVE_PASSFILE" -eq 1 ]]; then
    add_param passfile "$VAL_PASSFILE" || return 1
  fi
}

url_reason_message() {
  case "$URL_REASON" in
    ambiguous) printf '%s\n' "DATABASE_URL неоднозначен и не переносится в pg_service.conf" ;;
    unsupported) printf '%s\n' "параметр DATABASE_URL не поддерживается" ;;
    empty-password) printf '%s\n' "пустой пароль в DATABASE_URL не поддерживается" ;;
    remote-ssl) printf '%s\n' "для удалённой базы нельзя использовать sslmode=disable" ;;
    represent) printf '%s\n' "значение DATABASE_URL нельзя записать в pg_service.conf без изменения смысла" ;;
    no-db) printf '%s\n' "в DATABASE_URL нет подходящего имени базы" ;;
    ssl-pair) printf '%s\n' "параметры sslcert и sslkey должны быть заданы вместе" ;;
    *) printf '%s\n' "DATABASE_URL не распознан" ;;
  esac
}

render_service_content() {
  local url=$1 dest=$2 tmp i
  URL_REASON=""
  parse_database_url "$url" || return 1
  tmp=$(mktemp "${dest}.tmp.XXXXXX")
  run_without_update_lock chmod 0600 "$tmp"
  {
    printf '%s\n' "[${SERVICE_NAME}]"
    for i in "${!SVC_KEYS[@]}"; do
      printf '%s=%s\n' "${SVC_KEYS[$i]}" "${SVC_VALS[$i]}"
    done
  } >"$tmp"
  run_without_update_lock mv -f -- "$tmp" "$dest"
  run_without_update_lock chmod 0600 "$dest"
}

migration_is_breaking() {
  local file=$1 line trimmed in_up=0 saw_up=0
  [[ -f "$file" ]] || return 2
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'\r'}
    if [[ "$line" == "-- +goose Up" ]]; then
      in_up=1
      saw_up=1
      continue
    fi
    if [[ "$line" == "-- +goose Down" ]]; then
      in_up=0
      continue
    fi
    if [[ "$in_up" -eq 1 ]]; then
      trimmed=${line#"${line%%[![:space:]]*}"}
      trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
      if [[ "$trimmed" == "-- aexva: breaking" ]]; then
        return 0
      fi
    fi
  done <"$file"
  [[ "$saw_up" -eq 1 ]] || return 2
  return 1
}

assess_group() {
  local line=$1 passwd=$2 name _ gid members user pgid rest api_hit=0 other_hit=0
  IFS=: read -r name _ gid members <<<"$line"
  [[ "$name" == "$DUMP_GROUP" && "$gid" =~ ^[0-9]+$ && "$gid" != "0" ]] || return 4
  [[ -z "$members" ]] || return 1
  while IFS=: read -r user _ _ pgid rest || [[ -n "$user" ]]; do
    [[ -n "$user" ]] || continue
    if [[ "$pgid" == "$gid" ]]; then
      if [[ "$user" == "$API_USER" ]]; then
        api_hit=1
      else
        other_hit=1
      fi
    fi
  done <<<"$passwd"
  if [[ "$api_hit" -eq 1 ]]; then
    return 3
  fi
  if [[ "$other_hit" -eq 1 ]]; then
    return 2
  fi
  return 0
}

pg_dump_category() {
  local file=$1
  if [[ ! -f "$file" ]]; then
    printf '%s\n' "сбой без отдельной категории"
    return 0
  fi
  if run_without_update_lock grep -F -q 'Peer authentication failed' "$file"; then
    printf '%s\n' "peer-аутентификация отклонена"
  elif run_without_update_lock grep -F -q 'password authentication failed' "$file"; then
    printf '%s\n' "пароль базы отклонён"
  elif run_without_update_lock grep -F -q 'Connection refused' "$file"; then
    printf '%s\n' "сервер базы недоступен"
  elif run_without_update_lock grep -F -q 'No such file or directory' "$file"; then
    printf '%s\n' "сокет PostgreSQL не найден"
  elif run_without_update_lock grep -F -q 'timeout expired' "$file" || run_without_update_lock grep -F -q 'Connection timed out' "$file"; then
    printf '%s\n' "истекло время подключения"
  elif run_without_update_lock grep -F -q 'certificate verify failed' "$file" || run_without_update_lock grep -F -q 'SSL error' "$file" || run_without_update_lock grep -F -q 'server does not support SSL' "$file"; then
    printf '%s\n' "ошибка TLS"
  elif run_without_update_lock grep -F -q 'does not exist' "$file"; then
    printf '%s\n' "база не найдена"
  elif run_without_update_lock grep -F -q 'No space left on device' "$file"; then
    printf '%s\n' "не удалось записать дамп"
  else
    printf '%s\n' "сбой без отдельной категории"
  fi
}

text_is_public() {
  local file=$1 secret
  shift
  [[ -f "$file" ]] || return 0
  if run_without_update_lock grep -F -q 'postgres://' "$file" || run_without_update_lock grep -F -q 'postgresql://' "$file" || run_without_update_lock grep -F -q 'password=' "$file"; then
    return 1
  fi
  for secret in "$@"; do
    [[ -n "$secret" ]] || continue
    if run_without_update_lock grep -F -q -e "$secret" "$file"; then
      return 1
    fi
  done
  return 0
}

safe_migration_version() {
  local file=$1 known=$2 token ver last="" name prefix num
  [[ -f "$file" ]] || return 0
  while IFS= read -r token; do
    [[ -n "$token" ]] || continue
    case $'\n'"${known}"$'\n' in
      *$'\n'"${token}"$'\n'*)
        ver=${token%%_*}
        last=$((10#$ver))
        ;;
    esac
  done < <(close_update_lock_if_subshell; grep -oE '[0-9]+_[A-Za-z0-9_]+\.sql' "$file" || true)
  if [[ -z "$last" ]]; then
    while IFS= read -r token; do
      [[ "$token" =~ ^version:[0-9]+$ ]] || continue
      num=${token#version:}
      while IFS= read -r name; do
        [[ -n "$name" ]] || continue
        prefix=${name%%_*}
        [[ "$prefix" =~ ^[0-9]+$ ]] || continue
        if [[ "$((10#$prefix))" -eq "$((10#$num))" ]]; then
          last=$((10#$num))
        fi
      done <<<"$known"
    done < <(close_update_lock_if_subshell; grep -oE 'version:[0-9]+' "$file" || true)
  fi
  printf '%s' "$last"
}

parse_status_output() {
  local file=$1 line first=1 state name
  STATUS_VERSION=""
  STATUS_NAMES=""
  PENDING_NAMES=""
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'\r'}
    [[ -n "$line" ]] || continue
    if [[ "$first" -eq 1 ]]; then
      [[ "$line" =~ ^goose:\ database\ version\ [0-9]+$ ]] || return 1
      STATUS_VERSION=${line##* }
      first=0
      continue
    fi
    if [[ "$line" =~ ^(applied|pending)\ [0-9]+_[A-Za-z0-9_]+\.sql$ ]]; then
      state=${line%% *}
      name=${line#* }
      STATUS_NAMES+="${name}"$'\n'
      if [[ "$state" == pending ]]; then
        PENDING_NAMES+="${name}"$'\n'
      fi
    else
      return 1
    fi
  done <"$file"
  [[ "$first" -eq 0 ]]
}

parse_update_args() {
  ACK=0
  if [[ $# -gt 1 ]]; then
    die "допустим только флаг --acknowledge-breaking"
  fi
  if [[ $# -eq 1 ]]; then
    [[ "$1" == "--acknowledge-breaking" ]] || die "допустим только флаг --acknowledge-breaking"
    ACK=1
  fi
}

# Drop this process's copy of the update lock. The main shell never calls this.
close_update_lock_fd() {
  local fd=${UPDATE_LOCK_FD:-}
  [[ "$fd" =~ ^[0-9]+$ ]] || return 0
  UPDATE_LOCK_FD=""
  eval "exec ${fd}>&-" || true
}

close_update_lock_if_subshell() {
  [[ "${BASH_SUBSHELL:-0}" -gt 0 ]] || return 0
  close_update_lock_fd
}

# Foreground commands are exec'd directly by the main shell and would inherit
# UPDATE_LOCK_FD. Run them from a subshell that closes its copy first.
run_without_update_lock() {
  (
    close_update_lock_fd
    "$@"
  )
}

# Subshells, command substitutions, and background jobs close the lock fd
# before their first command. The main shell keeps the descriptor.
arm_update_lock_children() {
  set -T
  trap 'close_update_lock_if_subshell' DEBUG
}

require_flock() {
  command -v flock >/dev/null 2>&1 || die "flock недоступен"
  exec {UPDATE_LOCK_FD}>"$LOCK_PATH"
  run_without_update_lock chmod 0600 "$LOCK_PATH"
  if ! flock -n "$UPDATE_LOCK_FD"; then
    die "обновление уже выполняется"
  fi
  arm_update_lock_children
}

ensure_dump_group() {
  local line passwd rc
  if ! run_without_update_lock getent group "$DUMP_GROUP" >/dev/null; then
    run_without_update_lock groupadd --system "$DUMP_GROUP"
  fi
  line=$(getent group "$DUMP_GROUP") || die "группа ${DUMP_GROUP} недоступна; состав группы не изменён"
  passwd=$(getent passwd)
  set +e
  assess_group "$line" "$passwd"
  rc=$?
  set -e
  case "$rc" in
    0) ;;
    3) die "группа ${DUMP_GROUP} является первичной группой пользователя ${API_USER}; учётные записи не изменены" ;;
    *) die "группа ${DUMP_GROUP} уже используется или непригодна; состав группы не изменён" ;;
  esac
}

remove_stale_runtime_dirs() {
  local path
  shopt -s nullglob
  for path in /run/aexva-update.* /run/aexva-diag.*; do
    [[ -d "$path" && ! -L "$path" ]] || continue
    run_without_update_lock rm -rf -- "$path"
  done
  shopt -u nullglob
}

mode_bits() {
  local raw
  raw=$(stat -c '%a' "$1")
  printf '%s\n' "$((8#$raw))"
}

env_mode_is_safe() {
  local bits=$1 allowed owner_read
  [[ "$bits" =~ ^[0-9]+$ ]] || return 1
  allowed=$((8#640))
  owner_read=$((8#400))
  (( (bits & ~allowed) == 0 && (bits & owner_read) != 0 ))
}

require_tree() {
  local mode user group bits
  [[ -x "$BIN_PATH" && -f "$BIN_PATH" ]] || die "установленный бинарник не найден"
  [[ -f /etc/systemd/system/aexva-api.service ]] || die "юнит aexva-api не установлен"
  [[ -f "$ENV_FILE" ]] || die "конфигурация Backend не найдена"
  user=$(stat -c '%U' "$ENV_FILE")
  group=$(stat -c '%G' "$ENV_FILE")
  [[ "$user" == "root" && "$group" == "$API_USER" ]] || die "владелец конфигурации Backend не подходит"
  bits=$(mode_bits "$ENV_FILE")
  env_mode_is_safe "$bits" || die "права конфигурации Backend слишком широкие"
  [[ -d "$ENV_DIR" ]] || die "каталог конфигурации не найден"
  user=$(stat -c '%U' "$ENV_DIR")
  group=$(stat -c '%G' "$ENV_DIR")
  mode=$(stat -c '%a' "$ENV_DIR")
  [[ "$user" == "root" && "$group" == "$API_USER" && "$mode" == "750" ]] || die "права каталога конфигурации не подходят"
  [[ -d "$BACKUP_DIR" && -w "$BACKUP_DIR" ]] || die "каталог резервных копий недоступен"
  user=$(stat -c '%U' "$BACKUP_DIR")
  group=$(stat -c '%G' "$BACKUP_DIR")
  mode=$(stat -c '%a' "$BACKUP_DIR")
  [[ "$user" == "root" && "$group" == "root" && "$mode" == "700" ]] || die "права каталога резервных копий не подходят"
  run_without_update_lock getent passwd "$API_USER" >/dev/null || die "пользователь ${API_USER} не найден"
  command -v pg_dump >/dev/null 2>&1 || die "pg_dump не найден"
  command -v pg_restore >/dev/null 2>&1 || die "pg_restore не найден"
  command -v curl >/dev/null 2>&1 || die "curl не найден"
  command -v runuser >/dev/null 2>&1 || die "runuser не найден"
  command -v systemctl >/dev/null 2>&1 || die "systemctl не найден"
  command -v systemd-run >/dev/null 2>&1 || die "systemd-run не найден"
  HTTP_ADDR=$(read_env_value "$ENV_FILE" API_HTTP_ADDR)
  require_loopback_http "$HTTP_ADDR"
  SCAN_URL=$(read_env_value "$ENV_FILE" DATABASE_URL)
  [[ -n "$SCAN_URL" ]] || die "DATABASE_URL не задан"
  if ! parse_database_url "$SCAN_URL"; then
    die "$(url_reason_message)"
  fi
  SCAN_PASSWORD=""
  SCAN_SSL_PASSWORD=""
  if [[ "$HAVE_PASSWORD" -eq 1 ]]; then
    SCAN_PASSWORD=$VAL_PASSWORD
  fi
  if [[ "$HAVE_SSLPASS" -eq 1 ]]; then
    SCAN_SSL_PASSWORD=$VAL_SSLPASS
  fi
}

capture_api() {
  local bin=$1
  shift
  local out=$UPDATE_DIAG_DIR/cmd.out err=$UPDATE_DIAG_DIR/cmd.err rc
  : >"$out"
  : >"$err"
  run_without_update_lock chmod 0600 "$out" "$err"
  set +e
  run_without_update_lock run_api "$ENV_FILE" "$bin" "$@" >"$out" 2>"$err"
  rc=$?
  set -e
  CAPTURE_RC=$rc
  CAPTURE_OUT=$out
  CAPTURE_ERR=$err
}

place_binary() {
  local src=$1 dest=$2 dir staged
  [[ -f "$src" ]] || return 1
  dir=$(dirname -- "$dest")
  [[ -d "$dir" ]] || return 1
  staged=$(mktemp "$dir/.aexva-api.XXXXXX") || return 1
  BIN_STAGED=$staged
  run_without_update_lock cp -f -- "$src" "$staged" || return 1
  run_without_update_lock chown root:root "$staged" || return 1
  run_without_update_lock chmod 0755 "$staged" || return 1
  run_without_update_lock mv -f -- "$staged" "$dest" || return 1
  BIN_STAGED=""
}

rollback_binary() {
  local message=$1
  log "$message"
  if [[ "$BREAKING" -eq 1 ]]; then
    log "применены разрушающие миграции: предыдущий бинарник может не работать с новой схемой. Дамп: ${UPDATE_DUMP}"
  fi
  if ! place_binary "$PREV_PATH" "$BIN_PATH"; then
    die "не удалось вернуть предыдущий бинарник. Дамп: ${UPDATE_DUMP}"
  fi
  run_without_update_lock systemctl reset-failed aexva-api >/dev/null 2>&1 || true
  if ! run_without_update_lock systemctl restart aexva-api; then
    die "предыдущий бинарник возвращён, но служба не запустилась. Дамп: ${UPDATE_DUMP}"
  fi
  if ! update_wait_ready; then
    die "предыдущий бинарник возвращён, но readyz недоступен. Дамп: ${UPDATE_DUMP}"
  fi
  SWITCHED=0
  log "предыдущий бинарник возвращён, служба снова отвечает"
  exit 1
}

update_wait_ready() {
  local attempt=0
  while (( attempt < 30 )); do
    attempt=$((attempt + 1))
    if run_without_update_lock curl -fsS -o /dev/null -- "http://${HTTP_ADDR}/readyz" 2>/dev/null; then
      return 0
    fi
    run_without_update_lock sleep 1
  done
  return 1
}

require_embed_directive() {
  run_without_update_lock grep -F -x '//go:embed *.sql' "$(api_dir)/migrations/fs.go" >/dev/null \
    || die "нельзя подтвердить, что сборка встроит SQL-миграции. Обновление остановлено до резервной копии и до изменения базы"
}

migration_manifest() {
  local dir=$1 name
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    run_without_update_lock sha256sum -- "$dir/$name"
  done < <(close_update_lock_if_subshell; find "$dir" -maxdepth 1 -type f -name '*.sql' -printf '%f\n' | LC_ALL=C sort)
}

sql_names() {
  (
    close_update_lock_fd
    exec find "$1" -maxdepth 1 -type f -name '*.sql' -printf '%f\n'
  ) | (
    close_update_lock_fd
    LC_ALL=C exec sort
  )
}

stage_new_binary() {
  local manifest_before manifest_after
  NEW_BIN=$(mktemp /usr/local/bin/.aexva-api.new.XXXXXX)
  if [[ -n "${AEXVA_API_BIN:-}" ]]; then
    [[ -f "$AEXVA_API_BIN" ]] || die "файл AEXVA_API_BIN не найден"
    run_without_update_lock cp -f -- "$AEXVA_API_BIN" "$NEW_BIN"
    log "используется готовый бинарник AEXVA_API_BIN"
  else
    require_embed_directive
    manifest_before=$(migration_manifest "$(api_dir)/migrations")
    run_without_update_lock require_go
    log "сборка API с GOTOOLCHAIN=local"
    (
      close_update_lock_fd
      cd "$(api_dir)"
      GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -o "$NEW_BIN" ./cmd/api
    )
    manifest_after=$(migration_manifest "$(api_dir)/migrations")
    [[ "$manifest_before" == "$manifest_after" ]] \
      || die "миграции изменились во время сборки. Обновление остановлено до резервной копии и до изменения базы"
  fi
  run_without_update_lock chown root:root "$NEW_BIN"
  run_without_update_lock chmod 0755 "$NEW_BIN"
}

load_migration_names() {
  local name
  MIGRATION_NAMES=""
  if [[ -n "${AEXVA_API_BIN:-}" ]]; then
    return 0
  fi
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    MIGRATION_NAMES+="${name}"$'\n'
  done < <(sql_names "$(api_dir)/migrations")
}

status_names_match_disk() {
  local disk status
  disk=$(sql_names "$(api_dir)/migrations")
  status=$(
    close_update_lock_fd
    printf '%s' "$STATUS_NAMES" | (
      close_update_lock_fd
      exec sed '/^$/d'
    ) | (
      close_update_lock_fd
      LC_ALL=C exec sort
    )
  )
  [[ "$disk" == "$status" ]]
}

review_migrations() {
  local name path rc
  capture_api "$NEW_BIN" migrate status
  if [[ "$CAPTURE_RC" -ne 0 ]] || ! parse_status_output "$CAPTURE_OUT"; then
    die "не удалось прочитать состояние миграций. Обновление остановлено до резервной копии и до изменения базы"
  fi
  [[ "$STATUS_VERSION" =~ ^[0-9]+$ ]] || die "не удалось прочитать версию схемы. Обновление остановлено до резервной копии и до изменения базы"
  if [[ -n "${AEXVA_API_BIN:-}" ]]; then
    if [[ -n "$PENDING_NAMES" ]]; then
      die "AEXVA_API_BIN содержит ожидающие миграции, их состав нельзя подтвердить. Обновление остановлено до резервной копии и до изменения базы. Флаг --acknowledge-breaking это не разрешает"
    fi
    return 0
  fi
  load_migration_names
  if ! status_names_match_disk; then
    die "миграции бинарника не совпадают с файлами исходников. Обновление остановлено до резервной копии и до изменения базы"
  fi
  BREAKING=0
  while IFS= read -r name; do
    [[ -n "$name" ]] || continue
    path="$(api_dir)/migrations/${name}"
    set +e
    migration_is_breaking "$path"
    rc=$?
    set -e
    case "$rc" in
      0) BREAKING=1 ;;
      1) ;;
      *) die "миграция ${name} не содержит секцию Up. Обновление остановлено до резервной копии и до изменения базы" ;;
    esac
  done <<<"$PENDING_NAMES"
  if [[ "$BREAKING" -eq 1 && "$ACK" -ne 1 ]]; then
    die "ожидающая миграция помечена как разрушающая. Повторите запуск с --acknowledge-breaking после проверки резервной копии и плана восстановления. База не изменялась"
  fi
  if [[ "$BREAKING" -eq 1 ]]; then
    log "предупреждение: будут применены разрушающие миграции. Схема автоматически не откатывается. Перед продолжением нужно уже проверить резервную копию и план восстановления"
  fi
}

choose_dump_runner() {
  local probe="${UPDATE_DIAG_DIR}/runner.probe"
  if run_without_update_lock runuser -u "$API_USER" --group="$API_USER" --supp-group="$DUMP_GROUP" -- true >"$probe" 2>&1; then
    DUMP_RUNNER=runuser
    return 0
  fi
  if run_without_update_lock setpriv --reuid="$API_USER" --regid="$API_USER" --clear-groups --groups "${API_USER},${DUMP_GROUP}" -- true >"$probe" 2>&1; then
    DUMP_RUNNER=setpriv
    return 0
  fi
  return 1
}

run_as_dump_user() {
  if [[ "${BASH_SUBSHELL:-0}" -gt 0 ]]; then
    close_update_lock_fd
  fi
  if [[ "$DUMP_RUNNER" == runuser ]]; then
    run_without_update_lock runuser -u "$API_USER" --group="$API_USER" --supp-group="$DUMP_GROUP" -- "$@"
    return
  fi
  run_without_update_lock setpriv --reuid="$API_USER" --regid="$API_USER" --clear-groups --groups "${API_USER},${DUMP_GROUP}" -- "$@"
}

create_exclusive_dump() {
  local dir=$1 stamp=$2 path
  [[ -d "$dir" && -w "$dir" ]] || return 1
  path=$(mktemp "$dir/.aexva-${stamp}.XXXXXX") || return 1
  run_without_update_lock chmod 0600 "$path" || { run_without_update_lock rm -f -- "$path"; return 1; }
  if [[ "$(id -u)" -eq 0 ]]; then
    run_without_update_lock chown root:root "$path" || { run_without_update_lock rm -f -- "$path"; return 1; }
  fi
  printf '%s\n' "$path"
}

publish_exclusive_dump() {
  local dir=$1 stamp=$2 tmp=$3 dest i suffix
  [[ -f "$tmp" && ! -L "$tmp" ]] || return 1
  run_without_update_lock chmod 0600 "$tmp" || return 1
  for i in 0 1 2 3 4 5 6 7; do
    if [[ "$i" -eq 0 ]]; then
      dest="$dir/aexva-${stamp}.dump"
    elif [[ "$i" -eq 1 ]]; then
      dest="$dir/aexva-${stamp}-$$.dump"
    else
      suffix=$(
        close_update_lock_fd
        od -An -N3 -tx1 /dev/urandom 2>/dev/null | (
          close_update_lock_fd
          exec tr -d ' \n'
        ) || true
      )
      [[ -n "$suffix" ]] || suffix="${RANDOM}${i}"
      dest="$dir/aexva-${stamp}-${suffix}.dump"
    fi
    if run_without_update_lock ln -- "$tmp" "$dest" 2>/dev/null; then
      if ! run_without_update_lock chmod 0600 "$dest"; then
        run_without_update_lock rm -f -- "$dest" || true
        return 1
      fi
      run_without_update_lock rm -f -- "$tmp" || true
      printf '%s\n' "$dest"
      return 0
    fi
  done
  return 1
}

discard_dump_temp() {
  local tmp=${UPDATE_DUMP_TMP-}
  if [[ -n "$tmp" && -f "$tmp" && ! -L "$tmp" ]]; then
    case "$tmp" in
      "${BACKUP_DIR}/.aexva-"*) run_without_update_lock rm -f -- "$tmp" ;;
    esac
  fi
  UPDATE_DUMP_TMP=""
}

take_backup() {
  local stamp err rc category tmp final
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  UPDATE_DUMP=""
  UPDATE_DUMP_TMP=""
  UPDATE_DUMP_OK=0
  UPDATE_SVC_DIR=$(mktemp -d /run/aexva-update.XXXXXX)
  run_without_update_lock chmod 0700 "$UPDATE_SVC_DIR"
  run_without_update_lock chown root:root "$UPDATE_SVC_DIR"
  render_service_content "$SCAN_URL" "$UPDATE_SVC_DIR/pg_service.conf" || die "$(url_reason_message)"
  run_without_update_lock chgrp "$DUMP_GROUP" "$UPDATE_SVC_DIR/pg_service.conf"
  run_without_update_lock chmod 0640 "$UPDATE_SVC_DIR/pg_service.conf"
  run_without_update_lock chgrp "$DUMP_GROUP" "$UPDATE_SVC_DIR"
  run_without_update_lock chmod 0710 "$UPDATE_SVC_DIR"
  if ! choose_dump_runner; then
    die "не удалось запустить pg_dump от пользователя ${API_USER}"
  fi
  err="$UPDATE_DIAG_DIR/pg_dump.err"
  tmp=$(create_exclusive_dump "$BACKUP_DIR" "$stamp") || die "не удалось создать файл резервной копии"
  UPDATE_DUMP_TMP=$tmp
  set +e
  set -m
  run_as_dump_user env -i \
    PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    LC_ALL=C \
    LANG=C \
    PGSERVICE="$SERVICE_NAME" \
    PGSERVICEFILE="$UPDATE_SVC_DIR/pg_service.conf" \
    pg_dump --format=custom --no-password \
    >"$tmp" 2>"$err" &
  UPDATE_CHILD=$!
  set +m
  wait "$UPDATE_CHILD"
  rc=$?
  set -e
  UPDATE_CHILD=""
  if [[ "$rc" -ne 0 ]]; then
    category=$(pg_dump_category "$err")
    discard_dump_temp
    die "pg_dump завершился с кодом ${rc}: ${category}"
  fi
  if [[ ! -s "$tmp" ]]; then
    discard_dump_temp
    die "pg_dump завершился с кодом 0: дамп не читается"
  fi
  run_without_update_lock chmod 0600 "$tmp"
  if ! run_without_update_lock pg_restore --list "$tmp" >/dev/null 2>"$UPDATE_DIAG_DIR/restore.err"; then
    discard_dump_temp
    die "дамп не читается"
  fi
  final=$(publish_exclusive_dump "$BACKUP_DIR" "$stamp" "$tmp") || {
    discard_dump_temp
    die "не удалось сохранить резервную копию"
  }
  if [[ -z "$final" || ! -f "$final" || -L "$final" ]]; then
    discard_dump_temp
    die "не удалось сохранить резервную копию"
  fi
  UPDATE_DUMP=$final
  UPDATE_DUMP_TMP=""
  UPDATE_DUMP_OK=1
  log "резервная копия записана: ${UPDATE_DUMP}"
}

migrate_failure_message() {
  local rc=$1 version combined
  combined=$(mktemp "$UPDATE_DIAG_DIR/migrate.XXXXXX")
  run_without_update_lock chmod 0600 "$combined"
  run_without_update_lock cat -- "$CAPTURE_OUT" "$CAPTURE_ERR" >"$combined"
  version=$(safe_migration_version "$combined" "$MIGRATION_NAMES")
  run_without_update_lock rm -f -- "$combined"
  if [[ -n "$version" ]]; then
    printf 'миграция не выполнена, код %s, версия %s. Дамп: %s. Схема могла измениться, автоматического отката нет.' "$rc" "$version" "$UPDATE_DUMP"
  else
    printf 'миграция не выполнена, код %s. Дамп: %s. Схема могла измениться, автоматического отката нет.' "$rc" "$UPDATE_DUMP"
  fi
}

current_check() {
  capture_api "$BIN_PATH" check
  if [[ "$CAPTURE_RC" -ne 0 ]]; then
    die "текущая проверка не пройдена, код ${CAPTURE_RC}. Обновление остановлено до изменений"
  fi
}

run_new_check() {
  capture_api "$BIN_PATH" check
  if [[ "$CAPTURE_RC" -ne 0 ]]; then
    rollback_binary "проверка не пройдена, код ${CAPTURE_RC}. Предыдущий бинарник возвращён. Схема не откатывается. Дамп: ${UPDATE_DUMP}"
  fi
  if ! text_is_public "$CAPTURE_OUT" "$SCAN_URL" "$SCAN_PASSWORD" "$SCAN_SSL_PASSWORD" \
    || ! text_is_public "$CAPTURE_ERR" "$SCAN_URL" "$SCAN_PASSWORD" "$SCAN_SSL_PASSWORD"; then
    log "проверка пройдена; подробности скрыты"
    return 0
  fi
  log "проверка пройдена"
}

update_main() {
  umask 077
  trap cleanup_update EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  require_root
  require_ubuntu
  parse_update_args "$@"
  require_flock
  ensure_dump_group
  remove_stale_runtime_dirs
  unset DATABASE_URL PGPASSWORD PGPASSFILE PGHOST PGUSER PGDATABASE PGSERVICE PGSERVICEFILE || true
  require_tree
  UPDATE_DIAG_DIR=$(mktemp -d /run/aexva-diag.XXXXXX)
  run_without_update_lock chmod 0700 "$UPDATE_DIAG_DIR"
  run_without_update_lock chown root:root "$UPDATE_DIAG_DIR"
  current_check
  stage_new_binary
  review_migrations
  take_backup
  if ! place_binary "$BIN_PATH" "$PREV_PATH"; then
    die "не удалось сохранить предыдущий бинарник. Действующая версия не заменена"
  fi
  if ! place_binary "$NEW_BIN" "$BIN_PATH"; then
    die "не удалось установить новый бинарник. Действующая версия не заменена"
  fi
  SWITCHED=1
  capture_api "$BIN_PATH" migrate up
  if [[ "$CAPTURE_RC" -ne 0 ]]; then
    rollback_binary "$(migrate_failure_message "$CAPTURE_RC")"
  fi
  run_new_check
  run_without_update_lock systemctl reset-failed aexva-api >/dev/null 2>&1 || true
  if ! run_without_update_lock systemctl restart aexva-api; then
    rollback_binary "служба не перезапустилась. Предыдущий бинарник возвращён. Дамп: ${UPDATE_DUMP}"
  fi
  if ! update_wait_ready; then
    rollback_binary "readyz недоступен. Предыдущий бинарник возвращён. Дамп: ${UPDATE_DUMP}"
  fi
  log "обновление завершено. Дамп: ${UPDATE_DUMP}. Предыдущий бинарник: ${PREV_PATH}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  update_main "$@"
fi
