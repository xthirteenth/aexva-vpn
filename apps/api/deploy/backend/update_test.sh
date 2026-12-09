#!/usr/bin/env bash
# Classifier tests for the backend updater. They do not install or update anything.
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/update.sh"

failures=0
passed=0

pass() {
  passed=$((passed + 1))
}

fail() {
  printf 'FAIL %s\n' "$1" >&2
  failures=$((failures + 1))
}

expect_service() {
  local name=$1 url=$2 dest expected rc
  shift 2
  dest=$(mktemp)
  expected=$(mktemp)
  rm -f -- "$dest"
  chmod 0600 "$expected"
  printf '%s\n' "$@" >"$expected"
  set +e
  render_service_content "$url" "$dest"
  rc=$?
  set -e
  if [[ "$rc" -ne 0 || ! -f "$dest" ]]; then
    fail "${name} rejected:${URL_REASON}"
  elif cmp -s "$dest" "$expected"; then
    pass
  else
    fail "${name} bytes $(sha256sum "$dest" "$expected" | awk '{print $1}' | paste -sd/ -)"
  fi
  rm -f -- "$dest" "$expected"
}

expect_reject() {
  local name=$1 url=$2 reason=$3 dest rc
  dest=$(mktemp)
  rm -f -- "$dest"
  set +e
  render_service_content "$url" "$dest"
  rc=$?
  set -e
  if [[ "$rc" -ne 0 && "$URL_REASON" == "$reason" && ! -e "$dest" ]]; then
    pass
  else
    fail "${name} rc=${rc} reason=${URL_REASON}"
  fi
  rm -f -- "$dest" "${dest}.tmp."*
}

expect_break() {
  local name=$1 file=$2 want=$3 rc
  set +e
  migration_is_breaking "$file"
  rc=$?
  set -e
  if [[ "$rc" -eq "$want" ]]; then
    pass
  else
    fail "${name} rc=${rc}"
  fi
}

expect_group() {
  local name=$1 line=$2 passwd=$3 want=$4 rc
  set +e
  assess_group "$line" "$passwd"
  rc=$?
  set -e
  if [[ "$rc" -eq "$want" ]]; then
    pass
  else
    fail "${name} rc=${rc}"
  fi
}

expect_service "local socket" \
  "postgres://aexva-api@/aexva?host=/var/run/postgresql" \
  "[aexva-update]" \
  "host=/var/run/postgresql" \
  "user=aexva-api" \
  "dbname=aexva"

expect_service "ipv6 loopback" \
  "postgres://aexva-api@[::1]/aexva" \
  "[aexva-update]" \
  "host=::1" \
  "user=aexva-api" \
  "dbname=aexva"

expect_service "ipv4 port" \
  "postgres://aexva-api@127.0.0.1:5432/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "port=5432" \
  "user=aexva-api" \
  "dbname=aexva"

expect_service "query host overrides authority" \
  "postgres://aexva-api@127.0.0.1/aexva?host=localhost" \
  "[aexva-update]" \
  "host=localhost" \
  "user=aexva-api" \
  "dbname=aexva"

expect_service "percent-decoded password" \
  "postgres://user:p%61ss@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "password=pass" \
  "dbname=aexva"

expect_service "encoded special password" \
  "postgres://user:a%26b%3Dc%23d%2Be@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "password=a&b=c#d+e" \
  "dbname=aexva"

expect_service "backslash once" \
  "postgres://user:a%5Cb@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  'password=a\b' \
  "dbname=aexva"

expect_service "two backslashes" \
  "postgres://user:a%5C%5Cb@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  'password=a\\b' \
  "dbname=aexva"

expect_service "percent decoded once" \
  "postgres://user:a%255Cb@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "password=a%5Cb" \
  "dbname=aexva"

expect_service "leading space" \
  "postgres://user:%20secret@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "password= secret" \
  "dbname=aexva"

expect_service "quotes" \
  "postgres://user:a%27b%22c@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "password=a'b\"c" \
  "dbname=aexva"

expect_service "hash semicolon equals" \
  "postgres://user:a%23b%3Bc%3Dd@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "password=a#b;c=d" \
  "dbname=aexva"

expect_service "hash is not a comment" \
  "postgres://user:foo%20%23bar@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "password=foo #bar" \
  "dbname=aexva"

expect_service "plus in userinfo" \
  "postgres://user:a+b@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "password=a+b" \
  "dbname=aexva"

expect_service "local sslmode disable" \
  "postgres://user@localhost/aexva?sslmode=disable" \
  "[aexva-update]" \
  "host=localhost" \
  "user=user" \
  "dbname=aexva" \
  "sslmode=disable"

expect_service "remote parameters" \
  "postgres://user@db.example.com/aexva?sslmode=require&connect_timeout=007&application_name=aexva%20api" \
  "[aexva-update]" \
  "host=db.example.com" \
  "user=user" \
  "dbname=aexva" \
  "sslmode=require" \
  "connect_timeout=007" \
  "application_name=aexva api"

expect_service "client certificates" \
  "postgres://user@db.example.com/aexva?sslmode=verify-full&sslrootcert=%2Fetc%2Fssl%2Fca.pem&sslcert=%2Fetc%2Fssl%2Fcert.pem&sslkey=%2Fetc%2Fssl%2Fkey.pem&sslpassword=key%20pass" \
  "[aexva-update]" \
  "host=db.example.com" \
  "user=user" \
  "dbname=aexva" \
  "sslmode=verify-full" \
  "sslrootcert=/etc/ssl/ca.pem" \
  "sslcert=/etc/ssl/cert.pem" \
  "sslkey=/etc/ssl/key.pem" \
  "sslpassword=key pass"

expect_service "embedded carriage return" \
  "postgres://user:a%0db@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  $'password=a\rb' \
  "dbname=aexva"

expect_service "query dbname overrides path" \
  "postgres://user@127.0.0.1/other?dbname=aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "dbname=aexva"

expect_service "postgresql scheme" \
  "postgresql://user@127.0.0.1/aexva" \
  "[aexva-update]" \
  "host=127.0.0.1" \
  "user=user" \
  "dbname=aexva"

expect_reject "remote sslmode disable" "postgres://user@db.example.com/aexva?sslmode=disable" remote-ssl
expect_reject "empty authority password" "postgres://user:@127.0.0.1/aexva" empty-password
expect_reject "empty query password" "postgres://user@127.0.0.1/aexva?password=" empty-password
expect_reject "plus in query" "postgres://user@127.0.0.1/aexva?sslmode=require+x" ambiguous
expect_reject "duplicate key" "postgres://user@127.0.0.1/aexva?sslmode=require&sslmode=disable" ambiguous
expect_reject "ssl alias" "postgres://user@127.0.0.1/aexva?ssl=true" unsupported
expect_reject "sslcert without sslkey" "postgres://user@127.0.0.1/aexva?sslcert=/etc/ssl/cert.pem" ssl-pair
expect_reject "several hosts" "postgres://user@h1,h2/aexva" ambiguous
expect_reject "two at signs" "postgres://user:a@b@127.0.0.1/aexva" ambiguous
expect_reject "hash fragment" "postgres://user@127.0.0.1/aexva#sslmode=require" bad
expect_reject "encoded nul" "postgres://user:a%00b@127.0.0.1/aexva" bad
expect_reject "broken percent" "postgres://user:a%2@127.0.0.1/aexva" bad
expect_reject "keyword form" "host=/var/run/postgresql user=aexva-api dbname=aexva" bad
expect_reject "backend options" "postgres://user@127.0.0.1/aexva?options=-csearch_path%3Dpublic" unsupported
expect_reject "channel binding" "postgres://user@127.0.0.1/aexva?channel_binding=require" unsupported
expect_reject "trailing space" "postgres://user:secret%20@127.0.0.1/aexva" represent
expect_reject "trailing tab" "postgres://user:secret%09@127.0.0.1/aexva" represent
expect_reject "trailing vertical tab" "postgres://user:secret%0b@127.0.0.1/aexva" represent
expect_reject "trailing form feed" "postgres://user:secret%0c@127.0.0.1/aexva" represent
expect_reject "trailing carriage return" "postgres://user:secret%0d@127.0.0.1/aexva" represent
expect_reject "newline" "postgres://user:a%0ab@127.0.0.1/aexva" represent
expect_reject "any address" "postgres://user@0.0.0.0/aexva" bad
expect_reject "unspecified ipv6" "postgres://user@[::]/aexva" bad
expect_reject "dotdot socket" "postgres://user@/aexva?host=/tmp/../etc" bad
expect_reject "port zero" "postgres://user@127.0.0.1:0/aexva" bad
expect_reject "port too high" "postgres://user@127.0.0.1:65536/aexva" bad
expect_reject "negative timeout" "postgres://user@127.0.0.1/aexva?connect_timeout=-1" bad
expect_reject "relative passfile" "postgres://user@127.0.0.1/aexva?passfile=secret.pgpass" bad
expect_reject "raw backslash" 'postgres://user:a\b@127.0.0.1/aexva' bad

work=$(mktemp -d)
cat >"$work/break.sql" <<'EOF'
-- +goose Up
-- aexva: breaking
CREATE TABLE example (id int);
-- +goose Down
DROP TABLE example;
EOF
cat >"$work/down-only.sql" <<'EOF'
-- +goose Up
CREATE TABLE example (id int);
-- +goose Down
-- aexva: breaking
DROP TABLE example;
EOF
{
  printf '%s\n' '-- +goose Up'
  printf '%s\n' '  -- aexva: breaking  '
  printf '%s\n' 'CREATE TABLE example (id int);'
  printf '%s\n' '-- +goose Down'
} >"$work/spaced.sql"
cat >"$work/plain.sql" <<'EOF'
-- +goose Up
CREATE TABLE example (id int);
-- +goose Down
DROP TABLE example;
EOF
printf '%s\n' 'CREATE TABLE example (id int);' >"$work/no-up.sql"
expect_break "breaking marker" "$work/break.sql" 0
expect_break "marker in down is ignored" "$work/down-only.sql" 1
expect_break "marker with surrounding spaces" "$work/spaced.sql" 0
expect_break "ordinary migration" "$work/plain.sql" 1
expect_break "missing up section" "$work/no-up.sql" 2

expect_group "empty group" "aexva-pgdump:x:150:" $'root:x:0:0:root:/root:/bin/bash\naexva-api:x:999:999::/nonexistent:/usr/sbin/nologin' 0
expect_group "supplementary member" "aexva-pgdump:x:150:aexva-api" $'aexva-api:x:999:999::/nonexistent:/usr/sbin/nologin' 1
expect_group "other primary group" "aexva-pgdump:x:150:" $'bob:x:2:150::/:/usr/sbin/nologin' 2
expect_group "api primary group" "aexva-pgdump:x:150:" $'aexva-api:x:999:150::/nonexistent:/usr/sbin/nologin' 3
expect_group "gid zero" "aexva-pgdump:x:0:" "" 4

secret_file=$(mktemp)
chmod 0600 "$secret_file"
printf '%s\n' 'postgres://user:supersecret@db.example.com/aexva' 'password authentication failed for user "user"' >"$secret_file"
category=$(pg_dump_category "$secret_file")
if [[ "$category" == "пароль базы отклонён" && "$category" != *supersecret* && "$category" != *postgres://* ]]; then
  pass
else
  fail "password category leaked"
fi
printf '%s\n' 'connection to server on socket "/var/run/postgresql/.s.PGSQL.5432" failed: FATAL: Peer authentication failed for user "aexva-api"' >"$secret_file"
if [[ "$(pg_dump_category "$secret_file")" == "peer-аутентификация отклонена" ]]; then
  pass
else
  fail "peer category"
fi
printf '%s\n' 'could not connect to server: Connection refused' >"$secret_file"
if [[ "$(pg_dump_category "$secret_file")" == "сервер базы недоступен" ]]; then
  pass
else
  fail "refused category"
fi
printf '%s\n' 'No such file or directory' >"$secret_file"
if [[ "$(pg_dump_category "$secret_file")" == "сокет PostgreSQL не найден" ]]; then
  pass
else
  fail "socket category"
fi

printf '%s\n' 'postgres://user:supersecret@db.example.com/aexva failed near 0007_new.sql and 9999_x.sql' >"$secret_file"
version=$(safe_migration_version "$secret_file" $'0007_new.sql\n')
if [[ "$version" == "7" ]]; then
  pass
else
  fail "migration version ${version}"
fi
version=$(safe_migration_version "$secret_file" "")
if [[ -z "$version" ]]; then
  pass
else
  fail "unknown migration version ${version}"
fi
version_file=$(mktemp)
printf '%s\n' 'api: partial migration error (type:sql,version:7): ERROR: syntax error at or near "NOT" (SQLSTATE 42601)' >"$version_file"
version=$(safe_migration_version "$version_file" $'0007_new.sql\n')
if [[ "$version" == "7" ]]; then
  pass
else
  fail "sanitized migration version ${version}"
fi
version=$(safe_migration_version "$version_file" "")
if [[ -z "$version" ]]; then
  pass
else
  fail "sanitized version without a known migration ${version}"
fi
printf '%s\n' 'version:9999' >"$version_file"
version=$(safe_migration_version "$version_file" $'0007_new.sql\n')
if [[ -z "$version" ]]; then
  pass
else
  fail "unrelated migration version ${version}"
fi
rm -f "$version_file"
if text_is_public "$secret_file" "supersecret"; then
  fail "secret text treated as public"
else
  pass
fi

status_file=$(mktemp)
printf '%s\n' 'goose: database version 6' 'applied 0001_users_auth.sql' 'pending 0007_new.sql' >"$status_file"
if parse_status_output "$status_file" && [[ "$STATUS_VERSION" == "6" && "$PENDING_NAMES" == $'0007_new.sql\n' ]]; then
  pass
else
  fail "status parse"
fi
printf '%s\n' 'goose: database version 6' 'mystery 0001_users_auth.sql' >"$status_file"
if parse_status_output "$status_file"; then
  fail "status accepted an unknown state"
else
  pass
fi

parse_update_args
if [[ "$ACK" -eq 0 ]]; then
  pass
else
  fail "default flag"
fi
parse_update_args --acknowledge-breaking
if [[ "$ACK" -eq 1 ]]; then
  pass
else
  fail "acknowledge flag"
fi
set +e
bad_args=$(parse_update_args --nope 2>&1)
bad_rc=$?
set -e
if [[ "$bad_rc" -ne 0 && "$bad_args" != *postgres://* && "$bad_args" == *"--acknowledge-breaking"* ]]; then
  pass
else
  fail "bad flag"
fi

if grep -F -x '//go:embed *.sql' "$here/../../migrations/fs.go" >/dev/null; then
  pass
else
  fail "embed directive drifted"
fi

expect_env_mode() {
  local name=$1 octal=$2 want=$3 rc
  set +e
  env_mode_is_safe "$((8#$octal))"
  rc=$?
  set -e
  if [[ "$rc" -eq "$want" ]]; then
    pass
  else
    fail "${name} rc=${rc}"
  fi
}

expect_env_mode "env mode 0640" 640 0
expect_env_mode "env mode 0600" 600 0
expect_env_mode "env mode 0644" 644 1
expect_env_mode "env mode 0660" 660 1
expect_env_mode "env mode 0750" 750 1
expect_env_mode "env mode setuid" 4640 1
expect_env_mode "env mode setgid" 2640 1
expect_env_mode "env mode sticky" 1640 1

file_mode() {
  if stat -c '%a' "$1" >/dev/null 2>&1; then
    stat -c '%a' "$1"
  else
    stat -f '%OLp' "$1"
  fi
}

dump_dir=$(mktemp -d)
dump_stamp=20260101T000000Z
kept="$dump_dir/aexva-${dump_stamp}.dump"
printf 'preserved-backup' >"$kept"
chmod 0640 "$kept"
kept_hash=$(sha256sum -- "$kept" | awk '{print $1}')
kept_mode=$(file_mode "$kept")
old_backup_dir=$BACKUP_DIR
BACKUP_DIR=$dump_dir
UPDATE_DUMP=""
UPDATE_DUMP_TMP=""
UPDATE_DUMP_OK=0
dump_tmp=$(create_exclusive_dump "$dump_dir" "$dump_stamp")
UPDATE_DUMP_TMP=$dump_tmp
if [[ -f "$dump_tmp" && "$dump_tmp" != "$kept" && "$(file_mode "$dump_tmp")" == "600" ]]; then
  pass
else
  fail "exclusive dump temp"
fi
printf 'partial-dump' >"$dump_tmp"
discard_dump_temp
if [[ ! -e "$dump_tmp" && -f "$kept" && "$(cat -- "$kept")" == "preserved-backup" \
  && "$(sha256sum -- "$kept" | awk '{print $1}')" == "$kept_hash" \
  && "$(file_mode "$kept")" == "$kept_mode" ]]; then
  pass
else
  fail "pg_dump failure removed or changed an existing backup"
fi
UPDATE_DUMP=$kept
UPDATE_DUMP_OK=0
UPDATE_DUMP_TMP=""
discard_dump_temp
if [[ -f "$kept" && "$(cat -- "$kept")" == "preserved-backup" && "$(file_mode "$kept")" == "$kept_mode" ]]; then
  pass
else
  fail "cleanup deleted an existing backup"
fi
dump_tmp=$(create_exclusive_dump "$dump_dir" "$dump_stamp")
printf 'fresh-dump' >"$dump_tmp"
published=$(publish_exclusive_dump "$dump_dir" "$dump_stamp" "$dump_tmp")
if [[ -f "$published" && "$published" != "$kept" && "$(cat -- "$published")" == "fresh-dump" \
  && "$(file_mode "$published")" == "600" && "$(cat -- "$kept")" == "preserved-backup" \
  && "$(file_mode "$kept")" == "$kept_mode" && ! -e "$dump_tmp" ]]; then
  pass
else
  fail "publish changed an existing backup"
fi
exhaust_dir=$(mktemp -d)
exhaust_kept="$exhaust_dir/aexva-${dump_stamp}.dump"
printf 'preserved-backup' >"$exhaust_kept"
chmod 0640 "$exhaust_kept"
exhaust_hash=$(sha256sum -- "$exhaust_kept" | awk '{print $1}')
exhaust_mode=$(file_mode "$exhaust_kept")
BACKUP_DIR=$exhaust_dir
exhaust_tmp=$(create_exclusive_dump "$exhaust_dir" "$dump_stamp")
printf 'unfinished-dump' >"$exhaust_tmp"
UPDATE_DUMP_TMP=$exhaust_tmp
UPDATE_DUMP_OK=0
set +e
exhaust_out=$(
  # shellcheck disable=SC2329
  ln() { return 1; }
  publish_exclusive_dump "$exhaust_dir" "$dump_stamp" "$exhaust_tmp"
)
exhaust_rc=$?
set -e
if [[ "$exhaust_rc" -ne 0 ]]; then
  discard_dump_temp
fi
exhaust_left=$(find "$exhaust_dir" -name '.aexva-*' -print)
if [[ "$exhaust_rc" -ne 0 && -z "$exhaust_out" && ! -e "$exhaust_tmp" && -z "$exhaust_left" \
  && "$(cat -- "$exhaust_kept")" == "preserved-backup" \
  && "$(sha256sum -- "$exhaust_kept" | awk '{print $1}')" == "$exhaust_hash" \
  && "$(file_mode "$exhaust_kept")" == "$exhaust_mode" ]]; then
  pass
else
  fail "exhausted publish kept a temp or changed an existing backup"
fi

chmod_dir=$(mktemp -d)
chmod_kept="$chmod_dir/aexva-${dump_stamp}.dump"
printf 'preserved-backup' >"$chmod_kept"
chmod 0640 "$chmod_kept"
chmod_hash=$(sha256sum -- "$chmod_kept" | awk '{print $1}')
chmod_mode=$(file_mode "$chmod_kept")
BACKUP_DIR=$chmod_dir
chmod_tmp=$(create_exclusive_dump "$chmod_dir" "$dump_stamp")
printf 'chmod-dump' >"$chmod_tmp"
chmod_dest="$chmod_dir/aexva-${dump_stamp}-$$.dump"
UPDATE_DUMP_TMP=$chmod_tmp
UPDATE_DUMP_OK=0
set +e
chmod_out=$(
  # shellcheck disable=SC2329
  chmod() {
    if [[ "$1" == 0600 && "$2" == "$chmod_dest" ]]; then
      return 1
    fi
    command chmod "$@"
  }
  publish_exclusive_dump "$chmod_dir" "$dump_stamp" "$chmod_tmp"
)
chmod_rc=$?
set -e
if [[ "$chmod_rc" -ne 0 ]]; then
  discard_dump_temp
fi
if [[ "$chmod_rc" -ne 0 && -z "$chmod_out" && ! -e "$chmod_tmp" && ! -e "$chmod_dest" \
  && "$(cat -- "$chmod_kept")" == "preserved-backup" \
  && "$(sha256sum -- "$chmod_kept" | awk '{print $1}')" == "$chmod_hash" \
  && "$(file_mode "$chmod_kept")" == "$chmod_mode" ]]; then
  pass
else
  fail "chmod after link left a published file or changed an existing backup"
fi

BACKUP_DIR=$old_backup_dir
rm -rf -- "$dump_dir" "$exhaust_dir" "$chmod_dir"

try_exclusive_lock() {
  python3 - "$1" << 'PY'
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    raise SystemExit(1)
PY
}

# Parent holds the lock. A child started the way capture_api starts systemd-run
# keeps running after the parent is killed, and a new process can take the lock.
lock_dir=$(mktemp -d)
capture_lock="$lock_dir/capture.lock"
capture_updater="$lock_dir/capture.updater"
capture_child="$lock_dir/capture.child"
bash -c '
  source "$1"
  exec {UPDATE_LOCK_FD}>"$2"
  python3 -c "import fcntl; fcntl.flock(${UPDATE_LOCK_FD}, fcntl.LOCK_EX | fcntl.LOCK_NB)"
  arm_update_lock_children
  set -m
  run_without_update_lock sleep 30 &
  echo "$!" >"$4"
  echo "$BASHPID" >"$3"
  while true; do
    :
  done
' bash "$here/update.sh" "$capture_lock" "$capture_updater" "$capture_child" &
capture_holder=$!
disown "$capture_holder" 2>/dev/null || true
capture_ready=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do
  if [[ -s "$capture_updater" && -s "$capture_child" ]]; then
    capture_ready=1
    break
  fi
  sleep 0.4
done
capture_updater_pid=$(cat "$capture_updater" 2>/dev/null || true)
capture_child_pid=$(cat "$capture_child" 2>/dev/null || true)
capture_held=0
if [[ "$capture_ready" -eq 1 ]] && kill -0 "$capture_updater_pid" 2>/dev/null \
  && kill -0 "$capture_child_pid" 2>/dev/null && ! try_exclusive_lock "$capture_lock"; then
  capture_held=1
fi
if [[ "$capture_updater_pid" =~ ^[0-9]+$ ]]; then
  kill -9 "$capture_updater_pid" 2>/dev/null || true
fi
read -r -t 0.2 || true
if [[ "$capture_held" -eq 1 ]] && kill -0 "$capture_child_pid" 2>/dev/null \
  && try_exclusive_lock "$capture_lock"; then
  pass
else
  fail "capture child kept the update lock after the updater was killed"
fi
if [[ "$capture_child_pid" =~ ^[0-9]+$ ]]; then
  kill -9 -- "-${capture_child_pid}" 2>/dev/null || true
fi
kill -9 "$capture_holder" 2>/dev/null || true

# The pg_dump child is a background shell. It must drop the lock before pg_dump.
dump_lock="$lock_dir/dump.lock"
dump_updater="$lock_dir/dump.updater"
dump_child="$lock_dir/dump.child"
bash -c '
  source "$1"
  exec {UPDATE_LOCK_FD}>"$2"
  python3 -c "import fcntl; fcntl.flock(${UPDATE_LOCK_FD}, fcntl.LOCK_EX | fcntl.LOCK_NB)"
  arm_update_lock_children
  DUMP_RUNNER=runuser
  runuser() { sleep 30; }
  set -m
  run_as_dump_user true &
  echo "$!" >"$4"
  echo "$BASHPID" >"$3"
  while true; do
    :
  done
' bash "$here/update.sh" "$dump_lock" "$dump_updater" "$dump_child" &
dump_holder=$!
disown "$dump_holder" 2>/dev/null || true
dump_ready=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do
  if [[ -s "$dump_updater" && -s "$dump_child" ]]; then
    dump_ready=1
    break
  fi
  sleep 0.4
done
dump_updater_pid=$(cat "$dump_updater" 2>/dev/null || true)
dump_child_pid=$(cat "$dump_child" 2>/dev/null || true)
dump_held=0
if [[ "$dump_ready" -eq 1 ]] && kill -0 "$dump_updater_pid" 2>/dev/null \
  && kill -0 "$dump_child_pid" 2>/dev/null && ! try_exclusive_lock "$dump_lock"; then
  dump_held=1
fi
if [[ "$dump_updater_pid" =~ ^[0-9]+$ ]]; then
  kill -9 "$dump_updater_pid" 2>/dev/null || true
fi
read -r -t 0.2 || true
if [[ "$dump_held" -eq 1 ]] && kill -0 "$dump_child_pid" 2>/dev/null \
  && try_exclusive_lock "$dump_lock"; then
  pass
else
  fail "pg_dump child kept the update lock after the updater was killed"
fi
if [[ "$dump_child_pid" =~ ^[0-9]+$ ]]; then
  kill -9 -- "-${dump_child_pid}" 2>/dev/null || true
fi
kill -9 "$dump_holder" 2>/dev/null || true
rm -rf -- "$lock_dir"

rm -rf -- "$work" "$secret_file" "$status_file"
printf 'update_test: %s passed, %s failed\n' "$passed" "$failures"
[[ "$failures" -eq 0 ]]
