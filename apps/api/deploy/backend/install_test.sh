#!/usr/bin/env bash
# Classifier tests for the backend installer. They do not install anything.
set -euo pipefail

here=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck disable=SC1091
source "$here/install.sh"

failures=0
passed=0

pass() {
  passed=$((passed + 1))
}

fail() {
  printf 'FAIL %s\n' "$1" >&2
  failures=$((failures + 1))
}

classify() {
  local url=$1 err
  err=$(mktemp)
  set +e
  CLASS_OUT=$(url_class "$url" 2>"$err")
  CLASS_RC=$?
  set -e
  CLASS_ERR=$(cat "$err")
  rm -f -- "$err"
  CLASS_OUT=${CLASS_OUT//$'\n'/}
}

assert_class() {
  local name=$1 url=$2 want=$3 secret=${4:-}
  classify "$url"
  if [[ "$CLASS_RC" -eq 0 && "$CLASS_OUT" == "$want" ]]; then
    pass
  else
    fail "$name"
  fi
  if [[ -n "$secret" && ( "$CLASS_OUT" == *"$secret"* || "$CLASS_ERR" == *"$secret"* ) ]]; then
    fail "$name secret"
  fi
}

assert_reject() {
  local name=$1 url=$2 secret=${3:-} message=${4:-DATABASE_URL не распознан}
  classify "$url"
  if [[ "$CLASS_RC" -ne 0 && "$CLASS_ERR" == *"$message"* ]]; then
    pass
  else
    fail "$name"
  fi
  if [[ "$CLASS_OUT" == *postgres://* || "$CLASS_ERR" == *postgres://* ]]; then
    fail "$name url"
  fi
  if [[ -n "$secret" && ( "$CLASS_OUT" == *"$secret"* || "$CLASS_ERR" == *"$secret"* ) ]]; then
    fail "$name secret"
  fi
}

assert_http() {
  local name=$1 addr=$2 ok=$3
  if loopback_http_addr "$addr"; then
    if [[ "$ok" -eq 1 ]]; then pass; else fail "$name"; fi
  else
    if [[ "$ok" -eq 0 ]]; then pass; else fail "$name"; fi
  fi
}

assert_http_message() {
  local addr=$1 err rc
  err=$(mktemp)
  set +e
  (require_loopback_http "$addr") >"$err" 2>&1
  rc=$?
  set -e
  if [[ "$rc" -ne 0 ]] && grep -F -q "127.0.0.1, localhost или ::1" "$err" && ! grep -F -q -- "$addr" "$err"; then
    pass
  else
    fail "http message"
  fi
  rm -f -- "$err"
}

assert_class "socket" "postgres://aexva-api@/aexva?host=/var/run/postgresql" local
assert_class "socket-run" "postgresql://aexva-api@/aexva?host=/run/postgresql" local
assert_class "socket-tmp" "postgres://aexva-api@/aexva?sslmode=disable&host=/tmp/pg" local
assert_class "default-url" "$LOCAL_URL" local
assert_class "localhost" "postgres://aexva-api@localhost/aexva" local
assert_class "localhost-port" "postgres://aexva-api@localhost:5432/aexva" local
assert_class "ipv4-loopback" "postgres://aexva-api@127.0.0.1:5432/aexva?sslmode=disable" local
assert_class "ipv6-loopback" "postgres://aexva-api@[::1]:5432/aexva" local
assert_class "ipv6-loopback-disable" "postgres://aexva-api@[::1]/aexva?sslmode=disable" local
assert_class "remote-ipv4" "postgres://aexva:AEXVA_REMOTE_SECRET_9f3c@203.0.113.10:5432/aexva?sslmode=require" remote AEXVA_REMOTE_SECRET_9f3c
assert_class "remote-ipv6" "postgres://aexva@[2001:db8::10]:5432/aexva?sslmode=verify-full" remote
assert_class "remote-name" "postgresql://aexva@db.example.com:5432/aexva?sslmode=require" remote
assert_class "query-host-overrides-loopback" "postgres://aexva@127.0.0.1/aexva?host=203.0.113.10&sslmode=require" remote
assert_class "query-host-name" "postgres://aexva-api@/aexva?host=db.internal&sslmode=require" remote

assert_reject "empty-host" "postgres://aexva-api@/aexva"
assert_reject "empty-host-secret" "postgres://aexva:AEXVA_REMOTE_SECRET_9f3c@/aexva" AEXVA_REMOTE_SECRET_9f3c
assert_reject "remote-disable" "postgres://aexva:AEXVA_REMOTE_SECRET_9f3c@203.0.113.10:5432/aexva?sslmode=disable" AEXVA_REMOTE_SECRET_9f3c "для удалённой базы нельзя использовать sslmode=disable"
assert_reject "relative-socket" "postgres://aexva-api@/aexva?host=./sock"
assert_reject "root-socket" "postgres://aexva-api@/aexva?host=/"
assert_reject "dotdot-socket" "postgres://aexva-api@/aexva?host=/tmp/../etc"
assert_reject "scheme" "http://127.0.0.1/aexva"
assert_reject "empty" ""
assert_reject "newline" $'postgres://aexva-api@localhost:5432/aexva\nsecret'
assert_reject "bad-ipv4" "postgres://aexva@999.1.1.1:5432/aexva"
assert_reject "bad-ipv6" "postgres://aexva@[gggg::1]:5432/aexva"
assert_reject "unclosed-ipv6" "postgres://aexva@[::1:5432/aexva"
assert_reject "port-zero" "postgres://aexva@localhost:0/aexva"
assert_reject "port-high" "postgres://aexva@localhost:65536/aexva"
assert_reject "no-database" "postgres://aexva@localhost"
assert_reject "duplicate-host" "postgres://127.0.0.1/aexva?host=/var/run/postgresql&host=/tmp"
assert_reject "unspecified-v4" "postgres://aexva@0.0.0.0:5432/aexva"
assert_reject "unspecified-v6" "postgres://aexva@[::]:5432/aexva"

assert_http "http-v4" "127.0.0.1:8080" 1
assert_http "http-name" "localhost:80" 1
assert_http "http-v6" "[::1]:8080" 1
assert_http "http-any-v4" "0.0.0.0:8080" 0
assert_http "http-any-v6" "[::]:8080" 0
assert_http "http-external-ip" "192.0.2.10:8080" 0
assert_http "http-external-name" "db.example.com:8080" 0
assert_http "http-empty-host" ":8080" 0
assert_http "http-no-port" "127.0.0.1" 0
assert_http "http-bare-v6" "[::1]" 0
assert_http_message "0.0.0.0:8080"
assert_http_message "[::]:8080"
assert_http_message "db.example.com:443"

if [[ "$failures" -ne 0 ]]; then
  printf 'install_test: %s passed, %s failed\n' "$passed" "$failures" >&2
  exit 1
fi
printf 'install_test: %s passed\n' "$passed"
