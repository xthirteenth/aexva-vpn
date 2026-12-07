package naive

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aexva/vpn/apps/node-agent/internal/executor"
)

const password = "NaiveHorseBattery"

func TestCommandAADMatchesBackend(t *testing.T) {
	got := string(commandAAD("11111111-1111-4111-8111-111111111111", typeEnsure, "alice"))
	want := "aexva/node-command/v1\n11111111-1111-4111-8111-111111111111\nnaive.access.ensure\nalice"
	if got != want {
		t.Fatal("aad changed")
	}
}

func TestEnsureRevokeAndReplay(t *testing.T) {
	engine, key := newEngine(t, false)
	defer engine.Close()
	ctx := context.Background()

	first := ensure(t, key, "cmd-0000-0000-4000-8000-000000000001", "alice", password, 1)
	result, err := engine.Execute(ctx, first)
	if err != nil || result.Outcome != "succeeded" || len(result.Digest) != 64 {
		t.Fatalf("create: %v %s", err, result.ErrorCode)
	}
	body := readCaddy(t, engine)
	if !bytes.Contains(body, []byte("basic_auth alice "+password)) || !bytes.Contains(body, []byte("order forward_proxy first")) {
		t.Fatal("caddyfile is missing the access line")
	}
	again, err := engine.Execute(ctx, first)
	if err != nil || again.Digest != result.Digest || !bytes.Equal(body, readCaddy(t, engine)) {
		t.Fatal("repeat changed the caddyfile")
	}
	if accessHas(t, engine, password) {
		t.Fatal("access set stored the password")
	}

	updated := ensure(t, key, "cmd-0000-0000-4000-8000-000000000002", "alice", "NaiveHorseUpdated", 2)
	if _, err := engine.Execute(ctx, updated); err != nil {
		t.Fatal(err)
	}
	body = readCaddy(t, engine)
	if bytes.Contains(body, []byte(password)) || !bytes.Contains(body, []byte("basic_auth alice NaiveHorseUpdated")) {
		t.Fatal("password was not replaced")
	}

	revoked := revoke("cmd-0000-0000-4000-8000-000000000003", "alice", 3)
	if _, err := engine.Execute(ctx, revoked); err != nil {
		t.Fatal(err)
	}
	body = readCaddy(t, engine)
	if bytes.Contains(body, []byte("alice")) || !bytes.Contains(body, []byte("_placeholder_")) {
		t.Fatal("last user was not replaced with a placeholder")
	}
	held := readCaddy(t, engine)
	replay, err := engine.Execute(ctx, first)
	if err != nil || replay.Outcome != "failed" || replay.ErrorCode != "superseded" || !bytes.Equal(held, readCaddy(t, engine)) {
		t.Fatal("old command restored a revoked access")
	}
	seen, err := engine.Reconcile(ctx, first)
	if err != nil || seen.Status != executor.EffectApplied || seen.Result.ErrorCode != "superseded" {
		t.Fatalf("reconcile of the old command: %v %#v", err, seen)
	}
}

func TestParallelEnsuresKeepEveryUser(t *testing.T) {
	engine, key := newEngine(t, false)
	defer engine.Close()
	var wg sync.WaitGroup
	errc := make(chan error, 8)
	commands := make([]executor.Command, 8)
	for i := 0; i < 8; i++ {
		name := "user" + string(rune('a'+i))
		commands[i] = ensure(t, key, "parallel-0000-4000-8000-00000000000"+string(rune('0'+i)), name, password, 1)
	}
	for i := range commands {
		wg.Add(1)
		go func(command executor.Command) {
			defer wg.Done()
			_, err := engine.Execute(context.Background(), command)
			errc <- err
		}(commands[i])
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		if err != nil {
			t.Fatal(err)
		}
	}
	body := readCaddy(t, engine)
	for i := 0; i < 8; i++ {
		name := "user" + string(rune('a'+i))
		if !bytes.Contains(body, []byte("basic_auth "+name+" ")) {
			t.Fatalf("missing %s", name)
		}
	}
}

func TestRestartReconcilesWithoutRewrite(t *testing.T) {
	engine, key := newEngine(t, false)
	command := ensure(t, key, "cmd-0000-0000-4000-8000-000000000010", "alice", password, 1)
	if _, err := engine.Execute(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	before := readCaddy(t, engine)
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := Open(engineKey(t), engineConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	seen, err := restarted.Reconcile(context.Background(), command)
	if err != nil || seen.Status != executor.EffectApplied || seen.Result.Outcome != "succeeded" {
		t.Fatalf("restart: %v %#v", err, seen)
	}
	if !bytes.Equal(before, readCaddy(t, restarted)) {
		t.Fatal("reconcile rewrote an applied caddyfile")
	}
}

func TestCrashBeforeAccessCommitIsRepaired(t *testing.T) {
	engine, key := newEngine(t, false)
	defer engine.Close()
	command := ensure(t, key, "cmd-0000-0000-4000-8000-000000000011", "alice", password, 1)
	afterCaddyRename = func() error { return errors.New("interrupted") }
	defer func() { afterCaddyRename = nil }()
	if _, err := engine.Execute(context.Background(), command); err == nil {
		t.Fatal("interrupted apply was reported")
	}
	afterCaddyRename = nil
	if accessHas(t, engine, "alice") {
		t.Fatal("access metadata was committed after the crash")
	}
	seen, err := engine.Reconcile(context.Background(), command)
	if err != nil || seen.Status != executor.EffectApplied || seen.Result.Outcome != "succeeded" {
		t.Fatalf("repair: %v %#v", err, seen)
	}
	if !accessHas(t, engine, "alice") || accessHas(t, engine, password) {
		t.Fatal("repair did not restore metadata without the password")
	}
}

func TestValidationFailureKeepsThePreviousFile(t *testing.T) {
	engine, key := newEngine(t, false)
	defer engine.Close()
	if _, err := engine.Execute(context.Background(), ensure(t, key, "cmd-0000-0000-4000-8000-000000000012", "alice", password, 1)); err != nil {
		t.Fatal(err)
	}
	before := readCaddy(t, engine)
	result, err := engine.Execute(context.Background(), ensure(t, key, "cmd-0000-0000-4000-8000-000000000013", "rejectme", password, 1))
	if err != nil || result.Outcome != "failed" || result.ErrorCode != "caddy_invalid" {
		t.Fatalf("validate: %v %#v", err, result)
	}
	if result.ErrorCode != "caddy_invalid" || strings.Contains(result.ErrorCode, password) {
		t.Fatal("validation result exposed the password")
	}
	if !bytes.Equal(before, readCaddy(t, engine)) || bytes.Contains(readCaddy(t, engine), []byte("rejectme")) {
		t.Fatal("invalid caddyfile was committed")
	}
}

func TestReloadFailureRollsBack(t *testing.T) {
	engine, key := newEngine(t, false)
	defer engine.Close()
	if _, err := engine.Execute(context.Background(), ensure(t, key, "cmd-0000-0000-4000-8000-000000000014", "alice", password, 1)); err != nil {
		t.Fatal(err)
	}
	before := readCaddy(t, engine)
	_ = os.Remove(filepath.Join(testRoot(t), "attempts"))
	if err := os.WriteFile(filepath.Join(testRoot(t), "fail"), []byte("2"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := engine.Execute(context.Background(), ensure(t, key, "cmd-0000-0000-4000-8000-000000000015", "bob", password, 1))
	if err != nil || result.ErrorCode != "caddy_reload_failed" {
		t.Fatalf("reload: %v %#v", err, result)
	}
	body := readCaddy(t, engine)
	if !bytes.Equal(before, body) || bytes.Contains(body, []byte("bob")) {
		t.Fatal("failed reload was not rolled back")
	}
}

func TestUnknownServiceDoesNotAuthorizeExecute(t *testing.T) {
	engine, key := newEngine(t, true)
	defer engine.Close()
	command := ensure(t, key, "cmd-0000-0000-4000-8000-000000000016", "alice", password, 1)
	seen, err := engine.Reconcile(context.Background(), command)
	if err != nil || seen.Status != executor.EffectUnknown {
		t.Fatalf("reconcile: %v %#v", err, seen)
	}
	if _, err := engine.Execute(context.Background(), command); err == nil {
		t.Fatal("unobservable service was treated as a finished failure")
	}
	again, err := engine.Reconcile(context.Background(), command)
	if err != nil || again.Status != executor.EffectUnknown {
		t.Fatalf("second reconcile: %v %#v", err, again)
	}
}

func TestSymlinkCaddyfileIsRejected(t *testing.T) {
	engine, key := newEngine(t, false)
	defer engine.Close()
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(engine.caddyDir), "linked")
	_ = link
	caddyPath := filepath.Join(engine.caddyDir, engine.caddyName)
	if err := os.Remove(caddyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if err := os.Symlink(target, caddyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Execute(context.Background(), ensure(t, key, "cmd-0000-0000-4000-8000-000000000017", "alice", password, 1)); err == nil {
		t.Fatal("symlink was followed")
	}
	body, err := os.ReadFile(target)
	if err != nil || string(body) != "original" {
		t.Fatal("symlink target changed")
	}
}

func TestPublicPasswordIsRejected(t *testing.T) {
	engine, _ := newEngine(t, false)
	defer engine.Close()
	command := executor.Command{
		ID: "cmd-0000-0000-4000-8000-000000000018", Type: typeEnsure,
		PublicPayload: []byte(`{"username":"alice","generation":1,"password":"NaiveHorseBattery"}`),
	}
	result, err := engine.Execute(context.Background(), command)
	if err != nil || result.ErrorCode != "invalid_command" {
		t.Fatalf("payload: %v %#v", err, result)
	}
	if _, err := os.Stat(filepath.Join(engine.caddyDir, engine.caddyName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected command wrote a caddyfile")
	}
}

func newEngine(t *testing.T, unknown bool) (*Executor, Key) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("NAIVE_TEST_ROOT_"+t.Name(), root)
	writeKey(t, root)
	writeScripts(t, root, unknown)
	writeConfig(t, root)
	engine, err := Open(filepath.Join(root, "key.json"), filepath.Join(root, "naive.json"))
	if err != nil {
		t.Fatal(err)
	}
	return engine, mustKey(t, root)
}

func writeKey(t *testing.T, root string) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"version": 1, "key": base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "key.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustKey(t *testing.T, root string) Key {
	t.Helper()
	key, err := loadKey(filepath.Join(root, "key.json"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writeScripts(t *testing.T, root string, unknown bool) {
	t.Helper()
	caddy := "#!/bin/sh\nfile=$3\ngrep -q 'order forward_proxy first' \"$file\" || exit 1\ngrep -q 'hide_ip' \"$file\" || exit 1\ngrep -q 'hide_via' \"$file\" || exit 1\nif grep -q 'basic_auth rejectme ' \"$file\"; then cat \"$file\" >&2; exit 1; fi\nexit 0\n"
	if err := os.WriteFile(filepath.Join(root, "caddybin"), []byte(caddy), 0o755); err != nil {
		t.Fatal(err)
	}
	var system string
	if unknown {
		system = "#!/bin/sh\nif [ \"$1\" = --no-ask-password ]; then shift; fi\nexit 2\n"
	} else {
		system = "#!/bin/sh\nif [ \"$1\" = --no-ask-password ]; then shift; fi\nroot=" + root + "\ncmd=$1\ncase \"$cmd\" in\nis-active)\n  if [ -f \"$root/status\" ]; then cat \"$root/status\"; exit 0; fi\n  echo inactive\n  exit 3\n  ;;\nreload|restart)\n  n=0\n  if [ -f \"$root/attempts\" ]; then n=$(cat \"$root/attempts\"); fi\n  n=$((n + 1))\n  echo \"$n\" > \"$root/attempts\"\n  if [ -f \"$root/fail\" ]; then limit=$(cat \"$root/fail\"); if [ \"$n\" -le \"$limit\" ]; then exit 1; fi; fi\n  echo active > \"$root/status\"\n  exit 0\n  ;;\nreset-failed) exit 0 ;;\n*) exit 2 ;;\nesac\n"
	}
	if err := os.WriteFile(filepath.Join(root, "systemctl"), []byte(system), 0o755); err != nil {
		t.Fatal(err)
	}
}

func writeConfig(t *testing.T, root string) {
	t.Helper()
	cfg := map[string]any{
		"email": "ops@example.com", "domain": "vpn.example", "port": 443,
		"fake_site_dir": filepath.Join(root, "site"), "probe_mode": "bare",
		"log_file":   filepath.Join(root, "access.log"),
		"access_dir": filepath.Join(root, "access"), "caddyfile": filepath.Join(root, "caddy", "Caddyfile"),
		"binary": filepath.Join(root, "caddybin"), "systemctl": filepath.Join(root, "systemctl"),
		"unit": "caddy-naive",
	}
	body, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "site"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "naive.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func ensure(t *testing.T, key Key, id, user, pass string, generation int64) executor.Command {
	t.Helper()
	secret, err := Seal(key, "11111111-1111-4111-8111-111111111111", typeEnsure, user, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(publicBody{Username: user, Generation: generation})
	if err != nil {
		t.Fatal(err)
	}
	return executor.Command{
		ID: id, NodeID: "11111111-1111-4111-8111-111111111111", Type: typeEnsure,
		PublicPayload: payload, Secret: &secret,
	}
}

func revoke(id, user string, generation int64) executor.Command {
	payload, _ := json.Marshal(publicBody{Username: user, Generation: generation})
	return executor.Command{
		ID: id, NodeID: "11111111-1111-4111-8111-111111111111", Type: typeRevoke,
		PublicPayload: payload,
	}
}

func readCaddy(t *testing.T, engine *Executor) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(engine.caddyDir, engine.caddyName))
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(engine.caddyDir, engine.caddyName))
	if err != nil || info.Mode().Perm()&0o007 != 0 {
		t.Fatal("caddyfile is world-readable")
	}
	return body
}

func accessHas(t *testing.T, engine *Executor, needle string) bool {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(engine.caddyDir), "access"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(filepath.Dir(engine.caddyDir), "access", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), needle) {
			return true
		}
	}
	return false
}

func engineKey(t *testing.T) string {
	t.Helper()
	return filepath.Join(os.Getenv("NAIVE_TEST_ROOT_"+t.Name()), "key.json")
}

func engineConfig(t *testing.T) string {
	t.Helper()
	return filepath.Join(os.Getenv("NAIVE_TEST_ROOT_"+t.Name()), "naive.json")
}

func testRoot(t *testing.T) string {
	t.Helper()
	return os.Getenv("NAIVE_TEST_ROOT_" + t.Name())
}
