package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/aexva/vpn/apps/node-agent/internal/client"
	"github.com/aexva/vpn/apps/node-agent/internal/naive"
)

func TestNaiveCommandSurvivesLostResult(t *testing.T) {
	const secret = "NaiveHorseBattery"
	root := t.TempDir()
	writeNaiveRig(t, root)
	sealed, err := naive.Seal(naive.Key{Version: 1, Bytes: bytes.Repeat([]byte{9}, 32)}, nodeID, "naive.access.ensure", "alice", []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{"username": "alice", "generation": 1})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := naive.Open(filepath.Join(root, "key.json"), filepath.Join(root, "naive.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	path := filepath.Join(root, "state.json")
	api := newAPI(t, path)
	api.failResults = 1
	api.resultBody = &client.CommandState{ID: commandID, State: "succeeded", Certainty: "succeeded"}
	api.commands[0].Type = "naive.access.ensure"
	api.commands[0].PublicPayload = base64.StdEncoding.EncodeToString(payload)
	api.commands[0].Secret = &client.SecretEnvelope{
		Nonce:      base64.StdEncoding.EncodeToString(sealed.Nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(sealed.Ciphertext),
		KEKVersion: sealed.KEKVersion,
	}
	var logs bytes.Buffer
	loop := newLoop(t, path, api, engine)
	loop.Log = slog.New(slog.NewJSONHandler(&logs, nil))
	if err := loop.Poll(context.Background()); err == nil {
		t.Fatal("lost result was treated as delivered")
	}
	caddyPath := filepath.Join(root, "caddy", "Caddyfile")
	written, err := os.ReadFile(caddyPath)
	if err != nil || !bytes.Contains(written, []byte("basic_auth alice "+secret)) {
		t.Fatal("caddyfile was not written before the result call")
	}
	if err := loop.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	again, err := os.ReadFile(caddyPath)
	if err != nil || !bytes.Equal(written, again) {
		t.Fatal("the command was applied twice")
	}
	journalBody, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(journalBody, []byte(secret)) || bytes.Contains(logs.Bytes(), []byte(secret)) {
		t.Fatal("password reached the journal or the log")
	}
	access, err := os.ReadFile(filepath.Join(root, "access", "alice.access"))
	if err != nil || bytes.Contains(access, []byte(secret)) {
		t.Fatal("access metadata kept the password")
	}
}

func TestInvalidPayloadIsNotExecuted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	exec := &script{result: failedResult()}
	api := newAPI(t, path)
	api.commands[0].PublicPayload = "!!!"
	if err := poll(t, path, api, exec); err != nil {
		t.Fatal(err)
	}
	if exec.execs() != 0 || len(api.sent()) != 1 || api.sent()[0].result.ErrorCode != "invalid_command" {
		t.Fatalf("execute=%d %#v", exec.execs(), api.sent())
	}
}

func writeNaiveRig(t *testing.T, root string) {
	t.Helper()
	raw := bytes.Repeat([]byte{9}, 32)
	body, err := json.Marshal(map[string]any{"version": 1, "key": base64.StdEncoding.EncodeToString(raw)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "key.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	caddy := "#!/bin/sh\nfile=$3\ngrep -q 'order forward_proxy first' \"$file\" || exit 1\nexit 0\n"
	if err := os.WriteFile(filepath.Join(root, "caddybin"), []byte(caddy), 0o755); err != nil {
		t.Fatal(err)
	}
	system := "#!/bin/sh\nif [ \"$1\" = --no-ask-password ]; then shift; fi\nroot=" + root + "\ncase \"$1\" in\nis-active)\n  if [ -f \"$root/status\" ]; then cat \"$root/status\"; exit 0; fi\n  echo inactive; exit 3 ;;\nreload|restart)\n  echo active > \"$root/status\"; exit 0 ;;\nreset-failed) exit 0 ;;\n*) exit 2 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(root, "systemctl"), []byte(system), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "site"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]any{
		"email": "ops@example.com", "domain": "vpn.example", "port": 443,
		"fake_site_dir": filepath.Join(root, "site"), "probe_mode": "bare",
		"log_file":   filepath.Join(root, "access.log"),
		"access_dir": filepath.Join(root, "access"),
		"caddyfile":  filepath.Join(root, "caddy", "Caddyfile"),
		"binary":     filepath.Join(root, "caddybin"),
		"systemctl":  filepath.Join(root, "systemctl"),
		"unit":       "caddy-naive",
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "naive.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}
