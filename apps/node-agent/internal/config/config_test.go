package config

import (
	"testing"
)

func TestLoadRequiresHTTPS(t *testing.T) {
	t.Setenv("AGENT_BACKEND_URL", "https://api.example.com")
	t.Setenv("AGENT_NODE_ID", "11111111-1111-4111-8111-111111111111")
	t.Setenv("AGENT_CREDENTIAL_FILE", "/var/lib/aexva/credential.json")
	t.Setenv("AGENT_STATE_FILE", "/var/lib/aexva/state.json")
	t.Setenv("AGENT_LOG_LEVEL", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HeartbeatEvery != DefaultHeartbeat || cfg.PollEvery != DefaultPoll || cfg.LogLevel != DefaultLogLevel {
		t.Fatalf("defaults: %#v", cfg)
	}
	t.Setenv("AGENT_BACKEND_URL", "http://api.example.com")
	if _, err := Load(); err == nil {
		t.Fatal("public http was accepted")
	}
	t.Setenv("AGENT_BACKEND_URL", "http://127.0.0.1:8080")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATABASE_URL", "postgres://backend.example/aexva")
	cfg, err = Load()
	if err != nil || cfg.BackendURL != "http://127.0.0.1:8080" {
		t.Fatalf("database url leaked into config: %v %#v", err, cfg)
	}
}
