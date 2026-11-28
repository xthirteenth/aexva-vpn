package config

import "testing"

func TestLoadRequiresDatabaseURL(t *testing.T) {
	t.Setenv("API_HTTP_ADDR", ":8080")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("LOG_LEVEL", "")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestLoadDefaultsLogLevel(t *testing.T) {
	t.Setenv("API_HTTP_ADDR", ":8080")
	t.Setenv("DATABASE_URL", "postgres://aexva:aexva@127.0.0.1:5432/aexva?sslmode=disable")
	t.Setenv("LOG_LEVEL", "")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "info" {
		t.Fatalf("log level %q", cfg.LogLevel)
	}
}
