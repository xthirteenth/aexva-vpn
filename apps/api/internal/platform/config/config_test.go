package config

import "testing"

func TestDatabaseURLDoesNotRequireTheHTTPAddress(t *testing.T) {
	t.Setenv("API_HTTP_ADDR", "")
	t.Setenv("DATABASE_URL", "postgres://aexva:aexva@127.0.0.1:5432/aexva?sslmode=disable")

	got, err := DatabaseURL()
	if err != nil || got == "" {
		t.Fatal(err)
	}
	if _, err := HTTPAddr(); err == nil {
		t.Fatal("empty HTTP address was accepted")
	}
	if _, err := Load(); err == nil {
		t.Fatal("HTTP process started without API_HTTP_ADDR")
	}
}

func TestValidateSettingsDoesNotRequireTheListenerOrDatabase(t *testing.T) {
	t.Setenv("API_HTTP_ADDR", "")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("LOG_LEVEL", "")
	t.Setenv("ACCESS_TTL", "")

	level, err := ValidateSettings()
	if err != nil {
		t.Fatal(err)
	}
	if level != "info" {
		t.Fatalf("log level %q", level)
	}
}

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
