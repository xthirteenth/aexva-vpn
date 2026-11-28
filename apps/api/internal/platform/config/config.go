package config

import (
	"fmt"
	"os"
	"strings"
)

// Config is the process configuration. Values come from the environment.
// The process does not invent database credentials.
type Config struct {
	HTTPAddr    string
	DatabaseURL string
	LogLevel    string
}

func Load() (Config, error) {
	cfg := Config{
		HTTPAddr:    strings.TrimSpace(os.Getenv("API_HTTP_ADDR")),
		DatabaseURL: strings.TrimSpace(os.Getenv("DATABASE_URL")),
		LogLevel:    strings.TrimSpace(os.Getenv("LOG_LEVEL")),
	}
	if cfg.HTTPAddr == "" {
		return Config{}, fmt.Errorf("API_HTTP_ADDR is required")
	}
	if cfg.DatabaseURL == "" {
		return Config{}, fmt.Errorf("DATABASE_URL is required")
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	return cfg, nil
}
