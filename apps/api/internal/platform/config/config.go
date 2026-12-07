package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the process configuration. Values come from the environment.
// The process does not invent database credentials.
type Config struct {
	HTTPAddr          string
	DatabaseURL       string
	LogLevel          string
	AccessTTL         time.Duration
	RefreshTTL        time.Duration
	RefreshReuseGrace time.Duration
	LoginPairLimit    int
	LoginIPLimit      int
	LoginWindow       time.Duration
	WebOrigins        []string
	CookieSecure      bool
}

// DatabaseURL reads only the database address. Migration commands use it so
// they can run without the HTTP listener settings.
func DatabaseURL() (string, error) {
	raw := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if raw == "" {
		return "", fmt.Errorf("DATABASE_URL is required")
	}
	return raw, nil
}

// HTTPAddr reads only the listener address. The check command uses it without
// opening a socket. Load keeps the same requirement for the HTTP process.
func HTTPAddr() (string, error) {
	raw := strings.TrimSpace(os.Getenv("API_HTTP_ADDR"))
	if raw == "" {
		return "", fmt.Errorf("API_HTTP_ADDR is required")
	}
	return raw, nil
}

// ValidateSettings checks the optional environment values and returns the log
// level. An empty LOG_LEVEL becomes info. It does not read the listener address
// or the database URL.
func ValidateSettings() (string, error) {
	var cfg Config
	if err := loadSettings(&cfg); err != nil {
		return "", err
	}
	return cfg.LogLevel, nil
}

func Load() (Config, error) {
	var cfg Config
	var err error
	if cfg.HTTPAddr, err = HTTPAddr(); err != nil {
		return Config{}, err
	}
	if cfg.DatabaseURL, err = DatabaseURL(); err != nil {
		return Config{}, err
	}
	if err = loadSettings(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func loadSettings(cfg *Config) error {
	cfg.LogLevel = strings.TrimSpace(os.Getenv("LOG_LEVEL"))
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	var err error
	if cfg.AccessTTL, err = durationEnv("ACCESS_TTL", "15m"); err != nil {
		return err
	}
	if cfg.RefreshTTL, err = durationEnv("REFRESH_TTL", "720h"); err != nil {
		return err
	}
	if cfg.RefreshReuseGrace, err = durationEnv("REFRESH_REUSE_GRACE", "10s"); err != nil {
		return err
	}
	if cfg.LoginWindow, err = durationEnv("LOGIN_WINDOW", "15m"); err != nil {
		return err
	}
	if cfg.LoginPairLimit, err = intEnv("LOGIN_PAIR_LIMIT", 5); err != nil {
		return err
	}
	if cfg.LoginIPLimit, err = intEnv("LOGIN_IP_LIMIT", 30); err != nil {
		return err
	}
	cfg.WebOrigins = splitList(os.Getenv("WEB_ORIGINS"))
	cfg.CookieSecure, err = boolEnv("COOKIE_SECURE", true)
	return err
}

func durationEnv(key, fallback string) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		raw = fallback
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", key)
	}
	return value, nil
}

func intEnv(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return value, nil
}

func boolEnv(key string, fallback bool) (bool, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch raw {
	case "":
		return fallback, nil
	case "true", "1":
		return true, nil
	case "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be true or false", key)
	}
}

func splitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
