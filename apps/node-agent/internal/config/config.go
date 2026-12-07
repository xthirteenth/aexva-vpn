// Package config loads the agent process environment.
// It does not read the backend process configuration or a database URL.
package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	DefaultHeartbeat    = 30 * time.Second
	DefaultPoll         = 15 * time.Second
	DefaultLogLevel     = "info"
	DefaultAgentVersion = "0.1.0"
)

// Config is everything the agent needs to run on another machine.
type Config struct {
	BackendURL      string
	NodeID          string
	CredentialFile  string
	StateFile       string
	LogLevel        string
	AgentVersion    string
	HeartbeatEvery  time.Duration
	PollEvery       time.Duration
	EnrollmentToken string
	// CommandKeyFile and NaiveConfig are both empty, or both set.
	// The key file holds the derived command key, not the backend root key.
	CommandKeyFile string
	NaiveConfig    string
}

func Load() (Config, error) {
	cfg := Config{
		BackendURL:      strings.TrimSpace(os.Getenv("AGENT_BACKEND_URL")),
		NodeID:          strings.ToLower(strings.TrimSpace(os.Getenv("AGENT_NODE_ID"))),
		CredentialFile:  strings.TrimSpace(os.Getenv("AGENT_CREDENTIAL_FILE")),
		StateFile:       strings.TrimSpace(os.Getenv("AGENT_STATE_FILE")),
		LogLevel:        strings.TrimSpace(os.Getenv("AGENT_LOG_LEVEL")),
		AgentVersion:    strings.TrimSpace(os.Getenv("AGENT_VERSION")),
		EnrollmentToken: strings.TrimSpace(os.Getenv("AGENT_ENROLLMENT_TOKEN")),
		CommandKeyFile:  strings.TrimSpace(os.Getenv("AGENT_COMMAND_KEY_FILE")),
		NaiveConfig:     strings.TrimSpace(os.Getenv("AGENT_NAIVE_CONFIG")),
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = DefaultLogLevel
	}
	if cfg.AgentVersion == "" {
		cfg.AgentVersion = DefaultAgentVersion
	}
	var err error
	if cfg.HeartbeatEvery, err = durationEnv("AGENT_HEARTBEAT_INTERVAL", DefaultHeartbeat); err != nil {
		return Config{}, err
	}
	if cfg.PollEvery, err = durationEnv("AGENT_COMMAND_POLL_INTERVAL", DefaultPoll); err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate checks the values the process will use. EnrollmentToken may be empty
// until the enroll subcommand.
func (c Config) Validate() error {
	if c.NodeID == "" || c.CredentialFile == "" || c.StateFile == "" {
		return fmt.Errorf("AGENT_NODE_ID, AGENT_CREDENTIAL_FILE and AGENT_STATE_FILE are required")
	}
	if c.HeartbeatEvery <= 0 || c.PollEvery <= 0 {
		return fmt.Errorf("agent intervals must be positive")
	}
	return validateBackendURL(c.BackendURL)
}

func validateBackendURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.Path != "" && parsed.Path != "/" {
		return fmt.Errorf("AGENT_BACKEND_URL must be an absolute URL without a path")
	}
	if parsed.Scheme == "https" {
		return nil
	}
	host := parsed.Hostname()
	if parsed.Scheme == "http" && (host == "127.0.0.1" || host == "localhost") {
		return nil
	}
	return fmt.Errorf("AGENT_BACKEND_URL must use https")
}

func durationEnv(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", key)
	}
	return value, nil
}
