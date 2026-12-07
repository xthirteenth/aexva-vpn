// Package check reports whether the API process can start.
// It validates configuration and opens one PostgreSQL connection.
// It does not listen, migrate, or write secrets.
package check

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/config"
	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
	applog "github.com/aexva/vpn/apps/api/internal/platform/log"
	"github.com/aexva/vpn/apps/api/internal/platform/postgres"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const pingTimeout = 5 * time.Second

// Run prints one line for each check. A failed configuration check returns
// before any database connection. The error and the lines name the failing
// field and do not include the database URL, passwords, or keys.
func Run(ctx context.Context, out io.Writer) error {
	databaseURL, databaseStatus := databaseStatus()
	addressStatus := addressStatus()
	configurationStatus := configurationStatus()
	keyStatus, versionStatus := encryptionStatus()

	var problems []string
	write := func(name, status string) {
		fmt.Fprintf(out, "%s: %s\n", name, status)
		if status != "ok" && status != "not checked" {
			problems = append(problems, name+": "+status)
		}
	}
	write("configuration", configurationStatus)
	write("database url", databaseStatus)
	write("http address", addressStatus)
	write("encryption key", keyStatus)
	write("encryption key version", versionStatus)
	if len(problems) > 0 {
		fmt.Fprintln(out, "postgres: not checked")
		return errors.New(strings.Join(problems, "; "))
	}

	if err := ping(ctx, databaseURL); err != nil {
		write("postgres", err.Error())
		return errors.New("postgres: " + err.Error())
	}
	write("postgres", "ok")
	return nil
}

func databaseStatus() (string, string) {
	raw, err := config.DatabaseURL()
	if err != nil {
		return "", err.Error()
	}
	if _, err := pgxpool.ParseConfig(raw); err != nil {
		return "", "DATABASE_URL is invalid"
	}
	return raw, "ok"
}

func addressStatus() string {
	addr, err := config.HTTPAddr()
	if err != nil {
		return err.Error()
	}
	if err := validateListenAddr(addr); err != nil {
		return err.Error()
	}
	return "ok"
}

func validateListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" || !validPort(port) || !validHost(host) {
		return errors.New("API_HTTP_ADDR is invalid")
	}
	return nil
}

func validPort(port string) bool {
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	number, err := strconv.Atoi(port)
	return err == nil && number >= 1 && number <= 65535
}

func validHost(host string) bool {
	if strings.Contains(host, ":") {
		ip := host
		if zone := strings.IndexByte(host, '%'); zone >= 0 {
			if zone == 0 || zone == len(host)-1 || !validZone(host[zone+1:]) {
				return false
			}
			ip = host[:zone]
		}
		return net.ParseIP(ip) != nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4() != nil
	}
	if dottedQuad(host) {
		return false
	}
	return validHostname(host)
}

func validZone(zone string) bool {
	if zone == "" || len(zone) > 64 {
		return false
	}
	for _, c := range zone {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == '~':
		default:
			return false
		}
	}
	return true
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if strings.HasSuffix(host, ".") {
		host = host[:len(host)-1]
		if host == "" || strings.HasSuffix(host, ".") {
			return false
		}
	}
	for _, label := range strings.Split(host, ".") {
		if !validLabel(label) {
			return false
		}
	}
	return true
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-' && i > 0 && i < len(label)-1:
		default:
			return false
		}
	}
	return true
}

func dottedQuad(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return true
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func configurationStatus() string {
	level, err := config.ValidateSettings()
	if err != nil {
		return err.Error()
	}
	if _, err := applog.New(level); err != nil {
		return err.Error()
	}
	return "ok"
}

func encryptionStatus() (string, string) {
	_, err := crypto.FromEnv()
	if err == nil {
		return "ok", "ok"
	}
	message := err.Error()
	switch message {
	case "DATA_ENCRYPTION_KEY is required",
		"DATA_ENCRYPTION_KEY must be 32 bytes in base64",
		"encryption key must be 32 bytes":
		return message, "ok"
	case "DATA_ENCRYPTION_KEY_VERSION must be a positive integer",
		"encryption key version must be positive":
		return "not checked", message
	default:
		if strings.Contains(message, "PREVIOUS") || strings.Contains(message, "previous encryption key") {
			return "ok", message
		}
		return message, "not checked"
	}
}

func ping(ctx context.Context, databaseURL string) error {
	pool, err := postgres.NewPool(ctx, databaseURL)
	if err != nil {
		return errors.New("pool failed")
	}
	defer pool.Close()
	pingCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		return safePingError(err)
	}
	return nil
}

func safePingError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "28P01", "28000":
			return errors.New("authentication failed")
		case "3D000":
			return errors.New("database does not exist")
		default:
			return errors.New("rejected the connection")
		}
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return errors.New("unreachable")
	}
	text := err.Error()
	switch {
	case strings.Contains(text, "connection refused"),
		strings.Contains(text, "no such host"),
		strings.Contains(text, "i/o timeout"),
		strings.Contains(text, "timeout"),
		strings.Contains(text, "network is unreachable"):
		return errors.New("unreachable")
	default:
		return errors.New("ping failed")
	}
}
