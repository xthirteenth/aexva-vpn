// Package naive applies NaiveProxy access on this machine.
// It writes a Caddyfile for caddy-forwardproxy-naive and reloads that service.
// Passwords are decrypted only for that file. The agent journal does not receive them.
package naive
