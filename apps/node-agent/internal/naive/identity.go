package naive

import (
	"crypto/subtle"
	"errors"
	"regexp"
)

const (
	typeEnsure    = "naive.access.ensure"
	typeRevoke    = "naive.access.revoke"
	typeReconcile = "naive.config.reconcile"
)

var (
	userName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	userPass = regexp.MustCompile(`^[A-Za-z0-9._~-]{8,128}$`)
)

type outcome struct{ code string }

func (o *outcome) Error() string { return o.code }

func failed(code string) error { return &outcome{code: code} }

var (
	errCommand  = failed("invalid_command")
	errDecrypt  = failed("decrypt_failed")
	errOlder    = failed("superseded")
	errConflict = failed("generation_conflict")
	errCaddy    = failed("caddy_invalid")
	errReload   = failed("caddy_reload_failed")
	errSymlink  = errors.New("naive path is a symlink")
	errInspect  = errors.New("naive state is not observable")
	errPartial  = errors.New("naive apply interrupted")
)

func subtleCompare(left, right string) int {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right))
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
