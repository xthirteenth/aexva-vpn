package naive

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/aexva/vpn/apps/node-agent/internal/executor"
)

// afterCaddyRename runs after a new Caddyfile is loaded and before the access
// set is saved. Tests use it to stop between those two steps.
var afterCaddyRename func() error

// Executor owns the local NaiveProxy access set and the Caddyfile derived from it.
type Executor struct {
	mu        sync.Mutex
	key       Key
	site      siteConfig
	access    *os.Root
	accessDir string
	caddy     *os.Root
	caddyDir  string
	caddyName string
	binary    string
	systemctl string
	unit      string
	uid       int
	gid       int
}

// Open reads the command key and the NaiveProxy config.
// Both files must be regular, unlinked from the path, and private to the owner.
func Open(keyPath, configPath string) (*Executor, error) {
	key, err := loadKey(keyPath)
	if err != nil {
		return nil, err
	}
	cfg, err := loadFileConfig(configPath)
	if err != nil {
		return nil, err
	}
	if err := prepareDir(cfg.AccessDir, 0o700); err != nil {
		return nil, err
	}
	caddyDir := filepath.Dir(cfg.Caddyfile)
	if err := prepareDir(caddyDir, 0o750); err != nil {
		return nil, err
	}
	access, err := os.OpenRoot(cfg.AccessDir)
	if err != nil {
		return nil, err
	}
	caddy, err := os.OpenRoot(caddyDir)
	if err != nil {
		_ = access.Close()
		return nil, err
	}
	uid, gid, err := ids(cfg.ServiceUser, cfg.ServiceGroup)
	if err != nil {
		_ = access.Close()
		_ = caddy.Close()
		return nil, err
	}
	return &Executor{
		key: key, site: cfg.siteConfig, access: access, accessDir: cfg.AccessDir, caddy: caddy,
		caddyDir: caddyDir, caddyName: filepath.Base(cfg.Caddyfile), binary: cfg.Binary,
		systemctl: cfg.Systemctl, unit: cfg.Unit, uid: uid, gid: gid,
	}, nil
}

// Close releases the directory handles. It does not remove the access set.
func (e *Executor) Close() error {
	if e == nil {
		return nil
	}
	err := e.access.Close()
	if cerr := e.caddy.Close(); err == nil {
		err = cerr
	}
	return err
}

func (e *Executor) Execute(ctx context.Context, command executor.Command) (executor.Result, error) {
	unlock, err := e.lock()
	if err != nil {
		return executor.Result{}, err
	}
	defer unlock()
	result, err := e.execute(ctx, command)
	var failed *outcome
	if errors.As(err, &failed) {
		return executor.Result{Outcome: "failed", ErrorCode: failed.code}, nil
	}
	return result, err
}

func (e *Executor) Reconcile(ctx context.Context, command executor.Command) (executor.Observation, error) {
	unlock, err := e.lock()
	if err != nil {
		return executor.Observation{Status: executor.EffectUnknown}, nil
	}
	defer unlock()
	switch command.Type {
	case typeEnsure:
		return e.reconcileEnsure(ctx, command)
	case typeRevoke:
		return e.reconcileRevoke(ctx, command)
	case typeReconcile:
		return e.reconcileConfig(ctx)
	default:
		return executor.Observation{Status: executor.EffectUnknown}, nil
	}
}

func (e *Executor) execute(ctx context.Context, command executor.Command) (executor.Result, error) {
	switch command.Type {
	case typeEnsure:
		return e.ensure(ctx, command)
	case typeRevoke:
		return e.revoke(ctx, command)
	case typeReconcile:
		current, err := e.load()
		if err != nil {
			return executor.Result{}, err
		}
		return e.converge(ctx, current)
	default:
		return executor.Result{}, failed("unsupported_type")
	}
}

func (e *Executor) ensure(ctx context.Context, command executor.Command) (executor.Result, error) {
	body, err := decodePublic(command.PublicPayload, false)
	if err != nil {
		return executor.Result{}, err
	}
	password, err := commandSecret(command, body.Username, e.key)
	if err != nil {
		return executor.Result{}, err
	}
	defer wipe([]byte(password))
	current, err := e.load()
	if err != nil {
		return executor.Result{}, err
	}
	existing, ok := current[body.Username]
	if ok && (existing.Generation > body.Generation || (existing.Revoked && existing.Generation >= body.Generation)) {
		return executor.Result{}, errOlder
	}
	if ok && !existing.Revoked && existing.Generation == body.Generation {
		if existing.CommandID == command.ID || subtleCompare(existing.Password, password) == 1 {
			return e.converge(ctx, current)
		}
		return executor.Result{}, errConflict
	}
	next := copyAccounts(current)
	next[body.Username] = account{
		Username: body.Username, Password: password, Generation: body.Generation, CommandID: command.ID,
	}
	return e.converge(ctx, next)
}

func (e *Executor) revoke(ctx context.Context, command executor.Command) (executor.Result, error) {
	body, err := decodePublic(command.PublicPayload, false)
	if err != nil {
		return executor.Result{}, err
	}
	if command.Secret != nil {
		return executor.Result{}, errCommand
	}
	current, err := e.load()
	if err != nil {
		return executor.Result{}, err
	}
	existing, ok := current[body.Username]
	if ok && !existing.Revoked && existing.Generation > body.Generation {
		return executor.Result{}, errOlder
	}
	if ok && existing.Revoked && existing.Generation >= body.Generation {
		return e.converge(ctx, current)
	}
	next := copyAccounts(current)
	next[body.Username] = account{
		Username: body.Username, Generation: body.Generation, Revoked: true, CommandID: command.ID,
	}
	return e.converge(ctx, next)
}

func (e *Executor) converge(ctx context.Context, next map[string]account) (executor.Result, error) {
	current, err := e.readCaddy()
	if err != nil {
		return executor.Result{}, err
	}
	if err := hydrate(next, current); err != nil {
		return executor.Result{}, err
	}
	active := activeAccounts(next)
	body, err := render(e.site, active)
	if err != nil {
		return executor.Result{}, err
	}
	defer wipe(body)
	if sameAccounts(current, active) {
		state, err := e.serviceState(ctx)
		if err != nil {
			return executor.Result{}, err
		}
		if state != "active" {
			if err := e.reload(ctx); err != nil {
				return executor.Result{}, err
			}
		}
		if err := e.save(next); err != nil {
			return executor.Result{}, err
		}
		return executor.Result{Outcome: "succeeded", Digest: fileDigest(current)}, nil
	}
	if err := e.commitCaddy(ctx, body); err != nil {
		return executor.Result{}, err
	}
	if afterCaddyRename != nil {
		if err := afterCaddyRename(); err != nil {
			return executor.Result{}, err
		}
	}
	written, err := e.readCaddy()
	if err != nil {
		return executor.Result{}, err
	}
	if err := e.save(next); err != nil {
		return executor.Result{}, err
	}
	return executor.Result{Outcome: "succeeded", Digest: fileDigest(written)}, nil
}

func (e *Executor) commitCaddy(ctx context.Context, body []byte) error {
	previous, err := e.readCaddy()
	if err != nil {
		return err
	}
	if err := writeRegular(e.caddy, e.caddyName+".new", body, 0o640, e.uid, e.gid); err != nil {
		return err
	}
	if err := e.validate(ctx, e.caddyName+".new"); err != nil {
		_ = e.caddy.Remove(e.caddyName + ".new")
		return err
	}
	if err := e.caddy.Rename(e.caddyName+".new", e.caddyName); err != nil {
		_ = e.caddy.Remove(e.caddyName + ".new")
		return err
	}
	if err := e.reload(ctx); err != nil {
		if previous == nil {
			_ = e.caddy.Remove(e.caddyName)
			return err
		}
		if werr := writeRegular(e.caddy, e.caddyName, previous, 0o640, e.uid, e.gid); werr != nil {
			return errPartial
		}
		if rerr := e.reload(ctx); rerr != nil {
			return errPartial
		}
		return err
	}
	return nil
}

func (e *Executor) validate(ctx context.Context, name string) error {
	path, err := e.caddyPath(name)
	if err != nil {
		return err
	}
	if err := run(ctx, e.binary, "validate", "--config", path, "--adapter", "caddyfile"); err != nil {
		return errCaddy
	}
	return nil
}

func (e *Executor) reload(ctx context.Context) error {
	state, err := e.serviceState(ctx)
	if err != nil {
		return errInspect
	}
	if state == "active" {
		if err := e.systemctlRun(ctx, "reload"); err == nil {
			if again, err := e.serviceState(ctx); err == nil && again == "active" {
				return nil
			}
		}
	}
	_ = e.systemctlRun(ctx, "reset-failed")
	if err := e.systemctlRun(ctx, "restart"); err != nil {
		return errReload
	}
	again, err := e.serviceState(ctx)
	if err != nil || again != "active" {
		return errReload
	}
	return nil
}

func (e *Executor) systemctlRun(ctx context.Context, verb string) error {
	return run(ctx, e.systemctl, "--no-ask-password", verb, e.unit)
}

func (e *Executor) serviceState(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, e.systemctl, "--no-ask-password", "is-active", e.unit)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	_ = cmd.Run()
	word := strings.TrimSpace(out.String())
	out.Reset()
	switch word {
	case "active", "inactive", "failed", "activating", "deactivating":
		return word, nil
	default:
		return "", errInspect
	}
}

func (e *Executor) caddyPath(name string) (string, error) {
	if strings.Contains(name, "/") || name == "" || name == "." || name == ".." {
		return "", errCommand
	}
	return filepath.Join(e.caddyDir, name), nil
}

func run(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	var sink bytes.Buffer
	cmd.Stdout = &sink
	cmd.Stderr = &sink
	err := cmd.Run()
	sink.Reset()
	return err
}

func (e *Executor) reconcileEnsure(ctx context.Context, command executor.Command) (executor.Observation, error) {
	body, err := decodePublic(command.PublicPayload, false)
	if err != nil {
		if seen, ok := reject(err); ok {
			return seen, nil
		}
		return unknown(), nil
	}
	password, err := commandSecret(command, body.Username, e.key)
	if err != nil {
		if seen, ok := reject(err); ok {
			return seen, nil
		}
		return unknown(), nil
	}
	defer wipe([]byte(password))
	return e.observeUser(ctx, command.ID, body.Username, password, body.Generation, false)
}

func (e *Executor) reconcileRevoke(ctx context.Context, command executor.Command) (executor.Observation, error) {
	body, err := decodePublic(command.PublicPayload, false)
	if err != nil || command.Secret != nil {
		if command.Secret != nil {
			return unknown(), nil
		}
		if seen, ok := reject(err); ok {
			return seen, nil
		}
		return unknown(), nil
	}
	return e.observeUser(ctx, command.ID, body.Username, "", body.Generation, true)
}

func (e *Executor) observeUser(ctx context.Context, commandID, username, password string, generation int64, revoke bool) (executor.Observation, error) {
	current, err := e.load()
	if err != nil {
		return unknown(), nil
	}
	caddyBody, err := e.readCaddy()
	if err != nil {
		return unknown(), nil
	}
	parsed, _, parseErr := parseAccounts(caddyBody)
	if parseErr != nil && len(caddyBody) > 0 {
		return unknown(), nil
	}
	_, inFile := parsed[username]
	existing, recorded := current[username]
	newer := recorded && existing.Generation > generation
	tombstone := recorded && existing.Revoked && existing.Generation >= generation
	if !revoke && (newer || tombstone) {
		if inFile {
			return unknown(), nil
		}
		return applied(executor.Result{Outcome: "failed", ErrorCode: "superseded"}), nil
	}
	if revoke && recorded && !existing.Revoked && existing.Generation > generation {
		if !inFile {
			return unknown(), nil
		}
		return applied(executor.Result{Outcome: "failed", ErrorCode: "superseded"}), nil
	}
	state, err := e.serviceState(ctx)
	if err != nil {
		return unknown(), nil
	}
	if revoke {
		if inFile || state != "active" {
			return executor.Observation{Status: executor.EffectAbsent}, nil
		}
		if !recorded || !existing.Revoked || existing.Generation < generation {
			next := copyAccounts(current)
			next[username] = account{Username: username, Generation: generation, Revoked: true, CommandID: commandID}
			if err := e.save(next); err != nil {
				return unknown(), nil
			}
		}
		return applied(executor.Result{Outcome: "succeeded", Digest: fileDigest(caddyBody)}), nil
	}
	if inFile && subtleCompare(parsed[username], password) == 1 && state == "active" {
		if !recorded || existing.Revoked || existing.Generation != generation || subtleCompare(existing.Password, password) != 1 {
			next := copyAccounts(current)
			next[username] = account{Username: username, Password: password, Generation: generation, CommandID: commandID}
			if err := e.save(next); err != nil {
				return unknown(), nil
			}
		}
		return applied(executor.Result{Outcome: "succeeded", Digest: fileDigest(caddyBody)}), nil
	}
	if inFile && subtleCompare(parsed[username], password) != 1 {
		return unknown(), nil
	}
	return executor.Observation{Status: executor.EffectAbsent}, nil
}

func (e *Executor) reconcileConfig(ctx context.Context) (executor.Observation, error) {
	current, err := e.load()
	if err != nil {
		return unknown(), nil
	}
	body, err := e.readCaddy()
	if err != nil {
		return unknown(), nil
	}
	active := activeAccounts(current)
	if !sameNames(body, active) {
		return executor.Observation{Status: executor.EffectAbsent}, nil
	}
	state, err := e.serviceState(ctx)
	if err != nil {
		return unknown(), nil
	}
	if state != "active" {
		return executor.Observation{Status: executor.EffectAbsent}, nil
	}
	return applied(executor.Result{Outcome: "succeeded", Digest: fileDigest(body)}), nil
}

func activeAccounts(records map[string]account) []account {
	var out []account
	for _, record := range records {
		if record.active() {
			out = append(out, record)
		}
	}
	return out
}

func copyAccounts(in map[string]account) map[string]account {
	out := make(map[string]account, len(in)+1)
	for key, value := range in {
		out[key] = value
	}
	return out
}

func hydrate(records map[string]account, caddyBody []byte) error {
	if len(caddyBody) == 0 {
		for _, record := range records {
			if record.active() && record.Password == "" {
				return errInspect
			}
		}
		return nil
	}
	parsed, _, err := parseAccounts(caddyBody)
	if err != nil {
		return errInspect
	}
	for name, record := range records {
		if !record.active() || record.Password != "" {
			continue
		}
		pass, ok := parsed[name]
		if !ok {
			return errInspect
		}
		record.Password = pass
		records[name] = record
	}
	return nil
}

func reject(err error) (executor.Observation, bool) {
	var failed *outcome
	if errors.As(err, &failed) && failed.code == "invalid_command" {
		return applied(executor.Result{Outcome: "failed", ErrorCode: failed.code}), true
	}
	return executor.Observation{}, false
}

func applied(result executor.Result) executor.Observation {
	return executor.Observation{Status: executor.EffectApplied, Result: result}
}

func unknown() executor.Observation {
	return executor.Observation{Status: executor.EffectUnknown}
}
