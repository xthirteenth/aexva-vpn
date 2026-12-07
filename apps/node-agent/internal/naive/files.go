package naive

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
)

func (e *Executor) lock() (func(), error) {
	e.mu.Lock()
	file, err := e.access.OpenFile("apply.lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		e.mu.Unlock()
		return nil, linkErr(err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		e.mu.Unlock()
		return nil, err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
		e.mu.Unlock()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
		e.mu.Unlock()
	}, nil
}

func (e *Executor) load() (map[string]account, error) {
	info, err := os.Lstat(e.accessDir)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errSymlink
	}
	entries, err := os.ReadDir(e.accessDir)
	if err != nil {
		return nil, err
	}
	out := map[string]account{}
	for _, entry := range entries {
		name := entry.Name()
		if len(name) < len(".access") || name[len(name)-len(".access"):] != ".access" {
			continue
		}
		body, err := readRegular(e.access, name, 0o600)
		if err != nil {
			return nil, err
		}
		var record account
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&record); err != nil || record.Username+".access" != name {
			return nil, errInspect
		}
		out[record.Username] = record
	}
	return out, nil
}

func (e *Executor) save(next map[string]account) error {
	current, err := e.load()
	if err != nil {
		return err
	}
	for name := range current {
		if _, ok := next[name]; ok {
			continue
		}
		if err := e.access.Remove(name + ".access"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, record := range next {
		record.Password = ""
		body, err := json.Marshal(record)
		if err != nil {
			return err
		}
		body = append(body, '\n')
		if err := writeRegular(e.access, record.Username+".access", body, 0o600, -1, -1); err != nil {
			return err
		}
	}
	return nil
}

func (e *Executor) readCaddy() ([]byte, error) {
	body, err := readRegular(e.caddy, e.caddyName, 0o640)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return body, err
}

func readRegular(root *os.Root, name string, mode os.FileMode) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errSymlink
	}
	if info.Size() > 1<<20 || info.Mode().Perm()&^mode != 0 {
		return nil, errInspect
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, linkErr(err)
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, 1<<20))
}

func writeRegular(root *os.Root, name string, body []byte, mode os.FileMode, uid, gid int) error {
	if info, err := root.Lstat(name); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errSymlink
		}
		file, err := root.OpenFile(name, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return linkErr(err)
		}
		if info.Size() > 1<<20 {
			_ = file.Close()
			return errInspect
		}
		_, _ = file.Write(bytes.Repeat([]byte{0}, int(info.Size())))
		_ = file.Truncate(0)
		_ = file.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := name + ".tmp"
	_ = root.Remove(tmp)
	file, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return linkErr(err)
	}
	_, writeErr := file.Write(body)
	syncErr := file.Sync()
	if uid >= 0 {
		if err := file.Chown(uid, gid); writeErr == nil {
			writeErr = err
		}
	}
	if err := file.Chmod(mode); writeErr == nil {
		writeErr = err
	}
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = root.Remove(tmp)
		return firstErr(writeErr, syncErr, closeErr)
	}
	if err := root.Rename(tmp, name); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
