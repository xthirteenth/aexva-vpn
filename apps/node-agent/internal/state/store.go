// Package state remembers which commands this process already reported.
// The file is local to the agent machine. It is not the backend command log.
package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

const (
	PhaseDelivered = "delivered"
	PhaseRunning   = "running"
	PhaseResult    = "result"
	PhaseDone      = "done"
	PhaseConflict  = "conflict"
	PhaseClosed    = "closed"
	PhaseUncertain = "uncertain"

	// MaxHistory is how many terminal records survive pruning.
	MaxHistory = 32
)

var (
	// ErrCorrupt means the journal exists and cannot be parsed.
	// A missing file is a new journal. A corrupt file is not.
	ErrCorrupt = errors.New("state journal is corrupt")
	// ErrLocked means another agent process holds this journal.
	ErrLocked = errors.New("state journal is already locked")
	// ErrInsecure means the journal or its directory is readable by other users.
	ErrInsecure = errors.New("state journal is readable by other users")
	// ErrSymlink means a journal path is a symbolic link.
	ErrSymlink = errors.New("state journal path is a symbolic link")
	// ErrCommitted means the new journal file is already in place, while syncing
	// its directory failed. Callers must keep the new in-memory records.
	ErrCommitted = errors.New("state journal was replaced but its directory sync failed")
)

// writeBarrier, when set, fails a write before the file is replaced.
// Tests use it to simulate a full disk.
var writeBarrier func() error

// renameBarrier, when set, fails Rename after the temporary file is durable.
var renameBarrier func() error

// syncDirBarrier, when set, fails directory sync after the file is replaced.
var syncDirBarrier func() error

// Record is the last durable step for one command id.
// PhaseRunning is the intent to execute and does not mean the effect finished.
// PhaseResult is the outcome saved before the HTTP result call.
type Record struct {
	ID        string    `json:"id"`
	Phase     string    `json:"phase"`
	Outcome   string    `json:"outcome,omitempty"`
	ErrorCode string    `json:"error_code,omitempty"`
	Digest    string    `json:"digest,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// HasResult reports whether the outcome itself is durable.
func (r Record) HasResult() bool {
	return r.Outcome != "" && (r.Phase == PhaseResult || r.Phase == PhaseDone || r.Phase == PhaseConflict)
}

// Store is the on-disk set of records. The lock file stays open for the process lifetime.
type Store struct {
	path     string
	base     string
	root     *os.Root
	lock     *os.File
	Commands map[string]Record `json:"commands"`
}

// Open loads the journal and takes an exclusive non-blocking lock.
// A missing journal starts empty. Invalid JSON returns ErrCorrupt.
func Open(path string) (*Store, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := directoryOK(dir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	lock, err := root.OpenFile(filepath.Base(path)+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, linkErr(err)
	}
	if err := fileMode(root, filepath.Base(path)+".lock"); err != nil {
		_ = lock.Close()
		_ = root.Close()
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		_ = root.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLocked
		}
		return nil, err
	}
	store := &Store{path: path, base: filepath.Base(path), root: root, lock: lock, Commands: map[string]Record{}}
	body, err := store.readJournal()
	if errors.Is(err, os.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	if len(bytes.TrimSpace(body)) == 0 {
		_ = store.Close()
		return nil, ErrCorrupt
	}
	var payload struct {
		Commands map[string]Record `json:"commands"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	if payload.Commands == nil {
		payload.Commands = map[string]Record{}
	}
	store.Commands = payload.Commands
	return store, nil
}

// Close releases the process lock. It does not wait for a goroutine that is still inside Execute.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var err error
	if s.lock != nil {
		err = s.lock.Close()
		s.lock = nil
	}
	if s.root != nil {
		if closeErr := s.root.Close(); err == nil {
			err = closeErr
		}
		s.root = nil
	}
	return err
}

func (s *Store) Get(id string) (Record, bool) {
	record, ok := s.Commands[id]
	return record, ok
}

// Put durably stores one record. The in-memory map changes only after the write succeeds.
func (s *Store) Put(record Record) error {
	if s.Commands == nil {
		s.Commands = map[string]Record{}
	}
	next := clone(s.Commands)
	next[record.ID] = record
	return s.commit(next)
}

// Prune drops the oldest terminal records that are no longer open.
// Running, result, and uncertain records stay.
func (s *Store) Prune(open map[string]struct{}, keep int) error {
	if keep <= 0 {
		keep = MaxHistory
	}
	type item struct {
		id string
		at time.Time
	}
	var stale []item
	for id, record := range s.Commands {
		if _, stillOpen := open[id]; stillOpen || !terminal(record.Phase) {
			continue
		}
		stale = append(stale, item{id: id, at: record.UpdatedAt})
	}
	if len(stale) <= keep {
		return nil
	}
	sort.Slice(stale, func(i, j int) bool {
		if stale[i].at.Equal(stale[j].at) {
			return stale[i].id < stale[j].id
		}
		return stale[i].at.Before(stale[j].at)
	})
	next := clone(s.Commands)
	for _, item := range stale[:len(stale)-keep] {
		delete(next, item.id)
	}
	return s.commit(next)
}

func (s *Store) commit(commands map[string]Record) error {
	err := s.write(commands)
	if err != nil && !errors.Is(err, ErrCommitted) {
		return err
	}
	s.Commands = commands
	return err
}

func (s *Store) readJournal() ([]byte, error) {
	info, err := s.root.Lstat(s.base)
	if err != nil {
		return nil, err
	}
	if err := regularOwned(info); err != nil {
		return nil, err
	}
	file, err := s.root.OpenFile(s.base, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, linkErr(err)
	}
	defer file.Close()
	return io.ReadAll(file)
}

func (s *Store) write(commands map[string]Record) error {
	if writeBarrier != nil {
		if err := writeBarrier(); err != nil {
			return err
		}
	}
	body, err := json.MarshalIndent(struct {
		Commands map[string]Record `json:"commands"`
	}{Commands: commands}, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	tmp := s.base + ".tmp"
	if err := s.removeRegular(tmp); err != nil {
		return err
	}
	file, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return linkErr(err)
	}
	_, writeErr := file.Write(body)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		_ = s.root.Remove(tmp)
		return firstErr(writeErr, syncErr, closeErr)
	}
	if info, err := s.root.Lstat(s.base); err == nil {
		if err := regularOwned(info); err != nil {
			_ = s.root.Remove(tmp)
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = s.root.Remove(tmp)
		return err
	}
	if renameBarrier != nil {
		if err := renameBarrier(); err != nil {
			_ = s.root.Remove(tmp)
			return err
		}
	}
	if err := s.root.Rename(tmp, s.base); err != nil {
		_ = s.root.Remove(tmp)
		return err
	}
	if syncDirBarrier != nil {
		if err := syncDirBarrier(); err != nil {
			return fmt.Errorf("%w: %v", ErrCommitted, err)
		}
	}
	directory, err := s.root.OpenFile(".", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCommitted, err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("%w: %v", ErrCommitted, err)
	}
	return nil
}

func (s *Store) removeRegular(name string) error {
	info, err := s.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := regularOwned(info); err != nil {
		return err
	}
	return s.root.Remove(name)
}

func directoryOK(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlink, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("state journal directory %s is not a directory", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s", ErrInsecure, dir)
	}
	return nil
}

func fileMode(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	return regularOwned(info)
}

func regularOwned(info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("state journal path %s is not a regular file", info.Name())
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s", ErrInsecure, info.Name())
	}
	return nil
}

func linkErr(err error) error {
	if errors.Is(err, syscall.ELOOP) {
		return fmt.Errorf("%w: %v", ErrSymlink, err)
	}
	return err
}

func clone(in map[string]Record) map[string]Record {
	out := make(map[string]Record, len(in)+1)
	for id, record := range in {
		out[id] = record
	}
	return out
}

func terminal(phase string) bool {
	switch phase {
	case PhaseDone, PhaseConflict, PhaseClosed:
		return true
	default:
		return false
	}
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
