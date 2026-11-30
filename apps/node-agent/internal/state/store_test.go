package state

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPutKeepsPreviousRecordWhenWriteFails(t *testing.T) {
	store := openTest(t)
	original := Record{ID: "c1", Phase: PhaseRunning}
	if err := store.Put(original); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	writeBarrier = func() error { return errors.New("write failed") }
	defer func() { writeBarrier = nil }()
	if err := store.Put(Record{ID: "c1", Phase: PhaseResult, Outcome: "failed"}); err == nil {
		t.Fatal("write error was ignored")
	}
	got, ok := store.Get("c1")
	if !ok || got.Phase != PhaseRunning || got.Outcome != "" {
		t.Fatalf("memory changed: %#v", got)
	}
	after, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatalf("journal changed:\n%s", after)
	}
	if _, err := os.Stat(store.path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary file was left behind")
	}
}

func TestPutKeepsPreviousRecordWhenDiskIsFull(t *testing.T) {
	store := openTest(t)
	if err := store.Put(Record{ID: "c1", Phase: PhaseDelivered}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	writeBarrier = func() error { return syscall.ENOSPC }
	defer func() { writeBarrier = nil }()
	err = store.Put(Record{ID: "c1", Phase: PhaseRunning})
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("error: %v", err)
	}
	got, _ := store.Get("c1")
	if got.Phase != PhaseDelivered {
		t.Fatalf("phase: %s", got.Phase)
	}
	after, err := os.ReadFile(store.path)
	if err != nil || string(after) != string(before) {
		t.Fatalf("disk changed: %v %s", err, after)
	}
	writeBarrier = nil
	if err := store.Put(Record{ID: "c1", Phase: PhaseRunning}); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get("c1")
	if got.Phase != PhaseRunning {
		t.Fatalf("rewrite: %#v", got)
	}
}

func TestCorruptJournalIsNotEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt: %v", err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("empty file: %v", err)
	}
}

func TestSecondProcessCannotLockTheSameJournal(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := Open(path); !errors.Is(err, ErrLocked) {
		t.Fatalf("second open: %v", err)
	}
}

func TestJournalRejectsLoosePermissions(t *testing.T) {
	store := openTest(t)
	if err := store.Put(Record{ID: "c1", Phase: PhaseDone, Outcome: "failed"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(store.path, 0o644); err != nil {
		t.Fatal(err)
	}
	path := store.path
	store.Close()
	if _, err := Open(path); !errors.Is(err, ErrInsecure) {
		t.Fatalf("mode: %v", err)
	}
}

func TestPruneKeepsInFlightAndRecentTerminalHistory(t *testing.T) {
	store := openTest(t)
	for i := 0; i < 40; i++ {
		err := store.Put(Record{
			ID: fmt.Sprintf("done-%02d", i), Phase: PhaseDone, Outcome: "failed",
			UpdatedAt: time.Unix(int64(i), 0).UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Put(Record{ID: "live", Phase: PhaseRunning, UpdatedAt: time.Unix(1, 0).UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(Record{ID: "unsure", Phase: PhaseUncertain, UpdatedAt: time.Unix(1, 0).UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := store.Prune(nil, MaxHistory); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Get("live"); !ok {
		t.Fatal("running record was pruned")
	}
	if _, ok := store.Get("unsure"); !ok {
		t.Fatal("uncertain record was pruned")
	}
	if _, ok := store.Get("done-00"); ok {
		t.Fatal("oldest terminal record was kept")
	}
	if _, ok := store.Get("done-08"); !ok {
		t.Fatal("recent terminal record was pruned")
	}
	if got := len(store.Commands); got != MaxHistory+2 {
		t.Fatalf("records: %d", got)
	}
}

func TestCommittedFileStaysInMemoryWhenDirectorySyncFails(t *testing.T) {
	store := openTest(t)
	syncDirBarrier = func() error { return errors.New("sync directory") }
	defer func() { syncDirBarrier = nil }()
	err := store.Put(Record{ID: "c1", Phase: PhaseResult, Outcome: "failed", ErrorCode: "unsupported_type"})
	if !errors.Is(err, ErrCommitted) {
		t.Fatalf("error: %v", err)
	}
	got, ok := store.Get("c1")
	if !ok || got.Phase != PhaseResult || got.Outcome != "failed" {
		t.Fatalf("memory lost the committed record: %#v", got)
	}
	body, err := os.ReadFile(store.path)
	if err != nil || !bytes.Contains(body, []byte(`"phase": "result"`)) {
		t.Fatalf("file: %v %s", err, body)
	}
}

func TestSymlinkJournalAndTempAreRejected(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, "state.json")
	if err := os.Symlink(target, journal); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(journal); !errors.Is(err, ErrSymlink) {
		t.Fatalf("journal symlink: %v", err)
	}
	body, err := os.ReadFile(target)
	if err != nil || string(body) != "secret" {
		t.Fatalf("target changed: %v %s", err, body)
	}
	_ = os.Remove(journal)
	store, err := Open(journal)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	tmp := journal + ".tmp"
	if err := os.Symlink(target, tmp); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(Record{ID: "c1", Phase: PhaseRunning}); !errors.Is(err, ErrSymlink) {
		t.Fatalf("temp symlink: %v", err)
	}
	body, err = os.ReadFile(target)
	if err != nil || string(body) != "secret" {
		t.Fatalf("temp write followed the link: %v %s", err, body)
	}
	if _, ok := store.Get("c1"); ok {
		t.Fatal("failed write changed memory")
	}
}

func TestInsecureDirectoryIsRejected(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(dir, "state.json")); !errors.Is(err, ErrInsecure) {
		t.Fatalf("directory mode: %v", err)
	}
}

func TestRenameFailureKeepsThePreviousJournal(t *testing.T) {
	store := openTest(t)
	if err := store.Put(Record{ID: "c1", Phase: PhaseDelivered}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	renameBarrier = func() error { return errors.New("rename failed") }
	err = store.Put(Record{ID: "c1", Phase: PhaseRunning})
	renameBarrier = nil
	if err == nil {
		t.Fatal("rename error was ignored")
	}
	got, _ := store.Get("c1")
	if got.Phase != PhaseDelivered {
		t.Fatalf("memory: %#v", got)
	}
	after, err := os.ReadFile(store.path)
	if err != nil || string(after) != string(before) {
		t.Fatalf("disk: %v %s", err, after)
	}
	if _, err := os.Stat(store.path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary file remained")
	}
	if err := store.Put(Record{ID: "c1", Phase: PhaseResult, Outcome: "failed"}); err != nil {
		t.Fatal(err)
	}
	got, _ = store.Get("c1")
	if got.Phase != PhaseResult {
		t.Fatalf("rewrite: %#v", got)
	}
}

func openTest(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}
