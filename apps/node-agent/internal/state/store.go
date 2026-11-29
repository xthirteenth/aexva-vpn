// Package state remembers which commands this process already reported.
// The file is local to the agent machine. It is not the backend command log.
package state

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const (
	PhaseDelivered = "delivered"
	PhaseRunning   = "running"
	PhaseDone      = "done"
)

// Record is the last step this agent completed for one command id.
type Record struct {
	ID        string `json:"id"`
	Phase     string `json:"phase"`
	Outcome   string `json:"outcome,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	Digest    string `json:"digest,omitempty"`
}

// Store is the on-disk set of records.
type Store struct {
	path     string
	Commands map[string]Record `json:"commands"`
}

func Open(path string) (*Store, error) {
	store := &Store{path: path, Commands: map[string]Record{}}
	body, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return store, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, store); err != nil {
		return nil, err
	}
	store.path = path
	if store.Commands == nil {
		store.Commands = map[string]Record{}
	}
	return store, nil
}

func (s *Store) Get(id string) (Record, bool) {
	record, ok := s.Commands[id]
	return record, ok
}

func (s *Store) Put(record Record) error {
	if s.Commands == nil {
		s.Commands = map[string]Record{}
	}
	s.Commands[record.ID] = record
	return s.save()
}

func (s *Store) save() error {
	body, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	temp := s.path + ".tmp"
	if err := os.WriteFile(temp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(temp, s.path)
}
