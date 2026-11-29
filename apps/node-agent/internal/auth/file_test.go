package auth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "credential.json")
	secret := "abcdefghijklmnopqrstuvwxyz012345"
	if err := Save(path, Credential{CredentialID: "55555555-5555-4555-8555-555555555555", Secret: secret}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("mode %s", info.Mode())
	}
	loaded, err := Load(path)
	if err != nil || loaded.Secret != secret {
		t.Fatalf("load: %v %#v", err, loaded)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("group-readable credential was accepted")
	}
}
