package crypto

import (
	"bytes"
	"testing"
)

func TestDeriveSeparatesPurposes(t *testing.T) {
	root, err := NewRoot(bytes.Repeat([]byte{9}, 32), 1, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := root.Derive(PurposeSessionReplay, 1)
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := root.Derive(PurposeNodeSecrets, 1)
	if err != nil {
		t.Fatal(err)
	}
	totp, err := root.Derive(PurposeAdminTOTP, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(replay, nodes) || bytes.Equal(replay, totp) || bytes.Equal(nodes, totp) {
		t.Fatal("purpose keys must differ")
	}
	if bytes.Equal(replay, bytes.Repeat([]byte{9}, 32)) {
		t.Fatal("derived key matches the root")
	}
}

func TestSealRoundTripAndRejectsWrongPurpose(t *testing.T) {
	root, err := NewRoot(bytes.Repeat([]byte{4}, 32), 2, bytes.Repeat([]byte{5}, 32), 1)
	if err != nil {
		t.Fatal(err)
	}
	nonce, ciphertext, version, err := root.Seal(PurposeSessionReplay, []byte("session-1"), []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if version != 2 || len(nonce) != 12 {
		t.Fatalf("version %d nonce %d", version, len(nonce))
	}
	plain, err := root.Open(PurposeSessionReplay, version, nonce, ciphertext, []byte("session-1"))
	if err != nil || string(plain) != "payload" {
		t.Fatalf("open %q err %v", plain, err)
	}
	if _, err := root.Open(PurposeNodeSecrets, version, nonce, ciphertext, []byte("session-1")); err == nil {
		t.Fatal("node purpose opened a session ciphertext")
	}
	if _, err := root.Open(PurposeSessionReplay, 1, nonce, ciphertext, []byte("session-1")); err == nil {
		t.Fatal("previous key opened the current ciphertext")
	}
}

func TestFromEnvRequiresKey(t *testing.T) {
	t.Setenv("DATA_ENCRYPTION_KEY", "")
	t.Setenv("DATA_ENCRYPTION_KEY_VERSION", "")
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", "")
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS_VERSION", "")
	if _, err := FromEnv(); err == nil {
		t.Fatal("expected missing key error")
	}
}
