package agent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"testing"
	"time"

	"github.com/aexva/vpn/apps/api/internal/platform/crypto"
)

func TestNaiveCommandAADMatchesNode(t *testing.T) {
	got := string(NaiveCommandAAD("11111111-1111-4111-8111-111111111111", "naive.access.ensure", "alice"))
	want := "aexva/node-command/v1\n11111111-1111-4111-8111-111111111111\nnaive.access.ensure\nalice"
	if got != want {
		t.Fatalf("aad changed")
	}
}

func TestScheduleNaiveKeepsPasswordSealed(t *testing.T) {
	svc := NewService(requirePool(t))
	nodeID := newNode(t, "jp-naive-1")
	const password = "NaiveHorseBattery"
	rootKey := bytes.Repeat([]byte{7}, 32)
	keys, err := crypto.NewRoot(rootKey, 1, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	command, err := svc.ScheduleNaiveEnsure(context.Background(), keys, nodeID, "alice", password, 1, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var payload, nonce, ciphertext []byte
	var version int
	err = requirePool(t).QueryRow(context.Background(), `
		SELECT public_payload, secret_nonce, secret_ciphertext, kek_version
		  FROM node_commands WHERE id = $1`, command.ID).Scan(&payload, &nonce, &ciphertext, &version)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(payload, []byte(password)) || bytes.Contains(ciphertext, []byte(password)) || bytes.Contains(nonce, []byte(password)) {
		t.Fatal("password stored in the clear")
	}
	if !bytes.Contains(payload, []byte(`"username":"alice"`)) || bytes.Contains(payload, []byte("password")) {
		t.Fatal("public payload is not the access description")
	}
	derived, err := keys.Derive(crypto.PurposeNodeSecrets, version)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, NaiveCommandAAD(nodeID, naiveEnsure, "alice"))
	if err != nil || string(plain) != password {
		t.Fatal("node key did not open the command")
	}
	revoked, err := svc.ScheduleNaiveRevoke(context.Background(), nodeID, "alice", 2, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var secret []byte
	if err := requirePool(t).QueryRow(context.Background(), `SELECT secret_ciphertext FROM node_commands WHERE id = $1`, revoked.ID).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	if secret != nil {
		t.Fatal("revoke stored a secret")
	}
}
