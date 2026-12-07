package naive

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"syscall"

	"github.com/aexva/vpn/apps/node-agent/internal/executor"
)

const (
	secretPurpose = "aexva/node-command/v1"
	nonceSize     = 12
)

// commandAAD binds a ciphertext to one node, command type and username.
// The backend seals with the same text. The command id is not part of it:
// the id is chosen when the row is inserted, after the ciphertext exists.
func commandAAD(nodeID, commandType, username string) []byte {
	return []byte(secretPurpose + "\n" + nodeID + "\n" + commandType + "\n" + username)
}

// Key is the AES key derived for node command secrets.
// It is not the backend root key.
type Key struct {
	Version int
	Bytes   []byte
}

func loadKey(path string) (Key, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Key{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return Key{}, errors.New("command key file is not private")
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	var stored struct {
		Version int    `json:"version"`
		Key     string `json:"key"`
	}
	if err := json.Unmarshal(body, &stored); err != nil || stored.Version < 1 {
		return Key{}, errors.New("command key file is invalid")
	}
	raw, err := base64.StdEncoding.DecodeString(stored.Key)
	if err != nil || len(raw) != 32 {
		return Key{}, errors.New("command key file is invalid")
	}
	return Key{Version: stored.Version, Bytes: raw}, nil
}

func openSecret(key Key, command executor.Command, username string) ([]byte, error) {
	if command.Secret == nil || key.Version != command.Secret.KEKVersion || len(command.Secret.Nonce) != nonceSize {
		return nil, errDecrypt
	}
	block, err := aes.NewCipher(key.Bytes)
	if err != nil {
		return nil, errDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errDecrypt
	}
	plain, err := gcm.Open(nil, command.Secret.Nonce, command.Secret.Ciphertext, commandAAD(command.NodeID, command.Type, username))
	if err != nil {
		return nil, errDecrypt
	}
	return plain, nil
}

// Seal encrypts a password with the node command key.
// The node uses it in tests. Production encryption happens on the backend.
func Seal(key Key, nodeID, commandType, username string, password []byte) (executor.Secret, error) {
	block, err := aes.NewCipher(key.Bytes)
	if err != nil {
		return executor.Secret{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return executor.Secret{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return executor.Secret{}, err
	}
	return executor.Secret{
		Nonce:      nonce,
		Ciphertext: gcm.Seal(nil, nonce, password, commandAAD(nodeID, commandType, username)),
		KEKVersion: key.Version,
	}, nil
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errSymlink
	}
	return nil
}

func linkErr(err error) error {
	if errors.Is(err, syscall.ELOOP) {
		return errSymlink
	}
	return err
}
