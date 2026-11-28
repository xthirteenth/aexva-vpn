package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const (
	PurposeSessionReplay = "aexva/session-replay/v1"
	PurposeNodeSecrets   = "aexva/node-secrets/v1"
	PurposeAdminTOTP     = "aexva/admin-totp/v1"
)

// Root is the process key encryption key. AES uses only HKDF output, never these bytes.
type Root struct {
	current         []byte
	currentVersion  int
	previous        []byte
	previousVersion int
}

func FromEnv() (Root, error) {
	version, err := versionEnv("DATA_ENCRYPTION_KEY_VERSION", 1)
	if err != nil {
		return Root{}, err
	}
	current, err := decodeKey("DATA_ENCRYPTION_KEY", true)
	if err != nil {
		return Root{}, err
	}
	previous, err := decodeKey("DATA_ENCRYPTION_KEY_PREVIOUS", false)
	if err != nil {
		return Root{}, err
	}
	previousVersion := 0
	if previous != nil {
		previousVersion, err = versionEnv("DATA_ENCRYPTION_KEY_PREVIOUS_VERSION", 0)
		if err != nil {
			return Root{}, err
		}
		if previousVersion == 0 {
			return Root{}, errors.New("DATA_ENCRYPTION_KEY_PREVIOUS_VERSION is required")
		}
	}
	return NewRoot(current, version, previous, previousVersion)
}

func NewRoot(current []byte, version int, previous []byte, previousVersion int) (Root, error) {
	if len(current) != 32 {
		return Root{}, errors.New("encryption key must be 32 bytes")
	}
	if version < 1 {
		return Root{}, errors.New("encryption key version must be positive")
	}
	if previous == nil {
		if previousVersion != 0 {
			return Root{}, errors.New("previous encryption key version requires the key")
		}
		return Root{current: append([]byte(nil), current...), currentVersion: version}, nil
	}
	if len(previous) != 32 {
		return Root{}, errors.New("previous encryption key must be 32 bytes")
	}
	if previousVersion < 1 || previousVersion == version {
		return Root{}, errors.New("previous encryption key version must differ from the current version")
	}
	return Root{
		current:         append([]byte(nil), current...),
		currentVersion:  version,
		previous:        append([]byte(nil), previous...),
		previousVersion: previousVersion,
	}, nil
}

func (r Root) CurrentVersion() int {
	return r.currentVersion
}

// Derive returns a purpose-specific AES key for one root version.
func (r Root) Derive(purpose string, version int) ([]byte, error) {
	var root []byte
	switch version {
	case r.currentVersion:
		root = r.current
	case r.previousVersion:
		root = r.previous
	default:
		return nil, errors.New("encryption key version is not available")
	}
	if len(root) != 32 || purpose == "" {
		return nil, errors.New("encryption key version is not available")
	}
	salt := []byte(fmt.Sprintf("aexva-kek-v%d", version))
	reader := hkdf.New(sha256.New, root, salt, []byte(purpose))
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

func (r Root) Seal(purpose string, aad, plaintext []byte) (nonce, ciphertext []byte, version int, err error) {
	key, err := r.Derive(purpose, r.currentVersion)
	if err != nil {
		return nil, nil, 0, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, 0, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, 0, err
	}
	return nonce, gcm.Seal(nil, nonce, plaintext, aad), r.currentVersion, nil
}

func (r Root) Open(purpose string, version int, nonce, ciphertext, aad []byte) ([]byte, error) {
	key, err := r.Derive(purpose, version)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("ciphertext authentication failed")
	}
	return plain, nil
}

func versionEnv(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return value, nil
}

func decodeKey(name string, required bool) ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		if required {
			return nil, fmt.Errorf("%s is required", name)
		}
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		key, err = base64.RawStdEncoding.DecodeString(raw)
	}
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes in base64", name)
	}
	return key, nil
}
