// Package auth stores the agent credential on the local machine.
// The plaintext secret never leaves this file except as an Authorization header.
package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Credential is the secret the agent presents to the backend.
type Credential struct {
	CredentialID string `json:"credential_id"`
	Secret       string `json:"credential"`
}

// Save writes the credential so only the owner can read it.
func Save(path string, credential Credential) error {
	if credential.CredentialID == "" || credential.Secret == "" {
		return fmt.Errorf("credential is incomplete")
	}
	body, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	body = append(body, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp := path + ".tmp"
	file, err := os.OpenFile(temp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(body)
	closeErr := file.Close()
	if writeErr != nil {
		_ = os.Remove(temp)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(temp)
		return closeErr
	}
	return os.Rename(temp, path)
}

// Load reads a credential file and refuses a mode other users can read.
func Load(path string) (Credential, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Credential{}, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return Credential{}, fmt.Errorf("credential file %s is readable by other users", path)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return Credential{}, err
	}
	var credential Credential
	if err := json.Unmarshal(body, &credential); err != nil {
		return Credential{}, err
	}
	if credential.CredentialID == "" || credential.Secret == "" {
		return Credential{}, fmt.Errorf("credential file is incomplete")
	}
	return credential, nil
}
