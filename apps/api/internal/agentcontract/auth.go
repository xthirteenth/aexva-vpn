package agentcontract

import (
	"crypto/sha256"
	"crypto/subtle"
	"time"
)

const (
	// EnrollmentMaxTTL is the longest life an enrollment token may be given.
	// The issuer may choose a shorter window. The token is still single-use.
	EnrollmentMaxTTL = 15 * time.Minute

	// HeartbeatInterval is how often a healthy agent reports.
	HeartbeatInterval = 30 * time.Second

	// HeartbeatStaleAfter is how long the backend treats a missing report as
	// silence. Silence means availability unknown. The agent cannot send that
	// value itself.
	HeartbeatStaleAfter = 90 * time.Second

	// MaxClockSkew is how far ObservedAt may sit ahead of the backend clock.
	MaxClockSkew = 30 * time.Second

	// CommandPollInterval is how often the agent asks for open commands.
	CommandPollInterval = 15 * time.Second

	// CommandDefaultDeadline is the deadline used when the issuer does not
	// choose a shorter one.
	CommandDefaultDeadline = 2 * time.Minute

	// CommandMaxDeadline is the longest delay before an open command expires.
	CommandMaxDeadline = 24 * time.Hour
)

// CredentialStatus is the lifecycle of one agent secret.
type CredentialStatus string

const (
	CredentialActive   CredentialStatus = "active"
	CredentialRetiring CredentialStatus = "retiring"
	CredentialRevoked  CredentialStatus = "revoked"
)

// EnrollmentToken is the backend's stored view of a one-time token.
// Plaintext is not part of this value. The caller stores HashSecret only.
// ID distinguishes a replacement token from the token it replaces.
type EnrollmentToken struct {
	ID        string
	NodeID    string
	ExpiresAt time.Time
	Used      bool
}

// Credential is the backend's stored view of a long-lived agent secret.
// Confirmed is true only after the agent proves it is using this secret.
type Credential struct {
	ID         string
	NodeID     string
	SecretHash []byte
	Status     CredentialStatus
	Confirmed  bool
}

// HashSecret is the only form of an enrollment token or agent credential that
// the backend may store. The result is SHA-256 and is not the HKDF key used
// for a command ciphertext.
func HashSecret(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// ValidEnrollmentWindow checks the lifetime an issuer is about to store.
func ValidEnrollmentWindow(starts, expires time.Time) error {
	if starts.IsZero() || !expires.After(starts) || expires.Sub(starts) > EnrollmentMaxTTL {
		return ErrEnrollmentInvalid
	}
	return nil
}

// AdmitEnrollment decides whether a stored token may be consumed now.
// A used token stays used even when it is also past its expiry.
func AdmitEnrollment(token EnrollmentToken, requestedNode string, now time.Time) error {
	if !uuidOK(token.ID) || !uuidOK(token.NodeID) || !uuidOK(requestedNode) || token.ExpiresAt.IsZero() || now.IsZero() {
		return ErrEnrollmentInvalid
	}
	if token.Used {
		return ErrEnrollmentUsed
	}
	if !now.Before(token.ExpiresAt) {
		return ErrEnrollmentExpired
	}
	if token.NodeID != requestedNode {
		return ErrNodeMismatch
	}
	return nil
}

// RevealCredential reports whether the plaintext secret minted for this token
// may be placed in a response. A used token never qualifies. The secret is not
// a return value: a lost response is not repaired by calling this again.
func RevealCredential(token EnrollmentToken) error {
	if !uuidOK(token.ID) || !uuidOK(token.NodeID) || token.ExpiresAt.IsZero() {
		return ErrEnrollmentInvalid
	}
	if token.Used {
		return ErrEnrollmentUsed
	}
	return nil
}

// AcceptReplacement accepts an administrator's fresh one-time token for the
// same node. The previous token stays used. The replacement carries no secret
// and does not reopen the credential minted for the lost response.
func AcceptReplacement(previous, next EnrollmentToken) error {
	if !uuidOK(previous.ID) || !uuidOK(next.ID) || previous.ID == next.ID || previous.ExpiresAt.IsZero() || next.ExpiresAt.IsZero() {
		return ErrEnrollmentInvalid
	}
	if !previous.Used || next.Used {
		return ErrEnrollmentInvalid
	}
	if !uuidOK(previous.NodeID) || previous.NodeID != next.NodeID {
		return ErrNodeMismatch
	}
	return nil
}

// RevokeUnconfirmed retires a credential the agent never confirmed.
// This is the lost-response path. A confirmed credential is not revoked here.
func RevokeUnconfirmed(credential Credential) (Credential, error) {
	if err := credentialShape(credential); err != nil {
		return Credential{}, err
	}
	if credential.Confirmed {
		return Credential{}, ErrInvalidTransition
	}
	if credential.Status == CredentialRevoked {
		return credential, nil
	}
	if credential.Status != CredentialActive {
		return Credential{}, ErrInvalidTransition
	}
	credential.Status = CredentialRevoked
	return credential, nil
}

// BeginRotation moves a confirmed active credential to retiring and pairs it
// with a new unconfirmed active credential. The retiring secret still
// authenticates. This does not revoke it.
func BeginRotation(current, next Credential) (Credential, Credential, error) {
	if err := credentialShape(current); err != nil {
		return Credential{}, Credential{}, err
	}
	if err := credentialShape(next); err != nil {
		return Credential{}, Credential{}, err
	}
	if current.ID == next.ID || current.NodeID != next.NodeID || subtle.ConstantTimeCompare(current.SecretHash, next.SecretHash) == 1 {
		return Credential{}, Credential{}, ErrValidation
	}
	if current.Status == CredentialRetiring && next.Status == CredentialActive && !next.Confirmed {
		return current, next, nil
	}
	if current.Status != CredentialActive || !current.Confirmed || next.Status != CredentialActive || next.Confirmed {
		return Credential{}, Credential{}, ErrInvalidTransition
	}
	current.Status = CredentialRetiring
	return current, next, nil
}

// ConfirmRotation records that the agent presented the new secret and named
// its credential id. Only then is the retiring credential revoked.
func ConfirmRotation(retiring, next Credential, presented string, confirmation CredentialConfirmation) (Credential, Credential, error) {
	if err := credentialShape(retiring); err != nil {
		return Credential{}, Credential{}, err
	}
	if err := credentialShape(next); err != nil {
		return Credential{}, Credential{}, err
	}
	if confirmation.NodeID != next.NodeID {
		return Credential{}, Credential{}, ErrNodeMismatch
	}
	if confirmation.CredentialID != next.ID || retiring.ID == next.ID || retiring.NodeID != next.NodeID {
		return Credential{}, Credential{}, ErrValidation
	}
	if err := Authenticate(next, presented, next.NodeID); err != nil {
		return Credential{}, Credential{}, err
	}
	if next.Status != CredentialActive {
		return Credential{}, Credential{}, ErrInvalidTransition
	}
	if retiring.Status == CredentialRevoked && next.Confirmed {
		return retiring, next, nil
	}
	if retiring.Status != CredentialRetiring {
		return Credential{}, Credential{}, ErrInvalidTransition
	}
	next.Confirmed = true
	retiring.Status = CredentialRevoked
	return retiring, next, nil
}

// Revoke moves a credential to revoked. A retiring credential waits until the
// successor is confirmed. Repeating the call on an already revoked credential
// keeps it revoked.
func Revoke(credential Credential, successorConfirmed bool) (Credential, error) {
	if err := credentialShape(credential); err != nil {
		return Credential{}, err
	}
	switch credential.Status {
	case CredentialRevoked:
		return credential, nil
	case CredentialRetiring:
		if !successorConfirmed {
			return Credential{}, ErrRotationPending
		}
		credential.Status = CredentialRevoked
		return credential, nil
	case CredentialActive:
		if !credential.Confirmed {
			return Credential{}, ErrInvalidTransition
		}
		credential.Status = CredentialRevoked
		return credential, nil
	default:
		return Credential{}, ErrValidation
	}
}

func credentialShape(credential Credential) error {
	if !uuidOK(credential.ID) || !uuidOK(credential.NodeID) || len(credential.SecretHash) != sha256.Size {
		return ErrValidation
	}
	switch credential.Status {
	case CredentialActive, CredentialRetiring, CredentialRevoked:
		return nil
	default:
		return ErrValidation
	}
}

// Authenticate checks a presented secret against a stored hash.
// Active and retiring credentials both pass. Revoked does not.
// A hash mismatch and an empty secret share ErrUnauthenticated.
func Authenticate(credential Credential, presented, nodeID string) error {
	if presented == "" || len(credential.SecretHash) != sha256.Size || !uuidOK(nodeID) || !uuidOK(credential.ID) || !uuidOK(credential.NodeID) {
		return ErrUnauthenticated
	}
	sum := HashSecret(presented)
	if subtle.ConstantTimeCompare(sum, credential.SecretHash) != 1 {
		return ErrUnauthenticated
	}
	if credential.NodeID != nodeID {
		return ErrNodeMismatch
	}
	switch credential.Status {
	case CredentialActive, CredentialRetiring:
		return nil
	case CredentialRevoked:
		return ErrCredentialRevoked
	default:
		return ErrUnauthenticated
	}
}
