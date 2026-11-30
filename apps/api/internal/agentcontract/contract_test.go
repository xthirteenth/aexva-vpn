package agentcontract

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestEnrollmentAndCredential(t *testing.T) {
	nodeA := "11111111-1111-4111-8111-111111111111"
	nodeB := "22222222-2222-4222-8222-222222222222"
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	secret := strings.Repeat("a", 32)
	sum := HashSecret(secret)
	if len(sum) != 32 || bytes.Equal(sum, []byte(secret)) || bytes.Equal(HashSecret(secret), HashSecret(secret+"x")) {
		t.Fatal("hash")
	}
	if err := ValidEnrollmentWindow(now, now.Add(EnrollmentMaxTTL)); err != nil {
		t.Fatal(err)
	}
	if err := ValidEnrollmentWindow(now, now.Add(EnrollmentMaxTTL+time.Second)); !errors.Is(err, ErrEnrollmentInvalid) {
		t.Fatalf("long window: %v", err)
	}
	tokenID := "44444444-4444-4444-8444-444444444444"
	token := EnrollmentToken{ID: tokenID, NodeID: nodeA, ExpiresAt: now.Add(time.Minute)}
	if err := AdmitEnrollment(token, nodeA, now); err != nil {
		t.Fatal(err)
	}
	token.Used = true
	if err := AdmitEnrollment(token, nodeA, now.Add(time.Hour)); !errors.Is(err, ErrEnrollmentUsed) {
		t.Fatalf("used: %v", err)
	}
	token.Used = false
	if err := AdmitEnrollment(token, nodeA, token.ExpiresAt); !errors.Is(err, ErrEnrollmentExpired) {
		t.Fatalf("expired: %v", err)
	}
	if err := AdmitEnrollment(token, nodeB, now); !errors.Is(err, ErrNodeMismatch) {
		t.Fatalf("node: %v", err)
	}
	credential := Credential{ID: "55555555-5555-4555-8555-555555555555", NodeID: nodeA, SecretHash: sum, Status: CredentialActive, Confirmed: true}
	if err := Authenticate(credential, secret, nodeA); err != nil {
		t.Fatal(err)
	}
	credential.Status = CredentialRetiring
	if err := Authenticate(credential, secret, nodeA); err != nil {
		t.Fatalf("retiring: %v", err)
	}
	credential.Status = CredentialRevoked
	if err := Authenticate(credential, secret, nodeA); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	credential.Status = CredentialActive
	if err := Authenticate(credential, secret+"no", nodeA); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("mismatch: %v", err)
	}
	if err := Authenticate(credential, "", nodeA); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("empty: %v", err)
	}
	if err := Authenticate(credential, secret, nodeB); !errors.Is(err, ErrNodeMismatch) {
		t.Fatalf("foreign node: %v", err)
	}
}

func TestLostEnrollmentResponse(t *testing.T) {
	nodeID := "11111111-1111-4111-8111-111111111111"
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	used := EnrollmentToken{ID: "44444444-4444-4444-8444-444444444444", NodeID: nodeID, ExpiresAt: now.Add(time.Minute), Used: true}
	if err := RevealCredential(used); !errors.Is(err, ErrEnrollmentUsed) {
		t.Fatalf("reveal used: %v", err)
	}
	orphan := Credential{
		ID: "55555555-5555-4555-8555-555555555555", NodeID: nodeID,
		SecretHash: HashSecret(strings.Repeat("a", 32)), Status: CredentialActive,
	}
	revoked, err := RevokeUnconfirmed(orphan)
	if err != nil || revoked.Status != CredentialRevoked || revoked.Confirmed {
		t.Fatalf("orphan: %v %#v", err, revoked)
	}
	if _, err := RevokeUnconfirmed(Credential{
		ID: orphan.ID, NodeID: nodeID, SecretHash: orphan.SecretHash, Status: CredentialActive, Confirmed: true,
	}); !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("confirmed orphan: %v", err)
	}
	replacement := EnrollmentToken{ID: "66666666-6666-4666-8666-666666666666", NodeID: nodeID, ExpiresAt: now.Add(time.Minute)}
	if err := AcceptReplacement(used, replacement); err != nil {
		t.Fatal(err)
	}
	if err := AcceptReplacement(used, used); !errors.Is(err, ErrEnrollmentInvalid) {
		t.Fatalf("same token: %v", err)
	}
	if err := RevealCredential(used); !errors.Is(err, ErrEnrollmentUsed) {
		t.Fatalf("old token still closed: %v", err)
	}
	if err := AdmitEnrollment(replacement, nodeID, now); err != nil {
		t.Fatalf("new token: %v", err)
	}
}

func TestCredentialRotation(t *testing.T) {
	nodeID := "11111111-1111-4111-8111-111111111111"
	oldSecret := strings.Repeat("a", 32)
	newSecret := strings.Repeat("b", 32)
	current := Credential{
		ID: "55555555-5555-4555-8555-555555555555", NodeID: nodeID,
		SecretHash: HashSecret(oldSecret), Status: CredentialActive, Confirmed: true,
	}
	next := Credential{
		ID: "77777777-7777-4777-8777-777777777777", NodeID: nodeID,
		SecretHash: HashSecret(newSecret), Status: CredentialActive,
	}
	retiring, fresh, err := BeginRotation(current, next)
	if err != nil || retiring.Status != CredentialRetiring || fresh.Status != CredentialActive || fresh.Confirmed {
		t.Fatalf("begin: %v %#v %#v", err, retiring, fresh)
	}
	if _, err := Revoke(retiring, false); !errors.Is(err, ErrRotationPending) {
		t.Fatalf("early revoke: %v", err)
	}
	if err := Authenticate(retiring, oldSecret, nodeID); err != nil {
		t.Fatalf("old still works: %v", err)
	}
	confirmation, err := NormalizeConfirmation(CredentialConfirmation{NodeID: strings.ToUpper(nodeID), CredentialID: strings.ToUpper(next.ID)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ConfirmRotation(retiring, fresh, oldSecret, confirmation); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("confirm with old secret: %v", err)
	}
	revoked, confirmed, err := ConfirmRotation(retiring, fresh, newSecret, confirmation)
	if err != nil || revoked.Status != CredentialRevoked || !confirmed.Confirmed || confirmed.Status != CredentialActive {
		t.Fatalf("confirm: %v %#v %#v", err, revoked, confirmed)
	}
	againOld, againNew, err := ConfirmRotation(revoked, confirmed, newSecret, confirmation)
	if err != nil || againOld.Status != CredentialRevoked || !againNew.Confirmed {
		t.Fatalf("repeat confirm: %v %#v %#v", err, againOld, againNew)
	}
	if err := Authenticate(revoked, oldSecret, nodeID); !errors.Is(err, ErrCredentialRevoked) {
		t.Fatalf("old after confirm: %v", err)
	}
	if err := Authenticate(confirmed, newSecret, nodeID); err != nil {
		t.Fatalf("new after confirm: %v", err)
	}
}

func TestMessages(t *testing.T) {
	nodeID := "11111111-1111-4111-8111-111111111111"
	commandID := "33333333-3333-4333-8333-333333333333"
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	secret := strings.Repeat("b", 32)
	enroll, err := NormalizeEnrollment(EnrollmentRequest{NodeID: strings.ToUpper(nodeID), Token: secret})
	if err != nil || enroll.NodeID != nodeID {
		t.Fatalf("enroll: %v %#v", err, enroll)
	}
	if err := ValidateEnrollmentResponse(EnrollmentResponse{NodeID: nodeID, CredentialID: commandID, Credential: secret}); err != nil {
		t.Fatal(err)
	}
	report, err := NormalizeHeartbeat(HeartbeatRequest{
		NodeID: nodeID, ObservedAt: now.Add(-time.Second), AgentVersion: "1.2.0",
		ReportedAvailability: ReportedReachable,
		Addresses:            []string{"VPN.Example", "2001:DB8::1"},
		Engines:              []EngineReport{{Name: "wireguard", Version: "1.0"}},
		Diagnostics:          []Diagnostic{{Code: "disk", Message: "low space"}},
	}, now)
	if err != nil || report.Addresses[0] != "vpn.example" || report.Addresses[1] != "2001:db8::1" {
		t.Fatalf("heartbeat: %v %#v", err, report.Addresses)
	}
	if _, err := NormalizeHeartbeat(HeartbeatRequest{
		NodeID: nodeID, ObservedAt: now, AgentVersion: "1", ReportedAvailability: AvailabilityUnknown,
	}, now); !errors.Is(err, ErrValidation) {
		t.Fatalf("unknown availability: %v", err)
	}
	command := Command{
		ID: commandID, NodeID: nodeID, Type: "catalog.sync", Deadline: now.Add(CommandDefaultDeadline), State: StatePending,
		Secret: &SecretEnvelope{Nonce: bytesN(SecretNonceSize), Ciphertext: []byte("cipher"), KEKVersion: 1},
	}
	if err := ValidateCommand(command, now); err != nil {
		t.Fatal(err)
	}
	command.State = StateSucceeded
	if err := ValidateCommand(command, now); !errors.Is(err, ErrValidation) {
		t.Fatalf("terminal poll: %v", err)
	}
	event, outcome, err := NormalizeResult(CommandResult{CommandID: commandID, Outcome: string(StateFailed), ErrorCode: FailureUnsupportedType})
	if err != nil || event != EventFail || outcome.ErrorCode != FailureUnsupportedType {
		t.Fatalf("result: %v %s %#v", err, event, outcome)
	}
	if ContainsSecret("saw "+secret, secret) != true || ContainsSecret("plain", secret) {
		t.Fatal("secret leak check")
	}
}

func bytesN(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i + 1)
	}
	return out
}
