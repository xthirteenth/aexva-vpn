package agentcontract

import (
	"net"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// Paths are the agent API. The agent calls them. The backend does not
	// open a management port on the VPN server.
	PathEnroll            = "/agent/v1/enroll"
	PathHeartbeat         = "/agent/v1/heartbeat"
	PathCommands          = "/agent/v1/commands"
	PathCommandReceipt    = "/agent/v1/commands/{command_id}/receipt"
	PathCommandProgress   = "/agent/v1/commands/{command_id}/progress"
	PathCommandResult     = "/agent/v1/commands/{command_id}/result"
	PathCredentialConfirm = "/agent/v1/credentials/{credential_id}/confirm"

	SchemeBearer = "Bearer"

	// CommandPollCacheControl is the Cache-Control value of GET /agent/v1/commands.
	// The response is not stored by the agent, a proxy, or a browser cache.
	CommandPollCacheControl = "no-store"

	ReportedReachable   = "reachable"
	ReportedUnreachable = "unreachable"

	// AvailabilityUnknown is what the backend records when no fresh heartbeat
	// has arrived. Agents do not send it.
	AvailabilityUnknown = "unknown"

	// FailureUnsupportedType is the error code an agent uses when it does not
	// understand Command.Type. The type itself stays opaque to this package.
	FailureUnsupportedType = "unsupported_type"

	MaxPublicPayload     = 64 << 10
	MaxSecretCiphertext  = 64 << 10
	SecretNonceSize      = 12
	MaxDiagnostics       = 8
	MaxDiagnosticMessage = 512
	MaxReportedAddresses = 8
	MaxReportedEngines   = 8
	MinPresentedSecret   = 32
	MaxPresentedSecret   = 256
)

var (
	uuidPattern  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tokenPattern = regexp.MustCompile(`^[a-z][a-z0-9]*([._-][a-z0-9]+)*$`)
	hostPattern  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// EnrollmentRequest is the body of POST /agent/v1/enroll.
// Authorization carries the one-time token. The body repeats the node the
// token was issued for so a token cannot be spent on a different node.
type EnrollmentRequest struct {
	NodeID string
	Token  string
}

// EnrollmentResponse is shown once. Credential is the new long-lived secret.
// Callers persist HashSecret(Credential), never Credential.
type EnrollmentResponse struct {
	NodeID       string
	CredentialID string
	Credential   string
}

// EngineReport names a build the agent can see. It is not a protocol adapter
// and it does not carry a configuration.
type EngineReport struct {
	Name    string
	Version string
}

// Diagnostic is a short agent or command note. It must not contain a secret.
type Diagnostic struct {
	Code    string
	Message string
}

// HeartbeatRequest is the agent's local report. It does not set the catalog
// admin status and it does not by itself mark the node reachable.
type HeartbeatRequest struct {
	NodeID               string
	ObservedAt           time.Time
	AgentVersion         string
	ReportedAvailability string
	Addresses            []string
	Engines              []EngineReport
	Diagnostics          []Diagnostic
}

// HeartbeatResponse tells the agent when to report again.
type HeartbeatResponse struct {
	ServerTime         time.Time
	NextHeartbeatAfter time.Duration
}

// SecretEnvelope is ciphertext. This package does not encrypt or decrypt it.
type SecretEnvelope struct {
	Nonce      []byte
	Ciphertext []byte
	KEKVersion int
}

// Command is one backend instruction. Type and PublicPayload are opaque.
// ID is the idempotency key.
type Command struct {
	ID            string
	NodeID        string
	Type          string
	PublicPayload []byte
	Secret        *SecretEnvelope
	Deadline      time.Time
	State         State
}

// CommandReceipt asks the backend to apply EventReceive.
type CommandReceipt struct {
	CommandID string
}

// CommandProgress asks the backend to apply EventStart.
type CommandProgress struct {
	CommandID string
}

// CommandResult asks the backend to apply EventSucceed or EventFail.
type CommandResult struct {
	CommandID   string
	Outcome     string
	Digest      string
	ErrorCode   string
	Diagnostics []Diagnostic
}

// CredentialConfirmation is the agent proof that it holds the new secret and
// is using it. The bearer token of that request is the new secret.
type CredentialConfirmation struct {
	NodeID       string
	CredentialID string
}

// Header is one response directive the future handler copies onto the wire.
type Header struct {
	Name  string
	Value string
}

// CommandPollHeaders forbids caches from storing GET /agent/v1/commands.
func CommandPollHeaders() []Header {
	return []Header{{Name: "Cache-Control", Value: CommandPollCacheControl}}
}

// NormalizeConfirmation checks the credential confirmation body.
func NormalizeConfirmation(in CredentialConfirmation) (CredentialConfirmation, error) {
	in.NodeID = strings.ToLower(strings.TrimSpace(in.NodeID))
	in.CredentialID = strings.ToLower(strings.TrimSpace(in.CredentialID))
	if !uuidOK(in.NodeID) || !uuidOK(in.CredentialID) {
		return CredentialConfirmation{}, ErrValidation
	}
	return in, nil
}

// NormalizeEnrollment checks the enroll body and returns the canonical node id.
func NormalizeEnrollment(in EnrollmentRequest) (EnrollmentRequest, error) {
	in.NodeID = strings.ToLower(strings.TrimSpace(in.NodeID))
	in.Token = strings.TrimSpace(in.Token)
	if !uuidOK(in.NodeID) || !presentedSecret(in.Token) {
		return EnrollmentRequest{}, ErrValidation
	}
	return in, nil
}

// ValidateEnrollmentResponse checks the one-time credential body.
func ValidateEnrollmentResponse(in EnrollmentResponse) error {
	if !uuidOK(in.NodeID) || !uuidOK(in.CredentialID) || !presentedSecret(in.Credential) {
		return ErrValidation
	}
	return nil
}

// NormalizeHeartbeat checks a report and canonicalizes addresses.
func NormalizeHeartbeat(in HeartbeatRequest, now time.Time) (HeartbeatRequest, error) {
	in.NodeID = strings.ToLower(strings.TrimSpace(in.NodeID))
	in.AgentVersion = strings.TrimSpace(in.AgentVersion)
	in.ReportedAvailability = strings.TrimSpace(in.ReportedAvailability)
	if !uuidOK(in.NodeID) || now.IsZero() || in.ObservedAt.IsZero() || !versionOK(in.AgentVersion) {
		return HeartbeatRequest{}, ErrValidation
	}
	if in.ObservedAt.After(now.Add(MaxClockSkew)) || now.Sub(in.ObservedAt) > HeartbeatStaleAfter {
		return HeartbeatRequest{}, ErrValidation
	}
	if in.ReportedAvailability != ReportedReachable && in.ReportedAvailability != ReportedUnreachable {
		return HeartbeatRequest{}, ErrValidation
	}
	addresses, err := normalizeAddresses(in.Addresses)
	if err != nil {
		return HeartbeatRequest{}, err
	}
	engines, err := normalizeEngines(in.Engines)
	if err != nil {
		return HeartbeatRequest{}, err
	}
	diagnostics, err := normalizeDiagnostics(in.Diagnostics)
	if err != nil {
		return HeartbeatRequest{}, err
	}
	in.Addresses = addresses
	in.Engines = engines
	in.Diagnostics = diagnostics
	return in, nil
}

// ValidateCommand checks a command the backend is allowed to show the agent.
func ValidateCommand(in Command, now time.Time) error {
	if !uuidOK(in.ID) || !uuidOK(in.NodeID) || !token(in.Type) || !Selectable(in.State) || now.IsZero() || in.Deadline.IsZero() {
		return ErrValidation
	}
	if !in.Deadline.After(now) || in.Deadline.Sub(now) > CommandMaxDeadline {
		return ErrValidation
	}
	if len(in.PublicPayload) > MaxPublicPayload {
		return ErrValidation
	}
	if in.Secret == nil {
		return nil
	}
	if len(in.Secret.Nonce) != SecretNonceSize || len(in.Secret.Ciphertext) == 0 || len(in.Secret.Ciphertext) > MaxSecretCiphertext || in.Secret.KEKVersion < 1 {
		return ErrValidation
	}
	return nil
}

// NormalizeResult checks a terminal report and returns the outcome to store.
func NormalizeResult(in CommandResult) (Event, Outcome, error) {
	in.CommandID = strings.ToLower(strings.TrimSpace(in.CommandID))
	in.Outcome = strings.TrimSpace(in.Outcome)
	in.Digest = strings.TrimSpace(in.Digest)
	in.ErrorCode = strings.TrimSpace(in.ErrorCode)
	if !uuidOK(in.CommandID) {
		return "", Outcome{}, ErrValidation
	}
	var event Event
	switch in.Outcome {
	case string(StateSucceeded):
		event = EventSucceed
	case string(StateFailed):
		event = EventFail
	default:
		return "", Outcome{}, ErrValidation
	}
	if _, err := normalizeDiagnostics(in.Diagnostics); err != nil {
		return "", Outcome{}, err
	}
	outcome := Outcome{Digest: in.Digest, ErrorCode: in.ErrorCode}
	if event == EventSucceed {
		outcome.ErrorCode = ""
		if in.ErrorCode != "" {
			return "", Outcome{}, ErrValidation
		}
	}
	if event == EventFail {
		outcome.Digest = ""
		if in.Digest != "" {
			return "", Outcome{}, ErrValidation
		}
	}
	if err := validateEvent(event, outcome); err != nil {
		return "", Outcome{}, err
	}
	return event, outcome, nil
}

// ContainsSecret reports whether text includes one of the presented secrets.
// Handlers reject diagnostics that do.
func ContainsSecret(text string, secrets ...string) bool {
	for _, secret := range secrets {
		if secret != "" && strings.Contains(text, secret) {
			return true
		}
	}
	return false
}

func normalizeAddresses(values []string) ([]string, error) {
	if len(values) > MaxReportedAddresses {
		return nil, ErrValidation
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 253 || strings.ContainsAny(value, " \t\r\n") || strings.Contains(value, "://") {
			return nil, ErrValidation
		}
		if ip := net.ParseIP(value); ip != nil {
			value = ip.String()
		} else {
			value = strings.ToLower(value)
			if !hostPattern.MatchString(value) {
				return nil, ErrValidation
			}
		}
		if _, ok := seen[value]; ok {
			return nil, ErrValidation
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out, nil
}

func normalizeEngines(values []EngineReport) ([]EngineReport, error) {
	if len(values) > MaxReportedEngines {
		return nil, ErrValidation
	}
	out := make([]EngineReport, 0, len(values))
	for _, value := range values {
		value.Name = strings.TrimSpace(value.Name)
		value.Version = strings.TrimSpace(value.Version)
		if !token(value.Name) || !versionOK(value.Version) {
			return nil, ErrValidation
		}
		out = append(out, value)
	}
	return out, nil
}

func normalizeDiagnostics(values []Diagnostic) ([]Diagnostic, error) {
	if len(values) > MaxDiagnostics {
		return nil, ErrValidation
	}
	out := make([]Diagnostic, 0, len(values))
	for _, value := range values {
		value.Code = strings.TrimSpace(value.Code)
		value.Message = strings.TrimSpace(value.Message)
		if !token(value.Code) || value.Message == "" || utf8.RuneCountInString(value.Message) > MaxDiagnosticMessage || strings.ContainsRune(value.Message, 0) {
			return nil, ErrValidation
		}
		out = append(out, value)
	}
	return out, nil
}

func uuidOK(value string) bool {
	return uuidPattern.MatchString(value)
}

func token(value string) bool {
	return len(value) >= 1 && len(value) <= 64 && tokenPattern.MatchString(value)
}

func presentedSecret(value string) bool {
	if len(value) < MinPresentedSecret || len(value) > MaxPresentedSecret || strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

func versionOK(value string) bool {
	if value == "" || len(value) > 32 || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	parts := strings.Split(value, ".")
	if len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 8 || (len(part) > 1 && part[0] == '0') {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}
