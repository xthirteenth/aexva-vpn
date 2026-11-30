package agentcontract

// Error is a stable agent-contract failure. HTTP handlers map Code later.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Code
}

// HTTPStatus is the status a future /agent/v1 handler returns for this code.
func (e *Error) HTTPStatus() int {
	if e == nil {
		return 500
	}
	switch e.Code {
	case CodeValidation:
		return 400
	case CodeUnauthenticated, CodeEnrollmentInvalid, CodeEnrollmentExpired, CodeCredentialRevoked:
		return 401
	case CodeNodeMismatch:
		return 403
	case CodeEnrollmentUsed, CodeInvalidTransition, CodeCommandConflict, CodeRotationPending:
		return 409
	default:
		return 500
	}
}

const (
	CodeValidation        = "validation_error"
	CodeUnauthenticated   = "unauthenticated"
	CodeEnrollmentInvalid = "enrollment_invalid"
	CodeEnrollmentExpired = "enrollment_expired"
	CodeEnrollmentUsed    = "enrollment_used"
	CodeNodeMismatch      = "node_mismatch"
	CodeCredentialRevoked = "credential_revoked"
	CodeInvalidTransition = "invalid_transition"
	CodeCommandConflict   = "command_conflict"
	CodeRotationPending   = "rotation_pending"
)

var (
	ErrValidation        = &Error{Code: CodeValidation, Message: "invalid input"}
	ErrUnauthenticated   = &Error{Code: CodeUnauthenticated, Message: "credentials were rejected"}
	ErrEnrollmentInvalid = &Error{Code: CodeEnrollmentInvalid, Message: "enrollment token is invalid"}
	ErrEnrollmentExpired = &Error{Code: CodeEnrollmentExpired, Message: "enrollment token has expired"}
	ErrEnrollmentUsed    = &Error{Code: CodeEnrollmentUsed, Message: "enrollment token was already used"}
	ErrNodeMismatch      = &Error{Code: CodeNodeMismatch, Message: "credential does not belong to this node"}
	ErrCredentialRevoked = &Error{Code: CodeCredentialRevoked, Message: "agent credential is revoked"}
	ErrInvalidTransition = &Error{Code: CodeInvalidTransition, Message: "command cannot accept this event"}
	ErrCommandConflict   = &Error{Code: CodeCommandConflict, Message: "command result contradicts the stored result"}
	ErrRotationPending   = &Error{Code: CodeRotationPending, Message: "retiring credential stays until the new one is confirmed"}
)
