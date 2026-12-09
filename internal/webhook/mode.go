package webhook

import "fmt"

// Mode controls what happens to a request that violates a policy. The modes
// mirror ValidatingAdmissionPolicyBinding validationActions.
type Mode string

const (
	// ModeDeny rejects violating requests (validationActions: ["Deny"]).
	ModeDeny Mode = "deny"
	// ModeWarn admits violating requests, returns a warning to the client and
	// records an audit annotation (validationActions: ["Audit","Warn"]).
	ModeWarn Mode = "warn"
	// ModeAudit admits violating requests and only records them: an audit
	// annotation, the log and the metrics. The client sees nothing
	// (validationActions: ["Audit"]).
	ModeAudit Mode = "audit"
)

// ParseMode validates a mode string.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case ModeDeny, ModeWarn, ModeAudit:
		return Mode(s), nil
	}
	return "", fmt.Errorf("invalid mode %q: must be %q, %q or %q", s, ModeDeny, ModeWarn, ModeAudit)
}

// violation builds the response for a request that violates a policy.
// auditKey is the audit annotation key (the API server prefixes it with the
// webhook name).
func (m Mode) violation(req *AdmissionRequest, msg, auditKey string) *AdmissionResponse {
	var resp *AdmissionResponse
	switch m {
	case ModeWarn:
		resp = allow(req)
		resp.Warnings = []string{msg}
		resp.AuditAnnotations = map[string]string{auditKey: msg}
	case ModeAudit:
		resp = allow(req)
		resp.AuditAnnotations = map[string]string{auditKey: msg}
	default:
		resp = deny(req, msg)
	}
	resp.action = m
	resp.message = msg
	return resp
}
