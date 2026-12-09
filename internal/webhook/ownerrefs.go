package webhook

import (
	"strconv"
	"strings"
)

// OwnerRefMessage mirrors the message of the restrict-ownerreference-names VAP.
const OwnerRefMessage = "ownerReferences[].name must be a valid object name (no '/', '%', '.', '..')"

// OwnerRefAuditKey is the audit annotation recorded for a violating request
// in warn and audit mode.
const OwnerRefAuditKey = "ownerreference-name-violation"

// InvalidOwnerRefName reports whether name could not be a real object's
// metadata.name and could therefore split the GC's request path.
func InvalidOwnerRefName(name string) bool {
	return strings.ContainsAny(name, "/%") || name == "." || name == ".."
}

// OwnerRefValidator implements the restrict-ownerreference-names policy.
type OwnerRefValidator struct {
	Mode Mode
}

// Validate evaluates the policy against an admission request.
func (v OwnerRefValidator) Validate(req *AdmissionRequest) *AdmissionResponse {
	if req.Operation != Create && req.Operation != Update {
		return allow(req)
	}
	if req.Object == nil || req.Object.Metadata == nil {
		return allow(req)
	}

	// Fast path: no allocation when every name is valid.
	refs := req.Object.Metadata.OwnerReferences
	first := -1
	for i := range refs {
		if InvalidOwnerRefName(refs[i].Name) {
			first = i
			break
		}
	}
	if first < 0 {
		return allow(req)
	}

	var b strings.Builder
	b.WriteString(OwnerRefMessage)
	b.WriteString(": got ")
	sep := ""
	for _, o := range refs[first:] {
		if InvalidOwnerRefName(o.Name) {
			b.WriteString(sep)
			b.WriteString(strconv.Quote(o.Name))
			sep = ", "
		}
	}
	return v.Mode.violation(req, b.String(), OwnerRefAuditKey)
}
