package webhook

// GCProxyMessage mirrors the message of the deny-garbage-collector-proxy VAP.
const GCProxyMessage = "the garbage collector does not use proxy subresources"

// GCProxyAuditKey is the audit annotation recorded for a violating request in
// warn and audit mode.
const GCProxyAuditKey = "garbage-collector-proxy-violation"

// DefaultGCUsernames are the identities the deny-garbage-collector-proxy VAP matches.
var DefaultGCUsernames = []string{
	"system:serviceaccount:kube-system:generic-garbage-collector",
	"system:kube-controller-manager",
}

const subresourceProxy = "proxy"

var proxyResources = map[string]bool{
	"pods":     true,
	"services": true,
	"nodes":    true,
}

// GCProxyValidator implements the deny-garbage-collector-proxy policy.
type GCProxyValidator struct {
	usernames map[string]bool
	mode      Mode
}

// NewGCProxyValidator builds a validator that applies mode to proxy CONNECTs
// by the given users.
func NewGCProxyValidator(usernames []string, mode Mode) GCProxyValidator {
	m := make(map[string]bool, len(usernames))
	for _, u := range usernames {
		m[u] = true
	}
	return GCProxyValidator{usernames: m, mode: mode}
}

// Validate evaluates the policy against an admission request. The webhook
// configuration already restricts it to CONNECT on {pods,services,nodes}/proxy;
// the checks are repeated so a broader registration cannot widen the deny.
func (v GCProxyValidator) Validate(req *AdmissionRequest) *AdmissionResponse {
	if req.Operation != Connect ||
		req.Resource.Group != "" ||
		req.SubResource != subresourceProxy ||
		!proxyResources[req.Resource.Resource] {
		return allow(req)
	}
	if v.usernames[req.UserInfo.Username] {
		return v.mode.violation(req, GCProxyMessage, GCProxyAuditKey)
	}
	return allow(req)
}
