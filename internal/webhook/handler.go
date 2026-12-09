package webhook

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// MaxBodyBytes bounds an AdmissionReview body. The API server limits objects
// to ~3 MiB and an UPDATE carries object and oldObject.
const MaxBodyBytes = 8 << 20

// Validator evaluates one admission request.
type Validator interface {
	Validate(*AdmissionRequest) *AdmissionResponse
}

var bufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// Handler serves one admission.k8s.io/v1 AdmissionReview endpoint.
func Handler(name string, v Validator, m *Metrics, log *slog.Logger) http.Handler {
	wm := m.forWebhook(name)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		defer func() { wm.duration.Observe(time.Since(start).Seconds()) }()

		if r.Method != http.MethodPost {
			wm.errored.Inc()
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		buf := bufPool.Get().(*bytes.Buffer)
		buf.Reset()
		defer func() {
			// Don't keep pathologically large buffers alive in the pool.
			if buf.Cap() <= 1<<20 {
				bufPool.Put(buf)
			}
		}()
		if r.ContentLength > 0 && r.ContentLength <= MaxBodyBytes {
			buf.Grow(int(r.ContentLength) + bytes.MinRead)
		}
		if _, err := buf.ReadFrom(io.LimitReader(r.Body, MaxBodyBytes+1)); err != nil {
			wm.errored.Inc()
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		if buf.Len() > MaxBodyBytes {
			wm.errored.Inc()
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}

		review, err := DecodeReview(buf.Bytes())
		if err != nil || review.Request == nil {
			// A non-200 is a webhook call error: the API server applies
			// failurePolicy (Fail), so this fails closed.
			wm.errored.Inc()
			log.Warn("invalid AdmissionReview", "webhook", name, "err", err)
			http.Error(w, "invalid AdmissionReview", http.StatusBadRequest)
			return
		}
		req := review.Request

		resp := v.Validate(req)
		resp.UID = req.UID

		switch resp.action {
		case "":
			wm.allowed.Inc()
		case ModeWarn:
			wm.warned.Inc()
		case ModeAudit:
			wm.audited.Inc()
		default:
			wm.denied.Inc()
		}
		if resp.action != "" {
			wm.violation(req, resp.action)
			logViolation(log, name, req, resp.message, resp.action)
		}

		w.Header().Set("Content-Type", "application/json")
		out := AdmissionReview{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview", Response: resp}
		if err := json.MarshalWrite(w, &out); err != nil {
			log.Error("write response", "webhook", name, "err", err)
		}
	})
}

func logViolation(log *slog.Logger, webhook string, req *AdmissionRequest, msg string, action Mode) {
	log.Info("policy violation",
		"webhook", webhook,
		"action", action,
		"uid", req.UID,
		"operation", req.Operation,
		"group", req.Resource.Group,
		"resource", req.Resource.Resource,
		"subResource", req.SubResource,
		"namespace", req.Namespace,
		"name", req.Name,
		"user", req.UserInfo.Username,
		"message", msg,
	)
}
