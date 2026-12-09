package webhook

import (
	"github.com/prometheus/client_golang/prometheus"
)

// MetricsNamespace prefixes every metric this webhook exports.
const MetricsNamespace = "ownersref_validator"

// Decision labels for requests_total.
const (
	DecisionAllowed = "allowed"
	DecisionDenied  = "denied"
	DecisionWarned  = "warned"
	DecisionAudited = "audited"
	DecisionError   = "error"
)

const labelWebhook = "webhook"

// Metrics holds the admission metrics. Label sets are bounded: webhook and
// decision are fixed, group/resource/operation are bounded by the API types
// the cluster serves and are only recorded on violations. Per-request detail
// (user, namespace, name) goes to the log, never to labels.
type Metrics struct {
	requests   *prometheus.CounterVec
	violations *prometheus.CounterVec
	duration   *prometheus.HistogramVec
}

// NewMetrics creates the admission metrics and registers them with reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "admission_requests_total",
			Help:      "Admission requests handled, by webhook and decision (allowed, denied, warned, audited, error).",
		}, []string{labelWebhook, "decision"}),
		violations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: MetricsNamespace,
			Name:      "policy_violations_total",
			Help:      "Requests that violated a policy, by webhook, resource, operation and the action taken (deny, warn or audit).",
		}, []string{labelWebhook, "group", "resource", "operation", "action"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: MetricsNamespace,
			Name:      "admission_request_duration_seconds",
			Help:      "Time to read, evaluate and answer an admission request.",
			Buckets:   []float64{.00005, .0001, .00025, .0005, .001, .0025, .005, .01, .025, .05, .1, .25, 1},
		}, []string{labelWebhook}),
	}
	reg.MustRegister(m.requests, m.violations, m.duration)
	return m
}

// webhookMetrics are the per-webhook handles, resolved once so the hot path
// does no label lookups.
type webhookMetrics struct {
	name     string
	allowed  prometheus.Counter
	denied   prometheus.Counter
	warned   prometheus.Counter
	audited  prometheus.Counter
	errored  prometheus.Counter
	duration prometheus.Observer
	vio      *prometheus.CounterVec
}

func (m *Metrics) forWebhook(name string) *webhookMetrics {
	return &webhookMetrics{
		name:     name,
		allowed:  m.requests.WithLabelValues(name, DecisionAllowed),
		denied:   m.requests.WithLabelValues(name, DecisionDenied),
		warned:   m.requests.WithLabelValues(name, DecisionWarned),
		audited:  m.requests.WithLabelValues(name, DecisionAudited),
		errored:  m.requests.WithLabelValues(name, DecisionError),
		duration: m.duration.WithLabelValues(name),
		vio:      m.violations,
	}
}

func (w *webhookMetrics) violation(req *AdmissionRequest, action Mode) {
	w.vio.WithLabelValues(w.name, req.Resource.Group, req.Resource.Resource, string(req.Operation), string(action)).Inc()
}
