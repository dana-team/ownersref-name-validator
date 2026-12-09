package webhook

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestInvalidOwnerRefName(t *testing.T) {
	cases := map[string]bool{
		"my-deploy-7d9f":       false,
		"a.b.c":                false,
		"...":                  false,
		"":                     false, // empty is rejected by apiserver validation; not our concern
		".":                    true,
		"..":                   true,
		"somepod/proxy/leaked": true,
		"x%2Fproxy":            true,
		"/":                    true,
		"%":                    true,
	}
	for name, want := range cases {
		if got := InvalidOwnerRefName(name); got != want {
			t.Errorf("InvalidOwnerRefName(%q) = %v, want %v", name, got, want)
		}
	}
}

func objWithRefs(names ...string) *Object {
	meta := &ObjectMeta{}
	for _, n := range names {
		meta.OwnerReferences = append(meta.OwnerReferences, OwnerReference{Name: n})
	}
	return &Object{Metadata: meta}
}

func TestOwnerRefValidator(t *testing.T) {
	tests := []struct {
		name        string
		mode        Mode
		req         AdmissionRequest
		wantAllowed bool
		wantWarn    bool
		wantAudit   bool
	}{
		{"no object", ModeDeny, AdmissionRequest{Operation: Create}, true, false, false},
		{"no metadata", ModeDeny, AdmissionRequest{Operation: Create, Object: &Object{}}, true, false, false},
		{"no refs", ModeDeny, AdmissionRequest{Operation: Create, Object: objWithRefs()}, true, false, false},
		{"valid refs", ModeDeny, AdmissionRequest{Operation: Update, Object: objWithRefs("rs-1", "rs.2")}, true, false, false},
		{"slash create", ModeDeny, AdmissionRequest{Operation: Create, Object: objWithRefs("ok", "p/proxy/x")}, false, false, false},
		{"percent update", ModeDeny, AdmissionRequest{Operation: Update, Object: objWithRefs("a%2Fb")}, false, false, false},
		{"dot", ModeDeny, AdmissionRequest{Operation: Create, Object: objWithRefs(".")}, false, false, false},
		{"dotdot", ModeDeny, AdmissionRequest{Operation: Create, Object: objWithRefs("..")}, false, false, false},
		{"delete ignored", ModeDeny, AdmissionRequest{Operation: Delete, Object: objWithRefs("..")}, true, false, false},
		{"warn mode", ModeWarn, AdmissionRequest{Operation: Create, Object: objWithRefs("p/proxy")}, true, true, true},
		{"audit mode", ModeAudit, AdmissionRequest{Operation: Create, Object: objWithRefs("p/proxy")}, true, false, true},
		{"audit mode valid", ModeAudit, AdmissionRequest{Operation: Create, Object: objWithRefs("p")}, true, false, false},
		{"warn mode valid", ModeWarn, AdmissionRequest{Operation: Create, Object: objWithRefs("p")}, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.req.UID = "u1"
			resp := OwnerRefValidator{Mode: tt.mode}.Validate(&tt.req)
			if resp.Allowed != tt.wantAllowed {
				t.Fatalf("allowed = %v, want %v", resp.Allowed, tt.wantAllowed)
			}
			if got := len(resp.Warnings) > 0; got != tt.wantWarn {
				t.Fatalf("warned = %v, want %v", got, tt.wantWarn)
			}
			if got := resp.AuditAnnotations[OwnerRefAuditKey] != ""; got != tt.wantAudit {
				t.Fatalf("audit annotation = %v, want %v", got, tt.wantAudit)
			}
			if !resp.Allowed && !strings.HasPrefix(resp.Result.Message, OwnerRefMessage) {
				t.Fatalf("message = %q", resp.Result.Message)
			}
		})
	}
}

func TestOwnerRefMessageListsOnlyBadNames(t *testing.T) {
	req := &AdmissionRequest{Operation: Create, Object: objWithRefs("good", "a/b", "fine", "..")}
	resp := OwnerRefValidator{Mode: ModeDeny}.Validate(req)
	want := OwnerRefMessage + `: got "a/b", ".."`
	if resp.Result.Message != want {
		t.Fatalf("message = %q, want %q", resp.Result.Message, want)
	}
}

const pods = "pods"

func TestGCProxyValidator(t *testing.T) {
	v := NewGCProxyValidator(DefaultGCUsernames, ModeDeny)
	gc := "system:serviceaccount:kube-system:generic-garbage-collector"
	kcm := "system:kube-controller-manager"
	tests := []struct {
		name        string
		req         AdmissionRequest
		wantAllowed bool
	}{
		{"gc pods proxy", AdmissionRequest{Operation: Connect, Resource: GroupVersionResource{Version: "v1", Resource: pods}, SubResource: subresourceProxy, UserInfo: UserInfo{gc}}, false},
		{"kcm nodes proxy", AdmissionRequest{Operation: Connect, Resource: GroupVersionResource{Version: "v1", Resource: "nodes"}, SubResource: subresourceProxy, UserInfo: UserInfo{kcm}}, false},
		{"gc services proxy", AdmissionRequest{Operation: Connect, Resource: GroupVersionResource{Version: "v1", Resource: "services"}, SubResource: subresourceProxy, UserInfo: UserInfo{gc}}, false},
		{"other user proxy", AdmissionRequest{Operation: Connect, Resource: GroupVersionResource{Version: "v1", Resource: pods}, SubResource: subresourceProxy, UserInfo: UserInfo{"alice"}}, true},
		{"gc exec", AdmissionRequest{Operation: Connect, Resource: GroupVersionResource{Version: "v1", Resource: pods}, SubResource: "exec", UserInfo: UserInfo{gc}}, true},
		{"gc non-core group", AdmissionRequest{Operation: Connect, Resource: GroupVersionResource{Group: "x.io", Version: "v1", Resource: pods}, SubResource: subresourceProxy, UserInfo: UserInfo{gc}}, true},
		{"gc create", AdmissionRequest{Operation: Create, Resource: GroupVersionResource{Version: "v1", Resource: pods}, UserInfo: UserInfo{gc}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := v.Validate(&tt.req)
			if resp.Allowed != tt.wantAllowed {
				t.Fatalf("allowed = %v, want %v", resp.Allowed, tt.wantAllowed)
			}
			if !resp.Allowed && resp.Result.Message != GCProxyMessage {
				t.Fatalf("message = %q", resp.Result.Message)
			}
		})
	}
}

// reviewJSON builds a realistic AdmissionReview, including fields the webhook
// does not decode (oldObject, spec, managedFields) to exercise skipping.
func reviewJSON(op, ownerName string) []byte {
	obj := fmt.Sprintf(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p","namespace":"default","uid":"abc",
		"labels":{"app":"x"},"annotations":{"a":"b"},
		"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":%q,"uid":"u","controller":true,"blockOwnerDeletion":true}],
		"managedFields":[{"manager":"kube-controller-manager","operation":"Update","apiVersion":"v1","fieldsType":"FieldsV1","fieldsV1":{"f:metadata":{"f:ownerReferences":{}}}}]},
		"spec":{"containers":[{"name":"c","image":"nginx","ports":[{"containerPort":80}],"resources":{"requests":{"cpu":"10m"}}}]},
		"status":{"phase":"Pending"}}`, ownerName)
	return []byte(fmt.Sprintf(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{
		"uid":"705ab4f5-6393-11e8-b7cc-42010a800002",
		"kind":{"group":"","version":"v1","kind":"Pod"},
		"resource":{"group":"","version":"v1","resource":"pods"},
		"requestKind":{"group":"","version":"v1","kind":"Pod"},
		"requestResource":{"group":"","version":"v1","resource":"pods"},
		"name":"p","namespace":"default","operation":%q,
		"userInfo":{"username":"alice","uid":"1","groups":["system:authenticated"],"extra":{"k":["v"]}},
		"object":%s,"oldObject":%s,"dryRun":false,
		"options":{"apiVersion":"meta.k8s.io/v1","kind":"UpdateOptions"}}}`, op, obj, obj))
}

func newTestHandler(v Validator) (http.Handler, *prometheus.Registry) {
	reg := prometheus.NewRegistry()
	return Handler("test", v, NewMetrics(reg), slog.New(slog.NewTextHandler(io.Discard, nil))), reg
}

func post(h http.Handler, body []byte) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)))
	return rec
}

func TestHandlerEndToEnd(t *testing.T) {
	h, reg := newTestHandler(OwnerRefValidator{Mode: ModeDeny})

	for _, tc := range []struct {
		owner   string
		allowed bool
	}{{"rs-1", true}, {"p/proxy/x", false}} {
		rec := post(h, reviewJSON("UPDATE", tc.owner))
		if rec.Code != http.StatusOK {
			t.Fatalf("status %d: %s", rec.Code, rec.Body)
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out["apiVersion"] != "admission.k8s.io/v1" || out["kind"] != "AdmissionReview" {
			t.Fatalf("bad envelope: %v", out)
		}
		resp := out["response"].(map[string]any)
		if resp["uid"] != "705ab4f5-6393-11e8-b7cc-42010a800002" {
			t.Fatalf("uid not echoed: %v", resp["uid"])
		}
		if resp["allowed"] != tc.allowed {
			t.Fatalf("owner %q: allowed = %v", tc.owner, resp["allowed"])
		}
		if !tc.allowed {
			st := resp["status"].(map[string]any)
			if st["code"].(float64) != 403 || !strings.Contains(st["message"].(string), `"p/proxy/x"`) {
				t.Fatalf("bad status: %v", st)
			}
		}
	}

	if got := testutil.ToFloat64(requestsWithDecision(t, reg, DecisionDenied)); got != 1 {
		t.Fatalf("denied counter = %v", got)
	}
	if got := testutil.ToFloat64(requestsWithDecision(t, reg, DecisionAllowed)); got != 1 {
		t.Fatalf("allowed counter = %v", got)
	}
}

func TestHandlerWarnModeMetrics(t *testing.T) {
	h, reg := newTestHandler(OwnerRefValidator{Mode: ModeWarn})
	rec := post(h, reviewJSON("CREATE", ".."))
	var out AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Response.Allowed || len(out.Response.Warnings) != 1 || out.Response.AuditAnnotations[OwnerRefAuditKey] == "" {
		t.Fatalf("bad warn response: %+v", out.Response)
	}
	if got := testutil.ToFloat64(requestsWithDecision(t, reg, DecisionWarned)); got != 1 {
		t.Fatalf("warned counter = %v", got)
	}
	n, err := testutil.GatherAndCount(reg, "ownersref_validator_policy_violations_total")
	if err != nil || n != 1 {
		t.Fatalf("violations series = %d, %v", n, err)
	}
}

func TestGCProxyValidatorModes(t *testing.T) {
	req := &AdmissionRequest{Operation: Connect, Resource: GroupVersionResource{Version: "v1", Resource: "nodes"},
		SubResource: subresourceProxy, UserInfo: UserInfo{DefaultGCUsernames[0]}}
	warn := NewGCProxyValidator(DefaultGCUsernames, ModeWarn).Validate(req)
	if !warn.Allowed || len(warn.Warnings) != 1 || warn.AuditAnnotations[GCProxyAuditKey] == "" {
		t.Fatalf("warn: %+v", warn)
	}
	audit := NewGCProxyValidator(DefaultGCUsernames, ModeAudit).Validate(req)
	if !audit.Allowed || len(audit.Warnings) != 0 || audit.AuditAnnotations[GCProxyAuditKey] == "" {
		t.Fatalf("audit: %+v", audit)
	}
}

func TestParseMode(t *testing.T) {
	for _, m := range []string{"deny", "warn", "audit"} {
		if _, err := ParseMode(m); err != nil {
			t.Errorf("ParseMode(%q): %v", m, err)
		}
	}
	if _, err := ParseMode("Deny"); err == nil {
		t.Error("ParseMode is case-sensitive")
	}
}

func TestHandlerAuditModeMetrics(t *testing.T) {
	h, reg := newTestHandler(OwnerRefValidator{Mode: ModeAudit})
	rec := post(h, reviewJSON("CREATE", "a/b"))
	var out AdmissionReview
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Response.Allowed || len(out.Response.Warnings) != 0 || out.Response.AuditAnnotations[OwnerRefAuditKey] == "" {
		t.Fatalf("bad audit response: %+v", out.Response)
	}
	if got := testutil.ToFloat64(requestsWithDecision(t, reg, DecisionAudited)); got != 1 {
		t.Fatalf("audited counter = %v", got)
	}
	if !strings.Contains(rec.Body.String(), "auditAnnotations") || strings.Contains(rec.Body.String(), "action") {
		t.Fatalf("unexpected serialization: %s", rec.Body)
	}
}

func TestHandlerRejectsGarbage(t *testing.T) {
	h, reg := newTestHandler(OwnerRefValidator{Mode: ModeDeny})
	for _, body := range []string{"", "{", `{"apiVersion":"admission.k8s.io/v1"}`, "[]"} {
		if rec := post(h, []byte(body)); rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: status %d, want 400", body, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status %d", rec.Code)
	}
	if got := testutil.ToFloat64(requestsWithDecision(t, reg, DecisionError)); got != 5 {
		t.Fatalf("error counter = %v", got)
	}
}

func TestHandlerTooLarge(t *testing.T) {
	h, _ := newTestHandler(OwnerRefValidator{Mode: ModeDeny})
	body := append([]byte(`{"x":"`), bytes.Repeat([]byte("a"), MaxBodyBytes)...)
	if rec := post(h, body); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d", rec.Code)
	}
}

const requestsTotal = "ownersref_validator_admission_requests_total"

func requestsWithDecision(t testing.TB, reg *prometheus.Registry, decision string) prometheus.Collector {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != requestsTotal {
			continue
		}
		for _, m := range mf.Metric {
			for _, lp := range m.Label {
				if lp.GetName() == "decision" && lp.GetValue() == decision {
					return constCounter(m.GetCounter().GetValue())
				}
			}
		}
	}
	return constCounter(0)
}

func constCounter(v float64) prometheus.Collector {
	c := prometheus.NewCounter(prometheus.CounterOpts{Name: "x"})
	c.Add(v)
	return c
}

func BenchmarkHandlerAllowed(b *testing.B) {
	benchHandler(b, reviewJSON("UPDATE", "rs-1"))
}

func BenchmarkHandlerDenied(b *testing.B) {
	benchHandler(b, reviewJSON("UPDATE", "p/proxy/x"))
}

// BenchmarkHandlerLargeObject: ~1 MiB ConfigMap update (object + oldObject).
func BenchmarkHandlerLargeObject(b *testing.B) {
	data := strings.Repeat("x", 512<<10)
	obj := fmt.Sprintf(`{"metadata":{"name":"cm","ownerReferences":[{"name":"o"}]},"data":{"k":%q}}`, data)
	body := []byte(fmt.Sprintf(`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"1","operation":"UPDATE","resource":{"version":"v1","resource":"configmaps"},"object":%s,"oldObject":%s}}`, obj, obj))
	benchHandler(b, body)
}

type discardWriter struct{ h http.Header }

func (d *discardWriter) Header() http.Header         { return d.h }
func (d *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardWriter) WriteHeader(int)             {}

func benchHandler(b *testing.B, body []byte) {
	h, _ := newTestHandler(OwnerRefValidator{Mode: ModeDeny})
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		w := &discardWriter{h: http.Header{}}
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.ContentLength = int64(len(body))
		for pb.Next() {
			r.Body = io.NopCloser(bytes.NewReader(body))
			h.ServeHTTP(w, r)
		}
	})
}
