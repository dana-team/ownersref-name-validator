package webhook

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
)

// The types below are a deliberately minimal subset of admission.k8s.io/v1
// AdmissionReview. Decoding only the fields the policies need, in a single
// pass, keeps the hot path cheap regardless of object size or type: unknown
// fields (including oldObject and the bulk of object) are skipped by the
// decoder without being materialized.

// AdmissionReview is the minimal admission.k8s.io/v1 AdmissionReview.
type AdmissionReview struct {
	APIVersion string             `json:"apiVersion"`
	Kind       string             `json:"kind"`
	Request    *AdmissionRequest  `json:"request,omitempty"`
	Response   *AdmissionResponse `json:"response,omitempty"`
}

// GroupVersionResource identifies the resource being admitted.
type GroupVersionResource struct {
	Group    string `json:"group"`
	Version  string `json:"version"`
	Resource string `json:"resource"`
}

// UserInfo is the requesting user.
type UserInfo struct {
	Username string `json:"username"`
}

// Operation is the admission operation.
type Operation string

const (
	Create  Operation = "CREATE"
	Update  Operation = "UPDATE"
	Delete  Operation = "DELETE"
	Connect Operation = "CONNECT"
)

// OwnerReference holds the only owner-reference field the policy inspects.
type OwnerReference struct {
	Name string `json:"name"`
}

// ObjectMeta holds the only metadata field the policy inspects.
type ObjectMeta struct {
	OwnerReferences []OwnerReference `json:"ownerReferences"`
}

// Object is the admitted object, reduced to metadata.ownerReferences.
type Object struct {
	Metadata *ObjectMeta `json:"metadata"`
}

// AdmissionRequest is the minimal admission.k8s.io/v1 AdmissionRequest.
type AdmissionRequest struct {
	UID         string               `json:"uid"`
	Resource    GroupVersionResource `json:"resource"`
	SubResource string               `json:"subResource"`
	Name        string               `json:"name"`
	Namespace   string               `json:"namespace"`
	Operation   Operation            `json:"operation"`
	UserInfo    UserInfo             `json:"userInfo"`
	Object      *Object              `json:"object"`
}

// Status is the minimal metav1.Status returned on denial.
type Status struct {
	Status  string `json:"status,omitempty"`
	Message string `json:"message,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Code    int32  `json:"code,omitempty"`
}

// AdmissionResponse is the admission.k8s.io/v1 AdmissionResponse (no patches:
// this is a validating webhook).
type AdmissionResponse struct {
	UID              string            `json:"uid"`
	Allowed          bool              `json:"allowed"`
	Result           *Status           `json:"status,omitempty"`
	AuditAnnotations map[string]string `json:"auditAnnotations,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`

	// action and message describe a policy violation (unset when the request
	// complies); used for metrics and logs, never serialized.
	action  Mode
	message string
}

// decodeOpts are lenient on input quirks the API server could in theory
// produce, so the webhook never fails closed on a legitimate object.
var decodeOpts = json.JoinOptions(
	jsontext.AllowDuplicateNames(true),
	jsontext.AllowInvalidUTF8(true),
)

// DecodeReview parses an AdmissionReview request body.
func DecodeReview(b []byte) (*AdmissionReview, error) {
	var r AdmissionReview
	if err := json.Unmarshal(b, &r, decodeOpts); err != nil {
		return nil, err
	}
	return &r, nil
}

func allow(req *AdmissionRequest) *AdmissionResponse {
	return &AdmissionResponse{UID: req.UID, Allowed: true}
}

func deny(req *AdmissionRequest, msg string) *AdmissionResponse {
	return &AdmissionResponse{
		UID:     req.UID,
		Allowed: false,
		Result: &Status{
			Status:  "Failure",
			Message: msg,
			Reason:  "Forbidden",
			Code:    403,
		},
	}
}
