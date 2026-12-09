# ownersref-name-validator

Admission-side mitigation for **[CVE-2026-126533](https://github.com/kubernetes/kubernetes/issues/144790)** — crafted owner references can redirect the kube-controller-manager garbage collector's lookups onto proxy subresources, letting an authenticated user who can create resources drive the GC to issue requests to attacker-controlled endpoints (and, on some vectors, disclose the GC service account token).

The fix is to upgrade kube-controller-manager / `k8s.io/client-go` to a patched version. This repo provides mitigations for clusters that cannot upgrade yet.

## What triggers the bug

A real owner reference always holds the owner object's `metadata.name`, which can never contain `/` or `%`, nor be `.` or `..`. A crafted name such as `somepod/proxy/leaked` splits the client-go metadata request path and redirects the GC to a proxy subresource. Setting owner references requires no permission beyond creating the object.

## Mitigations

### 1. ValidatingAdmissionPolicy (Kubernetes 1.30+)

`config/vap/` holds two policies:

| Policy | What it does | Suggested mode |
|--------|--------------|----------------|
| `restrict-ownerreference-names` | Rejects any write whose `ownerReferences[].name` contains `/`, `%`, or is `.` / `..`. Matches all resources, fails closed. | `Audit`,`Warn` first, then `Deny` |
| `deny-garbage-collector-proxy` | Denies `CONNECT` on `pods/services/nodes` proxy by the GC / kube-controller-manager identity. | `Deny` from the start |

```sh
kubectl apply -f config/vap/
```

The owner-reference policy matches every write and fails closed, so roll it out in `["Audit","Warn"]` first and flip the binding to `["Deny"]` once no legitimate writes are flagged. See the comments in each manifest.

### 2. Validating webhook (pre-1.30 / clusters without VAP)

For clusters older than 1.29/1.30 that do not have ValidatingAdmissionPolicy, an equivalent validating webhook enforcing the same `ownerReferences[].name` check is provided (see below). *(coming next)*

## Requirements for the VAP route

- Kubernetes **1.30+** (VAP enabled by default). On 1.28/1.29 enable the `ValidatingAdmissionPolicy` feature gate and `admissionregistration.k8s.io/v1beta1`, or use the webhook.
