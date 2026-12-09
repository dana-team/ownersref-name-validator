# ownersref-name-validator

Admission-side mitigation for **[CVE-2026-126533](https://github.com/kubernetes/kubernetes/issues/144790)** — crafted owner references can redirect the kube-controller-manager garbage collector's lookups onto proxy subresources, letting an authenticated user who can create resources drive the GC to issue requests to attacker-controlled endpoints (and, on some vectors, disclose the GC service account token).

The fix is to upgrade kube-controller-manager / `k8s.io/client-go` to a patched version. This repo provides mitigations for clusters that cannot upgrade yet.

## What triggers the bug

A real owner reference always holds the owner object's `metadata.name`, which can never contain `/` or `%`, nor be `.` or `..`. A crafted name such as `somepod/proxy/leaked` splits the client-go metadata request path and redirects the GC to a proxy subresource. Setting owner references requires no permission beyond creating the object.

## Mitigations

Two policies, available as either ValidatingAdmissionPolicies or an equivalent validating webhook:

| Policy | What it does | Suggested mode |
|--------|--------------|----------------|
| `restrict-ownerreference-names` | Rejects any write whose `ownerReferences[].name` contains `/`, `%`, or is `.` / `..`. Matches all resources, fails closed. | audit/warn first, then deny |
| `deny-garbage-collector-proxy` | Denies `CONNECT` on `pods/services/nodes` proxy by the GC / kube-controller-manager identity. | deny from the start |

## Install (Helm)

The chart deploys **either** the VAPs **or** the webhook, selected by `webhook.enabled`:

```sh
# Kubernetes 1.30+: ValidatingAdmissionPolicy
helm install ownersref-name-validator charts/ownersref-name-validator \
  -n ownersref-name-validator-system --create-namespace

# Older clusters: validating webhook (requires cert-manager)
helm install ownersref-name-validator charts/ownersref-name-validator \
  -n ownersref-name-validator-system --create-namespace \
  --set webhook.enabled=true
```

Released charts are published to `oci://ghcr.io/dana-team/helm-charts/ownersref-name-validator`.

Each policy has an action, matching VAP `validationActions`:

| Action | Request | Client | Recorded |
|--------|---------|--------|----------|
| `deny` | rejected | error | VAP: API server metrics. Webhook: log + metrics |
| `warn` | admitted | warning | audit annotation (+ webhook log + metrics) |
| `audit` | admitted | nothing | audit annotation (+ webhook log + metrics) |

Rollout: install with `--set policy.action=audit` (or `warn`), confirm nothing legitimate is flagged (`ownersref_validator_policy_violations_total`, the webhook log, or audit annotations), then upgrade with `policy.action=deny`. The chart refuses VAP mode on clusters older than 1.30.

`config/vap/` keeps the plain VAP manifests for `kubectl apply -f config/vap/` without Helm.

Key values (see [`values.yaml`](charts/ownersref-name-validator/values.yaml)):

| Value | Default | |
|-------|---------|-|
| `webhook.enabled` | `false` | `false`: VAPs (1.30+). `true`: webhook. |
| `policy.action` | `deny` | `deny`, `warn` or `audit` for the owner-reference policy, in both modes. |
| `policy.gcProxyAction` | `deny` | `deny`, `warn` or `audit` for the GC-proxy policy, in both modes. |
| `policy.gcUsernames` | GC SA, kube-controller-manager | Identities denied proxy access, in both modes. |
| `webhook.matchConditions` | `auto` | Filter in the API server (1.28+), see below. |
| `webhook.routes.<route>.enabled` | `true` | Turn one webhook route off (e.g. if it can't keep up). Its policy is then **not enforced**. |
| `webhook.excludedNamespaces` | `kube-system`, `kube-node-lease` | Skipped by the owner-reference webhook (plus the release namespace). |
| `webhook.clusterScopedResources` | namespaces, RBAC, CRDs, CSRs, classes | Cluster-scoped resources checked when matchConditions are off (see below). |
| `webhook.autoscaling.*` | 3–20 replicas, 60% CPU | HPA (needs metrics-server). |
| `webhook.metrics.serviceMonitor.enabled` | `false` | Prometheus Operator scrape config. |

## Webhook

### Certificates

Fully automatic, nothing to rotate by hand. cert-manager issues a CA (10y) and a serving certificate signed by it (90d, renewed every 60d with a new key). cert-manager's cainjector puts the CA into the webhook configurations' `caBundle`, and the webhook reloads the renewed key pair from its mounted Secret without restarting. Because the `caBundle` is the CA, not the serving certificate (the kubebuilder default), renewals never change it: there is no window where the API server and the webhook disagree on the certificate. The e2e suite forces a renewal under continuous load and checks that no request fails.

cert-manager 1.18 is the last release that supports Kubernetes 1.29.

### Performance and scaling

The webhook matches every CREATE/UPDATE in the cluster, so it is built for that volume:

- **matchConditions (1.28+, `webhook.matchConditions: auto`)**: the API server evaluates the policy's CEL in-process and only calls the webhook for writes that *violate* it, and only for proxy requests from the GC identities. Normal traffic never leaves the API server. A webhook outage then only affects requests that would be denied anyway.
- **Without matchConditions (<= 1.27)**: every namespaced write is sent to the webhook, plus writes to the cluster-scoped resources in `webhook.clusterScopedResources`. The webhook can't match all cluster-scoped resources here. A `"*"` rule would also cover SubjectAccessReview and TokenReview, so any webhook outage would break authorization cluster-wide. That includes kubelet `logs`/`exec`, aggregated APIs, and cert-manager's approver, which the webhook's own certificate depends on. Add your cluster-scoped CRDs to that list. The handler decodes only the fields it needs in a single pass with `encoding/json/v2`. That takes about 1.4 µs and 11 allocations for a typical Pod update, about 180 µs for a 1 MiB object (`make bench`). TLS and the network dominate.
- **Scaling**: stateless replicas with an HPA on CPU, a PDB, and zone/node spreading. The API server keeps webhook connections open and kube-proxy balances per connection, so the webhook serves HTTP/1.1 and recycles connections older than `webhook.maxConnectionAge` (2m). New replicas get traffic promptly, and terminating replicas close their connections while draining.
- **Route toggles**: `webhook.routes.restrictOwnerReferenceNames.enabled` / `webhook.routes.denyGarbageCollectorProxy.enabled`. A disabled route keeps its webhook configuration with empty `rules`, so turning it back on never re-creates the object: the injected `caBundle` is always present.
- **Safety with `failurePolicy: Fail`**: the release namespace is excluded, so the webhook can always restart its own pods. `kube-node-lease` is excluded, so an outage can't stop node heartbeats. `kube-system` is excluded (writing there already requires cluster-admin-level access). The GC-proxy webhook has no namespace exclusions.

### Metrics

Served on port `8080` at `/metrics` (`/livez`, `/readyz` too):

| Metric | Labels |
|--------|--------|
| `ownersref_validator_admission_requests_total` | `webhook`, `decision` (`allowed`/`denied`/`warned`/`error`) |
| `ownersref_validator_policy_violations_total` | `webhook`, `group`, `resource`, `operation`, `action` (`deny`/`warn`) |
| `ownersref_validator_admission_request_duration_seconds` | `webhook` |
| `ownersref_validator_serving_certificate_not_after_timestamp_seconds` | |
| `ownersref_validator_serving_certificate_reloads_total` | `result` |

Each violation is also logged (JSON) with the user, namespace and name. These are kept out of metric labels to bound cardinality.

### ArgoCD

The chart works when deployed with ArgoCD (it uses no Helm hooks or `lookup`). The webhook configurations carry `argocd.argoproj.io/sync-wave: "1"`, so ArgoCD applies them only after the Deployment is healthy. The chart never sets `caBundle` (cert-manager injects it), so it doesn't show as drift. If your ArgoCD diff settings flag it anyway, ignore it:

```yaml
ignoreDifferences:
- group: admissionregistration.k8s.io
  kind: ValidatingWebhookConfiguration
  jqPathExpressions:
  - .webhooks[].clientConfig.caBundle
```

## Development

```sh
make test           # unit tests, chart lint, chart render checks (hack/verify-chart.sh)
make lint           # golangci-lint
make bench          # handler benchmarks
make test-e2e-kind  # build, load into the local kind cluster, install in webhook mode, run hack/e2e.sh
make prereq deploy test-e2e IMG=... [WEBHOOK=false]  # what CI runs
```

CI runs the e2e suite on kind for webhook mode on Kubernetes 1.27 (no matchConditions) and 1.29, and VAP mode on 1.34. The suite covers both policies, deny/warn/audit, metrics, route toggles, a full webhook outage (fail-closed, authorization unaffected, recovery), and a forced certificate renewal under load.
```
