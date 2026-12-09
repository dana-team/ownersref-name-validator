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

Nothing needs to be rotated by hand. This section explains how renewal works and how to debug it if something goes wrong. Names below assume the default release name and namespace (`ownersref-name-validator`, `ownersref-name-validator-system`).

#### How it works

| Object | What it is | Lifetime |
|--------|-----------|----------|
| Issuer `ownersref-name-validator-selfsigned` | Signs the CA | |
| Certificate `ownersref-name-validator-ca` → Secret `ownersref-name-validator-ca` | The CA the API server trusts | 10y, renewed after ~6.7y (cert-manager default: ⅔ of the lifetime) |
| Issuer `ownersref-name-validator-ca` | Signs serving certificates with that CA | |
| Certificate `ownersref-name-validator-serving-cert` → Secret `ownersref-name-validator-tls` | The certificate the webhook serves | 90d, renewed every 60d with a new key |

1. cert-manager renews the serving certificate and rewrites Secret `ownersref-name-validator-tls` (`tls.crt`, `tls.key`, `ca.crt`).
2. cert-manager's **cainjector** copies that Secret's `ca.crt` into `caBundle` of both ValidatingWebhookConfigurations (annotation `cert-manager.io/inject-ca-from`). `ca.crt` is the CA that signed the serving certificate.
3. The **kubelet** updates the Secret files mounted at `/tls` in the webhook pods, usually within 1–2 minutes.
4. The **webhook** checks the files every 10s and switches to the new key pair without restarting. It logs `loaded serving certificate` with the serial and updates `ownersref_validator_serving_certificate_not_after_timestamp_seconds`.

#### What each renewal does

- **Serving certificate renewal (every 60 days): no impact.** It is signed by the same CA, so `caBundle` doesn't change and the old and new certificates are both trusted while the pods switch over. The e2e suite forces one under load and checks that no request fails.
- **CA renewal (after ~6.7 years, or if Secret `ownersref-name-validator-ca` is deleted): no impact by itself.** `caBundle` follows the serving Secret's `ca.crt`, which still holds the old CA.
- **The first serving renewal after a CA renewal: up to ~2 minutes of failed webhook calls.** cainjector switches `caBundle` to the new CA right away, but the pods keep serving the old certificate (signed by the old CA) until the kubelet updates their files. Webhook calls fail with
  `tls: failed to verify certificate: x509: certificate signed by unknown authority`.
  In a test, 69 of ~530 calls failed. With `matchConditions` (1.28+) only requests that violate the policy reach the webhook, so normal traffic is unaffected. Without them (<= 1.27), every checked write is rejected during that window.
  To keep it short and planned, renew the serving certificate yourself during a maintenance window once the CA has renewed (`kubectl get certificate ownersref-name-validator-ca` shows a recent renewal), then restart the pods immediately:

  ```sh
  cmctl renew -n ownersref-name-validator-system ownersref-name-validator-serving-cert
  kubectl -n ownersref-name-validator-system rollout restart deploy/ownersref-name-validator
  ```

  Without `cmctl`, trigger the renewal the way `cmctl renew` does:

  ```sh
  kubectl -n ownersref-name-validator-system patch certificate ownersref-name-validator-serving-cert \
    --subresource=status --type=merge -p '{"status":{"conditions":[{"type":"Issuing","status":"True",
    "reason":"ManuallyTriggered","message":"manual renewal","lastTransitionTime":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}]}}'
  ```

#### Health checks

```sh
# Both certificates Ready, and when they renew next
kubectl -n ownersref-name-validator-system get certificates \
  -o custom-columns=NAME:.metadata.name,READY:.status.conditions[?(@.type=="Ready")].status,EXPIRES:.status.notAfter,RENEWS:.status.renewalTime

# caBundle must equal the ca.crt of the serving Secret
kubectl get validatingwebhookconfiguration restrict-ownerreference-names -o jsonpath='{.webhooks[0].clientConfig.caBundle}' | sha256sum
kubectl -n ownersref-name-validator-system get secret ownersref-name-validator-tls -o jsonpath='{.data.ca\.crt}' | sha256sum

# Serial each pod is serving (decimal in the log, hex from openssl), compare with the Secret
kubectl -n ownersref-name-validator-system logs -l app.kubernetes.io/name=ownersref-name-validator --prefix --tail=-1 | grep 'loaded serving certificate'
kubectl -n ownersref-name-validator-system get secret ownersref-name-validator-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -serial -enddate
```

Suggested alerts:

```yaml
# Renewal is broken: serving certificates are renewed 30 days before they expire.
- alert: OwnersrefValidatorCertificateNotRenewed
  expr: min(ownersref_validator_serving_certificate_not_after_timestamp_seconds) - time() < 21 * 24 * 3600
# A renewed certificate could not be loaded (the old one is still served).
- alert: OwnersrefValidatorCertificateReloadFailing
  expr: increase(ownersref_validator_serving_certificate_reloads_total{result="error"}[15m]) > 0
```

#### Troubleshooting

| Symptom | Likely cause | Fix |
|---------|--------------|-----|
| `x509: certificate signed by unknown authority` for more than a few minutes | `caBundle` doesn't match the CA that signed the served certificate | Compare the hashes above. If `caBundle` is empty or stale, check that cainjector is running and the `cert-manager.io/inject-ca-from` annotation is present, then `kubectl -n cert-manager rollout restart deploy/cert-manager-cainjector`. If the pods serve an old serial, `kubectl -n ownersref-name-validator-system rollout restart deploy/ownersref-name-validator`. |
| `x509: certificate has expired or is not yet valid` | cert-manager stopped renewing | `kubectl -n ownersref-name-validator-system describe certificate ownersref-name-validator-serving-cert` and its CertificateRequests. Look for `WaitingForApproval`, Issuer not Ready, or errors in the cert-manager logs. Force a renewal with `cmctl renew …` (as above). |
| Pods stuck in `ContainerCreating`, `secret "ownersref-name-validator-tls" not found` | The serving certificate was never issued | Same as above. Issuance needs cert-manager's approver, which uses SubjectAccessReviews. The chart never matches those, so a down webhook can't block its own certificate. |
| `ownersref_validator_serving_certificate_reloads_total{result="error"}` increasing | A half-written or invalid key pair on disk | The webhook keeps serving the previous pair. Check the pod logs (`reload serving certificate`) and the Secret contents. |
| The CA must be replaced (e.g. compromised) | | Delete Secret `ownersref-name-validator-ca` (cert-manager issues a new CA), then renew the serving certificate and restart the pods as above. |

**Emergency: the webhook is down and blocking writes.** Webhook configurations are never sent to webhooks, so they can always be changed. Either turn off the failing route (`helm upgrade … --reuse-values --set webhook.routes.restrictOwnerReferenceNames.enabled=false`) or delete its configuration (`kubectl delete validatingwebhookconfiguration restrict-ownerreference-names`). The policy is **not enforced** until the configuration is restored by the next `helm upgrade` or ArgoCD sync. The release namespace is always excluded, so the webhook's own pods can restart in the meantime.

cert-manager 1.18 is the last release that supports Kubernetes 1.29, and 1.16 the last that supports 1.27/1.28.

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
