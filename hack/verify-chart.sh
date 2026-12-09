#!/usr/bin/env bash
# Render the chart across modes, Kubernetes versions and toggles, and assert
# on the output. No cluster needed.
set -uo pipefail

CHART="${CHART:-charts/ownersref-name-validator}"
pass=0; fail=0

render() { helm template t "$CHART" -n ownersref-name-validator-system "$@" 2>&1; }
# check <desc> <grep -E pattern> <expected count> <helm args...>
check() {
  local desc=$1 pat=$2 want=$3; shift 3
  local got; got=$(render "$@" | grep -cE -- "$pat")
  if [ "$got" -eq "$want" ]; then echo "  PASS: $desc"; pass=$((pass+1))
  else echo "  FAIL: $desc (got $got, want $want)"; fail=$((fail+1)); fi
}
# check_fails <desc> <error substring> <helm args...>
check_fails() {
  local desc=$1 msg=$2; shift 2
  local out; if out=$(render "$@"); then echo "  FAIL: $desc (rendered)"; fail=$((fail+1)); return; fi
  if grep -qF -- "$msg" <<<"$out"; then echo "  PASS: $desc"; pass=$((pass+1))
  else echo "  FAIL: $desc: $out"; fail=$((fail+1)); fi
}

W=(--set webhook.enabled=true)

echo "== VAP mode"
check "1.30: two policies"                '^kind: ValidatingAdmissionPolicy$' 2 --kube-version 1.30.0
check "1.30: two bindings"                '^kind: ValidatingAdmissionPolicyBinding$' 2 --kube-version 1.30.0
check "1.30: no webhook resources"        '^kind: (Deployment|ValidatingWebhookConfiguration|Certificate)$' 0 --kube-version 1.30.0
check "deny action"                       'validationActions: \["Deny"\]' 2 --kube-version 1.30.0
check "warn action (GC proxy stays Deny)" 'validationActions: \["Audit", "Warn"\]' 1 --kube-version 1.30.0 --set policy.action=warn
check "audit action"                      'validationActions: \["Audit"\]$' 1 --kube-version 1.30.0 --set policy.action=audit
check "GC proxy warn action"               'validationActions: \["Audit", "Warn"\]' 1 --kube-version 1.30.0 --set policy.gcProxyAction=warn
check "both audit"                         'validationActions: \["Audit"\]$' 2 --kube-version 1.30.0 --set policy.action=audit --set policy.gcProxyAction=audit
check_fails "1.29 refused"                "requires Kubernetes 1.30+" --kube-version 1.29.0

echo "== webhook mode"
check "1.29: both webhooks"                    '^kind: ValidatingWebhookConfiguration$' 2 --kube-version 1.29.0 "${W[@]}"
check "1.29: no VAPs"                          '^kind: ValidatingAdmissionPolicy' 0 --kube-version 1.29.0 "${W[@]}"
check "1.28: matchConditions auto-on"          'matchConditions:' 2 --kube-version 1.28.0 "${W[@]}"
check "1.27: matchConditions auto-off"         'matchConditions:' 0 --kube-version 1.27.0 "${W[@]}"
check "1.28: every resource matched"           'scope: "\*"' 1 --kube-version 1.28.0 "${W[@]}"
check "1.27: namespaced \"*\" rule"             'scope: Namespaced' 1 --kube-version 1.27.0 "${W[@]}"
check "1.27: no cluster-wide \"*\" rule"         'scope: "\*"' 0 --kube-version 1.27.0 "${W[@]}"
check "1.27: listed cluster-scoped rules"      'scope: Cluster' 8 --kube-version 1.27.0 "${W[@]}"
check "1.27: SubjectAccessReview never listed" 'subjectaccessreviews|tokenreviews' 0 --kube-version 1.27.0 "${W[@]}"
check "1.27: matchConditions forced on"        'matchConditions:' 2 --kube-version 1.27.0 "${W[@]}" --set webhook.matchConditions=true
check "1.29: matchConditions forced off"       'matchConditions:' 0 --kube-version 1.29.0 "${W[@]}" --set webhook.matchConditions=false
check "release namespace excluded"             '^      - ownersref-name-validator-system$' 1 --kube-version 1.29.0 "${W[@]}"
check "caBundle injected from serving cert"    'cert-manager.io/inject-ca-from: ownersref-name-validator-system/ownersref-name-validator-serving-cert' 2 --kube-version 1.29.0 "${W[@]}"
check "mode flag"                              '^        - --mode=warn$' 1 --kube-version 1.29.0 "${W[@]}" --set policy.action=warn
check "gc proxy mode flag"                     '^        - --gc-proxy-mode=audit$' 1 --kube-version 1.29.0 "${W[@]}" --set policy.gcProxyAction=audit
check "HPA on: no fixed replicas"              '^  replicas:' 0 --kube-version 1.29.0 "${W[@]}"
check "HPA off: fixed replicas"                '^  replicas: 3$' 1 --kube-version 1.29.0 "${W[@]}" --set webhook.autoscaling.enabled=false
ORoff=(--set webhook.routes.restrictOwnerReferenceNames.enabled=false)
GCoff=(--set webhook.routes.denyGarbageCollectorProxy.enabled=false)
check "route off keeps both configurations"    '^kind: ValidatingWebhookConfiguration$' 2 --kube-version 1.29.0 "${W[@]}" "${ORoff[@]}"
check "owner-ref route off: empty rules"       '^  rules: \[\]$' 1 --kube-version 1.29.0 "${W[@]}" "${ORoff[@]}"
check "owner-ref route off: no CREATE/UPDATE"  'operations:  \["CREATE", "UPDATE"\]' 0 --kube-version 1.29.0 "${W[@]}" "${ORoff[@]}"
check "owner-ref route off keeps GC rules"     'operations:  \["CONNECT"\]' 1 --kube-version 1.29.0 "${W[@]}" "${ORoff[@]}"
check "GC route off: no CONNECT"               'operations:  \["CONNECT"\]' 0 --kube-version 1.29.0 "${W[@]}" "${GCoff[@]}"
check "GC route off keeps owner-ref rules"     'operations:  \["CREATE", "UPDATE"\]' 1 --kube-version 1.29.0 "${W[@]}" "${GCoff[@]}"
check "ArgoCD sync-wave on webhook configs"    'argocd.argoproj.io/sync-wave: "1"' 2 --kube-version 1.29.0 "${W[@]}"
check_fails "both routes off refused"          "both webhook routes are disabled" --kube-version 1.29.0 "${W[@]}" \
  --set webhook.routes.restrictOwnerReferenceNames.enabled=false --set webhook.routes.denyGarbageCollectorProxy.enabled=false
check_fails "bad GC action refused"           "policy.gcProxyAction must be deny, warn or audit" --kube-version 1.29.0 "${W[@]}" --set policy.gcProxyAction=log
check_fails "bad action refused"               "policy.action must be deny, warn or audit" --kube-version 1.29.0 "${W[@]}" --set policy.action=nope

echo
echo "passed: $pass  failed: $fail"
[ "$fail" -eq 0 ]
