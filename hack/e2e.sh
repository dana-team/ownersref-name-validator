#!/usr/bin/env bash
# End-to-end checks against a cluster where the chart is installed
# (make deploy / hack/kind-deploy.sh), in either mode:
#   both modes:   both policies, warn mode
#   webhook mode: metrics, per-route toggles, and a forced certificate renewal
#                 under continuous load
# The mode is detected from what is installed.
set -uo pipefail

NS="${NAMESPACE:-ownersref-name-validator-system}"
RELEASE=ownersref-name-validator
CHART=charts/ownersref-name-validator
TEST_NS=ownersref-e2e
GC_SA=system:serviceaccount:kube-system:generic-garbage-collector
KCM=system:kube-controller-manager
SKIP_ROTATION="${SKIP_ROTATION:-}"
MSG_OWNER="ownerReferences[].name must be a valid object name"
MSG_GC="the garbage collector does not use proxy subresources"

if kubectl -n "$NS" get deploy ownersref-name-validator >/dev/null 2>&1; then
  MODE=webhook
elif kubectl get validatingadmissionpolicy restrict-ownerreference-names >/dev/null 2>&1; then
  MODE=vap
else
  echo "chart not installed in $NS (neither webhook nor VAP found)"; exit 1
fi
echo "mode: $MODE"

pass=0; fail=0
ok()   { echo "  PASS: $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL: $*"; fail=$((fail+1)); }

# expect_denied <desc> <message-substring> <cmd...>
expect_denied() {
  local desc=$1 msg=$2; shift 2
  local out; out=$("$@" 2>&1) && { bad "$desc: allowed, want denied"; return; }
  if grep -qF -- "$msg" <<<"$out"; then ok "$desc"; else bad "$desc: denied but not by the webhook: $out"; fi
}
# expect_allowed <desc> <cmd...>
expect_allowed() {
  local desc=$1; shift
  local out; if out=$("$@" 2>&1); then ok "$desc"; else bad "$desc: $out"; fi
}

cm() { # cm <ns> <name> <owner-name> [owner-uid]
  cat <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: $2
  namespace: $1
  ownerReferences:
  - apiVersion: v1
    kind: ConfigMap
    name: "$3"
    uid: ${4:-00000000-0000-0000-0000-000000000001}
EOF
}
apply_cm() { cm "$@" | kubectl apply -f - ; }

cleanup() {
  kubectl delete ns "$TEST_NS" --ignore-not-found --wait=false >/dev/null 2>&1
  kubectl delete configmap e2e-kube-system -n kube-system --ignore-not-found >/dev/null 2>&1
  kubectl delete clusterrolebinding ownersref-e2e-kcm-proxy --ignore-not-found >/dev/null 2>&1
  kubectl delete clusterrole ownersref-e2e-kcm-proxy --ignore-not-found >/dev/null 2>&1
  [ -n "${LOAD_PID:-}" ] && kill "$LOAD_PID" 2>/dev/null
}
trap cleanup EXIT

# helm_set <key=value>: change a chart value and wait until only new pods serve.
helm_set() {
  local old gen_before gen_after
  old=$(kubectl -n "$NS" get pod -l app.kubernetes.io/name=ownersref-name-validator -o name)
  gen_before=$(kubectl -n "$NS" get deploy ownersref-name-validator -o jsonpath='{.metadata.generation}' 2>/dev/null)
  helm upgrade "$RELEASE" "$CHART" -n "$NS" --reuse-values --set "$1" --wait --timeout 3m >/dev/null
  gen_after=$(kubectl -n "$NS" get deploy ownersref-name-validator -o jsonpath='{.metadata.generation}' 2>/dev/null)
  if [ -n "$old" ] && [ "$gen_before" != "$gen_after" ]; then
    # shellcheck disable=SC2086
    kubectl -n "$NS" wait --for=delete $old --timeout=120s >/dev/null 2>&1
  fi
}

# eventually <desc> <cmd...>: retry for up to 30s (admission config changes
# reach the API server's informers asynchronously).
eventually() {
  local desc=$1; shift
  for _ in $(seq 15); do "$@" >/dev/null 2>&1 && { ok "$desc"; return; }; sleep 2; done
  bad "$desc: $("$@" 2>&1)"
}
audited_and_created() { # audited_and_created <name>: admitted with no client warning
  local out; out=$(apply_cm "$TEST_NS" "$1" "a/proxy" 2>&1) || return 1
  kubectl -n "$TEST_NS" delete configmap "$1" --ignore-not-found >/dev/null 2>&1
  ! grep -q "Warning:" <<<"$out"
}
gather_metrics() { # all replicas, through the API server proxy
  for p in $(kubectl -n "$NS" get pod -l app.kubernetes.io/name=ownersref-name-validator -o jsonpath='{.items[*].metadata.name}'); do
    kubectl get --raw "/api/v1/namespaces/$NS/pods/$p:8080/proxy/metrics"; done
}
denied_with() { # denied_with <msg> <cmd...>
  local msg=$1; shift
  local out; out=$("$@" 2>&1) && return 1
  grep -qF -- "$msg" <<<"$out"
}
warned_and_created() { # warned_and_created <name>
  local out; out=$(apply_cm "$TEST_NS" "$1" "w/proxy" 2>&1) || return 1
  kubectl -n "$TEST_NS" delete configmap "$1" --ignore-not-found >/dev/null 2>&1
  grep -qE "Warning:.*ownerReferences\[\]\.name must be a valid object name" <<<"$out"
}

kubectl create ns "$TEST_NS" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
# Dependents of a missing owner are garbage collected: give "good" a real owner.
kubectl -n "$TEST_NS" create configmap owner-1 --dry-run=client -o yaml | kubectl apply -f - >/dev/null
OWNER_UID=$(kubectl -n "$TEST_NS" get configmap owner-1 -o jsonpath='{.metadata.uid}')

# Enforcement starts a few seconds after install: the API server loads new
# policies asynchronously, and kube-proxy programs the webhook Service after
# the pods are Ready. Wait until a violating request is actually rejected.
echo "== waiting for enforcement"
for i in $(seq 60); do
  if denied_with "$MSG_OWNER" sh -c "$(declare -f cm); cm $TEST_NS ready-probe 'a/b' | kubectl apply --dry-run=server -f -"; then
    echo "  enforcing after ~$((i*2))s"; break
  fi
  [ "$i" -eq 60 ] && { echo "  policy not enforced after 120s"; exit 1; }
  sleep 2
done

echo "== restrict-ownerreference-names"
expect_allowed "valid owner name"               apply_cm "$TEST_NS" good owner-1 "$OWNER_UID"
expect_denied  "owner name with /"   "$MSG_OWNER" apply_cm "$TEST_NS" slash "p/proxy/leaked"
expect_denied  "owner name with %"   "$MSG_OWNER" apply_cm "$TEST_NS" pct "p%2Fproxy"
expect_denied  "owner name ."        "$MSG_OWNER" apply_cm "$TEST_NS" dot "."
expect_denied  "owner name .."       "$MSG_OWNER" apply_cm "$TEST_NS" dotdot ".."
expect_denied  "UPDATE adding bad owner" "$MSG_OWNER" \
  kubectl patch configmap good -n "$TEST_NS" --type=json -p '[{"op":"add","path":"/metadata/ownerReferences/-","value":{"apiVersion":"v1","kind":"Pod","name":"x/proxy","uid":"00000000-0000-0000-0000-000000000002"}}]'
expect_denied  "cluster-scoped object (ClusterRole)" "$MSG_OWNER" \
  kubectl create -f - <<<'{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"ownersref-e2e-bad","ownerReferences":[{"apiVersion":"v1","kind":"Node","name":"n/proxy","uid":"00000000-0000-0000-0000-000000000003"}]},"rules":[]}'
expect_denied  "server-side dry-run is checked too" "$MSG_OWNER" \
  sh -c "$(declare -f cm); cm $TEST_NS dry 'a/b' | kubectl apply --dry-run=server -f -"
if [ "$MODE" = webhook ]; then
  expect_allowed "kube-system is excluded (documented trade-off)" apply_cm kube-system e2e-kube-system "a/b"
else
  expect_denied  "kube-system is enforced by the VAP" "$MSG_OWNER" apply_cm kube-system e2e-kube-system "a/b"
fi

echo "== deny-garbage-collector-proxy"
DNS_POD=$(kubectl -n kube-system get pod -l k8s-app=kube-dns -o jsonpath='{.items[0].metadata.name}')
POD_PROXY="/api/v1/namespaces/kube-system/pods/$DNS_POD:8080/proxy/health"
NODE=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}')
expect_allowed "admin pods/proxy"  kubectl get --raw "$POD_PROXY"
expect_allowed "admin nodes/proxy" kubectl get --raw "/api/v1/nodes/$NODE/proxy/healthz"
expect_denied  "GC SA pods/proxy (kube-system)" "$MSG_GC" \
  kubectl get --raw "$POD_PROXY" --as="$GC_SA"
expect_denied  "GC SA services/proxy" "$MSG_GC" \
  kubectl get --raw "/api/v1/namespaces/kube-system/services/kube-dns:dns-tcp/proxy/" --as="$GC_SA"
expect_denied  "GC SA nodes/proxy"    "$MSG_GC" \
  kubectl get --raw "/api/v1/nodes/$NODE/proxy/healthz" --as="$GC_SA"
kubectl -n "$TEST_NS" run e2e-target --image=registry.k8s.io/pause:3.9 --restart=Never >/dev/null 2>&1
expect_denied  "GC SA pods/proxy (other namespace)" "$MSG_GC" \
  kubectl get --raw "/api/v1/namespaces/$TEST_NS/pods/e2e-target/proxy/" --as="$GC_SA"
# kube-controller-manager has no nodes/proxy RBAC; grant it so the request
# reaches admission and the webhook (not RBAC) is what denies it.
kubectl create clusterrole ownersref-e2e-kcm-proxy --verb=get --resource=nodes/proxy >/dev/null
kubectl create clusterrolebinding ownersref-e2e-kcm-proxy --clusterrole=ownersref-e2e-kcm-proxy --user="$KCM" >/dev/null
expect_denied  "kube-controller-manager nodes/proxy" "$MSG_GC" \
  kubectl get --raw "/api/v1/nodes/$NODE/proxy/healthz" --as="$KCM"
expect_allowed "GC SA normal read still works" kubectl get configmaps -n "$TEST_NS" --as="$GC_SA"

if [ "$MODE" = webhook ]; then
  echo "== metrics"
  # Counters are per pod: gather all replicas through the API server proxy.
  METRICS=$(gather_metrics)
  for m in 'ownersref_validator_admission_requests_total{decision="denied",webhook="restrict-ownerreference-names"}' \
           'ownersref_validator_admission_requests_total{decision="denied",webhook="deny-garbage-collector-proxy"}' \
           'ownersref_validator_policy_violations_total{action="deny",group="",operation="CREATE",resource="configmaps",webhook="restrict-ownerreference-names"}' \
           'ownersref_validator_policy_violations_total{action="deny",group="",operation="CONNECT",resource="nodes",webhook="deny-garbage-collector-proxy"}' \
           'ownersref_validator_serving_certificate_not_after_timestamp_seconds' \
           'ownersref_validator_admission_request_duration_seconds_bucket'; do
    if grep -qF "$m" <<<"$METRICS"; then ok "metric $m"; else bad "metric missing: $m"; fi
  done
fi

echo "== warn mode"
helm_set policy.action=warn
eventually "warn mode admits with a warning" warned_and_created warned
eventually "GC proxy still denied in warn mode" denied_with "$MSG_GC" kubectl get --raw "/api/v1/nodes/$NODE/proxy/healthz" --as="$GC_SA"

echo "== audit mode (record only)"
# Set both before triggering violations: each change rolls the webhook pods,
# which resets their counters.
helm_set policy.action=audit
helm_set policy.gcProxyAction=audit
eventually "audit mode admits without a client warning" audited_and_created audited
eventually "GC proxy audit mode admits" kubectl get --raw "$POD_PROXY" --as="$GC_SA"
if [ "$MODE" = webhook ]; then
  M=$(gather_metrics)
  grep -qF 'ownersref_validator_policy_violations_total{action="audit",group="",operation="CREATE",resource="configmaps",webhook="restrict-ownerreference-names"}' <<<"$M" \
    && ok "audit violations counted (owner refs)" || bad "audit violation metric missing (owner refs)"
  grep -qF 'ownersref_validator_admission_requests_total{decision="audited",webhook="deny-garbage-collector-proxy"}' <<<"$M" \
    && ok "audit violations counted (GC proxy)" || bad "audit decision metric missing (GC proxy)"
  LOGS=$(kubectl -n "$NS" logs -l app.kubernetes.io/name=ownersref-name-validator --tail=-1)
  grep -q '"msg":"policy violation".*"action":"audit"' <<<"$LOGS" && ok "audit violations logged" || bad "audit violation not logged"
fi
helm_set policy.gcProxyAction=deny
helm_set policy.action=deny
eventually "back to deny mode" denied_with "$MSG_OWNER" apply_cm "$TEST_NS" slash2 "p/proxy"
eventually "GC proxy back to deny" denied_with "$MSG_GC" kubectl get --raw "$POD_PROXY" --as="$GC_SA"

if [ "$MODE" = webhook ]; then
  echo "== route toggles"
  helm_set webhook.routes.restrictOwnerReferenceNames.enabled=false
  rules=$(kubectl get validatingwebhookconfiguration restrict-ownerreference-names -o jsonpath='{.webhooks[0].rules}')
  ca=$(kubectl get validatingwebhookconfiguration restrict-ownerreference-names -o jsonpath='{.webhooks[0].clientConfig.caBundle}')
  if [ -z "$rules" ] || [ "$rules" = "[]" ]; then ok "owner-ref route off: configuration kept with empty rules"; else bad "owner-ref route off: rules=$rules"; fi
  [ -n "$ca" ] && ok "owner-ref route off: caBundle kept" || bad "owner-ref route off: caBundle lost"
  eventually "owner-ref route off: bad owner no longer checked" apply_cm "$TEST_NS" unchecked "a/b"
  expect_denied "owner-ref route off: GC route still enforced" "$MSG_GC" kubectl get --raw "/api/v1/nodes/$NODE/proxy/healthz" --as="$GC_SA"
  helm_set webhook.routes.restrictOwnerReferenceNames.enabled=true
  helm_set webhook.routes.denyGarbageCollectorProxy.enabled=false
  eventually "GC route off: GC proxy no longer checked" kubectl get --raw "$POD_PROXY" --as="$GC_SA"
  eventually "GC route off: owner-ref route enforced again" denied_with "$MSG_OWNER" apply_cm "$TEST_NS" slash3 "p/proxy"
  helm_set webhook.routes.denyGarbageCollectorProxy.enabled=true
  eventually "GC route back on" denied_with "$MSG_GC" kubectl get --raw "/api/v1/nodes/$NODE/proxy/healthz" --as="$GC_SA"
fi

if [ "$MODE" = webhook ]; then
  echo "== webhook outage (all replicas down)"
  MC=$(kubectl get validatingwebhookconfiguration restrict-ownerreference-names -o jsonpath='{.webhooks[0].matchConditions}')
  kubectl -n "$NS" scale deploy/ownersref-name-validator --replicas=0 >/dev/null
  kubectl -n "$NS" wait --for=delete pod -l app.kubernetes.io/name=ownersref-name-validator --timeout=120s >/dev/null 2>&1
  # Authorization must never depend on the webhook (SubjectAccessReview /
  # TokenReview are cluster-scoped virtual resources).
  expect_allowed "authorization (SubjectAccessReview) still works" kubectl auth can-i get pods -n "$TEST_NS"
  expect_allowed "token review path still works" kubectl create token default -n "$TEST_NS"
  expect_allowed "release namespace writable (webhook can heal itself)" \
    kubectl -n "$NS" create configmap e2e-outage-probe --dry-run=server -o name
  expect_denied  "bad owner fails closed" "failed calling webhook" apply_cm "$TEST_NS" outage-bad "a/b"
  expect_denied  "GC proxy fails closed" "failed calling webhook" kubectl get --raw "/api/v1/nodes/$NODE/proxy/healthz" --as="$GC_SA"
  if [ -n "$MC" ]; then
    expect_allowed "matchConditions: valid writes unaffected by the outage" apply_cm "$TEST_NS" outage-good owner-1 "$OWNER_UID"
    expect_allowed "matchConditions: other users' proxy unaffected"  kubectl get --raw "$POD_PROXY"
  else
    expect_denied  "no matchConditions: valid writes fail closed (expected)" "failed calling webhook" \
      apply_cm "$TEST_NS" outage-good owner-1 "$OWNER_UID"
  fi
  kubectl -n "$NS" scale deploy/ownersref-name-validator --replicas=3 >/dev/null
  kubectl -n "$NS" rollout status deploy/ownersref-name-validator --timeout=180s >/dev/null
  eventually "recovers after the outage" denied_with "$MSG_OWNER" apply_cm "$TEST_NS" outage-bad2 "a/b"
fi

if [ "$MODE" = webhook ] && [ -z "$SKIP_ROTATION" ]; then
  echo "== certificate renewal under load"
  CA_BEFORE=$(kubectl get validatingwebhookconfiguration restrict-ownerreference-names -o jsonpath='{.webhooks[0].clientConfig.caBundle}')
  SERIAL_BEFORE=$(kubectl -n "$NS" get secret ownersref-name-validator-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -serial)
  # Continuous server-side dry-run writes with a bad owner: each one must be
  # answered by the webhook (denied with its message), never fail on TLS.
  LOADLOG=$(mktemp)
  ( while :; do
      out=$(cm "$TEST_NS" load "a/b" | kubectl apply --dry-run=server -f - 2>&1)
      if grep -qF "$MSG_OWNER" <<<"$out"; then echo ok; else echo "ERR $out"; fi
    done >"$LOADLOG" ) & LOAD_PID=$!
  # Force a renewal (what cert-manager does every 60 days).
  kubectl -n "$NS" patch certificate ownersref-name-validator-serving-cert --subresource=status --type=merge \
    -p '{"status":{"conditions":[{"type":"Issuing","status":"True","reason":"ManuallyTriggered","message":"e2e","lastTransitionTime":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'"}]}}' >/dev/null
  for _ in $(seq 60); do
    SERIAL_NOW=$(kubectl -n "$NS" get secret ownersref-name-validator-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -serial)
    [ "$SERIAL_NOW" != "$SERIAL_BEFORE" ] && break; sleep 2
  done
  if [ "$SERIAL_NOW" != "$SERIAL_BEFORE" ]; then ok "cert-manager renewed the serving certificate"; else bad "serving certificate not renewed"; fi
  NEW_SERIAL_DEC=$(python3 -c "print(int('${SERIAL_NOW#serial=}', 16))")
  # Wait for every pod to load the new pair (kubelet secret sync + reload interval).
  for _ in $(seq 60); do
    n=0; for p in $(kubectl -n "$NS" get pod -o name); do logs=$(kubectl -n "$NS" logs "$p"); [[ $logs == *"\"serial\":\"$NEW_SERIAL_DEC\""* ]] && n=$((n+1)); done
    [ "$n" -eq "$(kubectl -n "$NS" get pod -o name | wc -l)" ] && break; sleep 3
  done
  [ "$n" -eq "$(kubectl -n "$NS" get pod -o name | wc -l)" ] && ok "all pods hot-reloaded the new certificate (no restart)" || bad "only $n pods reloaded"
  sleep 5
  kill "$LOAD_PID" 2>/dev/null; wait "$LOAD_PID" 2>/dev/null; LOAD_PID=
  total=$(wc -l <"$LOADLOG"); errs=$(grep -c '^ERR' "$LOADLOG")
  [ "$errs" -eq 0 ] && ok "no failed admission calls during renewal ($total requests)" || { bad "$errs/$total requests failed during renewal"; grep '^ERR' "$LOADLOG" | sort | uniq -c | head -3; }
  CA_AFTER=$(kubectl get validatingwebhookconfiguration restrict-ownerreference-names -o jsonpath='{.webhooks[0].clientConfig.caBundle}')
  [ "$CA_BEFORE" = "$CA_AFTER" ] && ok "caBundle unchanged across renewal" || bad "caBundle changed"
  [ "$(kubectl -n "$NS" get pod -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{end}' | tr -d 0)" = "" ] && ok "no container restarts" || bad "containers restarted"
  rm -f "$LOADLOG"
fi

echo
echo "passed: $pass  failed: $fail"
[ "$fail" -eq 0 ]
