#!/usr/bin/env bash
# Build the webhook, load it into a kind cluster and install the chart in
# webhook mode (with cert-manager). Extra helm flags: HELM_ARGS="--set ...".
set -euo pipefail

KIND_CLUSTER="${KIND_CLUSTER:-kind}"
IMG_REPO="${IMG_REPO:-ownersref-name-validator}"
IMG_TAG="${IMG_TAG:-dev-$(date +%s)}"
NAMESPACE="${NAMESPACE:-ownersref-name-validator-system}"
# cert-manager 1.18 is the last line supporting Kubernetes 1.29.
CERT_MANAGER_VERSION="${CERT_MANAGER_VERSION:-v1.18.6}"

cd "$(dirname "$0")/.."

if ! kubectl get crd certificates.cert-manager.io >/dev/null 2>&1; then
  echo ">> installing cert-manager ${CERT_MANAGER_VERSION}"
  kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/${CERT_MANAGER_VERSION}/cert-manager.yaml"
fi
kubectl -n cert-manager rollout status deploy --timeout=180s

echo ">> building ${IMG_REPO}:${IMG_TAG}"
docker build -t "${IMG_REPO}:${IMG_TAG}" .
kind load docker-image "${IMG_REPO}:${IMG_TAG}" --name "${KIND_CLUSTER}"

echo ">> installing chart into ${NAMESPACE}"
# shellcheck disable=SC2086
helm upgrade --install ownersref-name-validator charts/ownersref-name-validator \
  --namespace "${NAMESPACE}" --create-namespace \
  --set webhook.enabled=true \
  --set webhook.image.repository="${IMG_REPO}" \
  --set webhook.image.tag="${IMG_TAG}" \
  --wait --timeout 5m ${HELM_ARGS:-}

for wh in restrict-ownerreference-names deny-garbage-collector-proxy; do
  until [ -n "$(kubectl get validatingwebhookconfiguration "$wh" -o jsonpath='{.webhooks[0].clientConfig.caBundle}')" ]; do
    echo ">> waiting for cainjector to populate ${wh} caBundle"; sleep 2
  done
done
echo ">> deployed"
