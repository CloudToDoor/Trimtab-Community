#!/usr/bin/env bash
set -euo pipefail

# Essai de bout en bout du chart sur un cluster neuf : un k3s dans Docker (NetworkPolicy appliquées
# par son contrôleur intégré), un namespace en Pod Security « restricted », l'image Trimtab locale
# importée, puis install, santé, MCP, métriques, NetworkPolicy de Qdrant, persistance après
# redémarrage et mise à niveau.
#
#   TRIMTAB_TEST_IMAGE=trimtab:local deploy/helm/test-e2e.sh
#   deploy/helm/test-e2e.sh --cleanup
#
# Prérequis : Docker. Helm et kubectl tournent dans des conteneurs.

K3S_IMAGE="rancher/k3s:v1.31.6-k3s1"
HELM_IMAGE="alpine/helm:3.19.0"
CURL_IMAGE="curlimages/curl:8.11.1"
NODE="trimtab-e2e-k3s"
KUBE_VOLUME="trimtab-e2e-kube"
IMAGE="${TRIMTAB_TEST_IMAGE:-trimtab:local}"
NS="trimtab"
export MSYS_NO_PATHCONV=1
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && (pwd -W 2>/dev/null || pwd))"

cleanup() {
  docker rm -f "${NODE}" >/dev/null 2>&1 || true
}
if [[ "${1:-}" == "--cleanup" ]]; then
  cleanup
  echo "k3s retiré. Volume à retirer à la main si voulu : docker volume rm ${KUBE_VOLUME}"
  exit 0
fi

step() { printf '\n==> %s\n' "$*"; }
kubectl() { docker exec -i "${NODE}" kubectl "$@"; }
helm() {
  docker run --rm -i --network "container:${NODE}" -v "${REPO_ROOT}:/repo" -w /repo \
    -v "${KUBE_VOLUME}:/root/.kube" "${HELM_IMAGE}" "$@"
}
probe() { kubectl exec probe -- curl -sS -m 5 "$@"; }

step "Cluster k3s neuf"
cleanup
docker run -d --name "${NODE}" --privileged --tmpfs /run --tmpfs /var/run "${K3S_IMAGE}" \
  server --disable traefik --disable metrics-server --write-kubeconfig-mode 644 >/dev/null
for _ in $(seq 1 60); do
  kubectl get nodes 2>/dev/null | grep -q " Ready " && break
  sleep 2
done
kubectl get nodes
docker exec "${NODE}" cat /etc/rancher/k3s/k3s.yaml \
  | docker run --rm -i -v "${KUBE_VOLUME}:/k" --entrypoint sh "${HELM_IMAGE}" -c 'cat > /k/config && chmod 600 /k/config'

step "Image Trimtab importée (${IMAGE})"
docker save "${IMAGE}" | docker exec -i "${NODE}" ctr -n k8s.io images import - >/dev/null
repo="${IMAGE%:*}"
tag="${IMAGE##*:}"

step "Namespace en Pod Security restricted, installation"
kubectl create namespace "${NS}"
kubectl label namespace "${NS}" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/warn=restricted
values=(--set server.image.registry= --set "server.image.repository=${repo}" --set "server.image.tag=${tag}"
  --set server.image.pullPolicy=Never)
helm install trimtab deploy/helm/trimtab -n "${NS}" "${values[@]}" --wait --timeout 5m >/dev/null
kubectl -n "${NS}" get pods,pvc

step "Santé, MCP et métriques depuis un autre namespace"
kubectl run probe --image="${CURL_IMAGE}" --restart=Never --command -- sleep 900 >/dev/null
kubectl wait --for=condition=Ready pod/probe --timeout=120s >/dev/null
health="$(probe "http://trimtab-server.${NS}:7420/healthz")"
grep -q '"status":"ok"' <<<"${health}"
tools="$(probe -X POST "http://trimtab-server.${NS}:7420/mcp" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | grep -o '"name":"[a-z_]*"' | wc -l)"
echo "outils MCP : ${tools}"
[[ "${tools}" -gt 0 ]]
metrics="$(probe "http://trimtab-server-metrics.${NS}:7420/metrics")"
grep -q '^trimtab_' <<<"${metrics}"
doctor_out="$(kubectl -n "${NS}" exec trimtab-server-0 -- trimtab doctor)"
tail -1 <<<"${doctor_out}" | grep -q "PRÊT"

step "Qdrant injoignable hors des pods Trimtab (NetworkPolicy)"
if probe -o /dev/null "http://trimtab-qdrant.${NS}:6333/readyz" 2>/dev/null; then
  echo "ERREUR : Qdrant répond à un pod étranger" >&2
  exit 1
fi
echo "bloqué comme prévu"

step "Persistance après redémarrage du pod"
probe -X POST "http://trimtab-server.${NS}:7420/v1/projects/default/tasks" -H 'content-type: application/json' \
  -d '{"title":"essai e2e persistance"}' >/dev/null
kubectl -n "${NS}" delete pod trimtab-server-0 --wait=true >/dev/null
kubectl -n "${NS}" rollout status statefulset/trimtab-server --timeout=180s >/dev/null
tasks_out="$(probe "http://trimtab-server.${NS}:7420/v1/projects/default/tasks")"
grep -q '"title":"essai e2e persistance"' <<<"${tasks_out}"
echo "tâche retrouvée"

step "Mise à niveau du release"
helm upgrade trimtab deploy/helm/trimtab -n "${NS}" --reset-then-reuse-values --wait --timeout 5m >/dev/null
health_after="$(probe "http://trimtab-server.${NS}:7420/healthz")"
grep -q '"status":"ok"' <<<"${health_after}"

step "Essai réussi. Nettoyage : deploy/helm/test-e2e.sh --cleanup"
