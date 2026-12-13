#!/usr/bin/env bash
set -euo pipefail

# Lints the Trimtab chart and renders it for the configurations it supports, validating every
# manifest against the Kubernetes API schemas, then checks that the chart REFUSES the unsafe or
# broken ones. Same approach as ci/scripts/test-template.sh of this-is-tobi/helm-charts, the
# scaffold this chart is built on.
#
# Uses helm and kubeconform from the PATH, or their official images through Docker when they are
# missing (alpine/helm, ghcr.io/yannh/kubeconform): nothing is downloaded and run outside a container.

HELM_IMAGE="alpine/helm:3.19.0"
KUBECONFORM_IMAGE="ghcr.io/yannh/kubeconform:v0.7.0"
KUBERNETES_VERSION="1.31.0"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/../.." && pwd)"
cd "${REPO_ROOT}"
CHART_DIR="deploy/helm/trimtab"
# Path Docker can mount (Git Bash on Windows gives /d/... to pwd, D:/... to pwd -W).
REPO_MOUNT="$(pwd -W 2>/dev/null || pwd)"

helm() {
  if type -P helm >/dev/null 2>&1; then
    command helm "$@"
  else
    MSYS_NO_PATHCONV=1 docker run --rm -i -v "${REPO_MOUNT}:/repo" -w /repo "${HELM_IMAGE}" "$@"
  fi
}

kubeconform() {
  if type -P kubeconform >/dev/null 2>&1; then
    command kubeconform "$@"
  else
    MSYS_NO_PATHCONV=1 docker run --rm -i "${KUBECONFORM_IMAGE}" "$@"
  fi
}

echo "==> helm lint"
helm lint "${CHART_DIR}" --strict

render() {
  local label="$1"
  shift
  echo "==> render + validate: ${label}"
  helm template trimtab "${CHART_DIR}" "$@" \
    | kubeconform -strict -summary -ignore-missing-schemas -kubernetes-version "${KUBERNETES_VERSION}" -
}

OIDC=(--set server.envCm.TRIMTAB_OIDC_ISSUER=https://auth.example.com --set server.envCm.TRIMTAB_OIDC_CLIENT_ID=trimtab)

render "chart defaults"
render "digest-pinned image" --set "server.image.digest=sha256:$(printf '0%.0s' {1..64})"
render "external Qdrant" --set qdrant.enabled=false --set externalQdrant.url=http://qdrant.qdrant.svc:6333
render "ingress with OIDC" "${OIDC[@]}" --set server.ingress.enabled=true \
  --set 'server.ingress.hosts[0].name=trimtab.example.com' \
  --set 'server.ingress.hosts[0].paths[0].path=/' \
  --set 'server.ingress.tls[0].hosts[0]=trimtab.example.com'
render "OIDC given as a list env" --set server.ingress.enabled=true \
  --set 'server.env[0].name=TRIMTAB_OIDC_ISSUER' --set 'server.env[0].value=https://auth.example.com'
render "HTTPRoute behind an authenticating proxy" --set server.httpRoute.enabled=true \
  --set server.exposure.allowWithoutOidc=true --set 'server.httpRoute.parentRefs[0].name=gw'
render "ServiceMonitor" --set server.metrics.serviceMonitor.enabled=true
render "release disabled" --set enabled=false

# Checks on the rendered defaults that kubeconform cannot express.
echo "==> default hardening"
out="$(helm template trimtab "${CHART_DIR}")"
for needle in "readOnlyRootFilesystem: true" "runAsNonRoot: true" "automountServiceAccountToken: false" \
  "kind: NetworkPolicy" "QDRANT__TELEMETRY_DISABLED" "TRIMTAB_QDRANT_URL: \"http://trimtab-qdrant:6333\""; do
  grep -qF -- "${needle}" <<<"${out}" || { echo "ERROR: '${needle}' missing from the default render" >&2; exit 1; }
done
# A path without `backend` must reach the Trimtab Service port, not a hardcoded 80.
ingress="$(helm template trimtab "${CHART_DIR}" "${OIDC[@]}" --set server.ingress.enabled=true \
  --set 'server.ingress.hosts[0].name=t.example.com' --set 'server.ingress.hosts[0].paths[0].path=/' -s templates/server/ingress.yaml)"
grep -qF "number: 7420" <<<"${ingress}" || { echo "ERROR: the ingress does not route to port 7420" >&2; exit 1; }
if grep -q "kind: Ingress\|kind: HTTPRoute" <<<"${out}"; then
  echo "ERROR: the default render exposes Trimtab outside the cluster" >&2
  exit 1
fi

expect_failure() {
  local label="$1"
  shift
  echo "==> expect failure: ${label}"
  if helm template trimtab "${CHART_DIR}" "$@" >/dev/null 2>&1; then
    echo "ERROR: expected '${label}' to fail values validation, but it rendered successfully" >&2
    exit 1
  fi
}

expect_failure "ingress without OIDC" --set server.ingress.enabled=true
expect_failure "HTTPRoute without OIDC" --set server.httpRoute.enabled=true
expect_failure "NodePort service without OIDC" --set server.service.type=NodePort
expect_failure "LoadBalancer service without OIDC" --set server.service.type=LoadBalancer
expect_failure "two replicas of a SQLite server" --set server.replicaCount=2
expect_failure "autoscaling a SQLite server" --set server.autoscaling.enabled=true
expect_failure "no Qdrant at all" --set qdrant.enabled=false
expect_failure "external Qdrant URL without a scheme" --set qdrant.enabled=false --set externalQdrant.url=qdrant:6333
expect_failure "unknown deploymentType" --set server.deploymentType=NotAKind
expect_failure "malformed image digest" --set server.image.digest=notadigest

echo "==> all Trimtab chart checks passed"
