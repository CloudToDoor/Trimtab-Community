#!/usr/bin/env bash
set -euo pipefail

# Essai de bout en bout du rôle trimtab, sans machine ni compte cloud : une cible Debian 12 « nue »
# (systemd + SSH + sudo) et un poste de contrôle Ansible, tous deux en conteneurs, plus un registre
# local qui joue le rôle du registre d'images. Le rôle installe réellement Docker sur la cible,
# déploie la pile, puis l'essai vérifie l'idempotence, la santé, l'écoute sur 127.0.0.1 seulement,
# la sauvegarde et le refus d'une exposition sans OIDC.
#
#   TRIMTAB_TEST_IMAGE=trimtab:local deploy/ansible/tests/run.sh      # image construite en local
#   deploy/ansible/tests/run.sh --cleanup                              # retire conteneurs et réseau
#
# Prérequis : Docker. Rien n'est installé sur le poste.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && (pwd -W 2>/dev/null || pwd))"
ANSIBLE_DIR="$(cd "${HERE}/.." && pwd)"
MOUNT_DIR="$(cd "${ANSIBLE_DIR}" && (pwd -W 2>/dev/null || pwd))"
NET="trimtab-ansible-test"
TARGET="trimtab-ansible-target"
REGISTRY="trimtab-ansible-registry"
IMAGE="${TRIMTAB_TEST_IMAGE:-trimtab:local}"
export MSYS_NO_PATHCONV=1

cleanup() {
  docker rm -f "${TARGET}" "${REGISTRY}" >/dev/null 2>&1 || true
  docker network rm "${NET}" >/dev/null 2>&1 || true
}
if [[ "${1:-}" == "--cleanup" ]]; then
  cleanup
  echo "Conteneurs et réseau retirés. Volume Docker de la cible à retirer à la main si voulu : docker volume rm ${TARGET}-docker ${TARGET}-containerd"
  exit 0
fi

step() { printf '\n==> %s\n' "$*"; }

step "Images de l'essai"
docker build -q -t trimtab-ansible-target -f "${HERE}/Dockerfile.target" "${HERE}" >/dev/null
docker build -q -t trimtab-ansible-controller -f "${HERE}/Dockerfile.controller" "${HERE}" >/dev/null

step "Réseau, registre local et cible neuve"
cleanup
docker network create "${NET}" >/dev/null
docker run -d --name "${REGISTRY}" --network "${NET}" -p 127.0.0.1:5005:5000 registry:2 >/dev/null
# La cible garde /var/lib/docker et /var/lib/containerd sur des volumes : un Docker dans Docker ne
# peut pas empiler overlayfs sur la couche du conteneur.
docker run -d --name "${TARGET}" --hostname trimtab-cible --network "${NET}" \
  --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "${TARGET}-docker:/var/lib/docker" -v "${TARGET}-containerd:/var/lib/containerd" \
  --tmpfs /run --tmpfs /run/lock \
  trimtab-ansible-target >/dev/null

step "Image Trimtab poussée dans le registre local (${IMAGE})"
docker tag "${IMAGE}" 127.0.0.1:5005/trimtab:test
docker push -q 127.0.0.1:5005/trimtab:test >/dev/null

step "Clé SSH jetable"
mkdir -p "${HERE}/.work"
rm -f "${HERE}/.work/id_ed25519" "${HERE}/.work/id_ed25519.pub"
docker run --rm -v "${MOUNT_DIR}:/work" trimtab-ansible-controller \
  ssh-keygen -q -t ed25519 -N '' -C trimtab-essai -f /work/tests/.work/id_ed25519
docker exec -i "${TARGET}" sh -c 'cat > /home/deploy/.ssh/authorized_keys && chown deploy:deploy /home/deploy/.ssh/authorized_keys && chmod 600 /home/deploy/.ssh/authorized_keys' \
  < "${HERE}/.work/id_ed25519.pub"
cat > "${HERE}/.work/inventory.yml" <<EOF
trimtab:
  hosts:
    ${TARGET}:
      ansible_user: deploy
      ansible_ssh_private_key_file: /work/tests/.work/id_ed25519
      ansible_ssh_common_args: "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
  vars:
    trimtab_image: "${REGISTRY}:5000/trimtab:test"
    # Essai seulement : le registre local parle HTTP.
    trimtab_docker_daemon_config:
      insecure-registries: ["${REGISTRY}:5000"]
EOF

ansible() {
  docker run --rm -i --network "${NET}" -v "${MOUNT_DIR}:/work" -w /work \
    -e ANSIBLE_FORCE_COLOR=0 -e ANSIBLE_CONFIG=/work/ansible.cfg \
    -e ANSIBLE_COLLECTIONS_PATH=/work/tests/.work/collections \
    trimtab-ansible-controller "$@"
}

step "Collections et lint"
ansible ansible-galaxy collection install -r requirements.yml -p tests/.work/collections >/dev/null
ansible ansible-lint --profile production site.yml roles/trimtab

step "Premier déploiement sur la cible neuve"
ansible ansible-playbook -i tests/.work/inventory.yml site.yml

step "Deuxième passage : rien ne doit changer (idempotence)"
ansible ansible-playbook -i tests/.work/inventory.yml site.yml | tee "${HERE}/.work/second-run.log"
grep -Eq "changed=0 +unreachable=0 +failed=0" "${HERE}/.work/second-run.log" \
  || { echo "ERREUR : le deuxième passage a changé quelque chose" >&2; exit 1; }

step "Vérifications sur la cible"
docker exec "${TARGET}" curl -fsS http://127.0.0.1:7420/healthz | head -c 120; echo
docker exec "${TARGET}" sh -c 'docker port trimtab-trimtab-1' | tee "${HERE}/.work/listen.txt"
grep -q "127.0.0.1:7420" "${HERE}/.work/listen.txt" && ! grep -q "0.0.0.0:7420" "${HERE}/.work/listen.txt" \
  || { echo "ERREUR : Trimtab ne doit écouter que sur 127.0.0.1" >&2; exit 1; }
docker exec "${TARGET}" sh -c 'cd /opt/trimtab && docker compose ps --format "{{.Service}} {{.Status}}"'
docker exec "${TARGET}" systemctl start trimtab-backup.service
docker exec "${TARGET}" sh -c 'cd /opt/trimtab && docker compose exec -T trimtab ls /data/backups' | grep -Eq '^[0-9]{8}T[0-9]{6}Z$' \
  || { echo "ERREUR : la sauvegarde n'a rien produit" >&2; exit 1; }
docker exec "${TARGET}" systemctl list-timers trimtab-backup.timer --no-pager | head -2

step "Une exposition sans OIDC doit être refusée"
if ansible ansible-playbook -i tests/.work/inventory.yml site.yml -e trimtab_bind_address=0.0.0.0 >"${HERE}/.work/refus.log" 2>&1; then
  echo "ERREUR : le rôle a accepté d'exposer Trimtab sans OIDC" >&2; exit 1
fi
grep -q "sans OIDC" "${HERE}/.work/refus.log" && echo "refusée comme prévu"

step "Essai réussi. Nettoyage : deploy/ansible/tests/run.sh --cleanup"
