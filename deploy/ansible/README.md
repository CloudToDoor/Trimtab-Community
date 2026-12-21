# Cas 2 : déployer Trimtab sur une machine distante avec Ansible

Pour un PC du réseau local, une VM Proxmox ou un VPS : n'importe quelle machine **Debian 12/13 ou
Ubuntu 22.04/24.04 en x86_64** joignable en SSH avec sudo. Rien d'autre n'est requis sur la cible :
le rôle installe Docker lui-même.

## Lancer

Sur votre poste (Ansible ≥ 2.17) :

```bash
cd deploy/ansible
cp inventory.example.yml inventory.yml       # adresse de la cible, utilisateur SSH
ansible-galaxy collection install -r requirements.yml
ansible-playbook site.yml
```

Le rôle `trimtab` :

1. refuse un système non pris en charge et **toute exposition sans OIDC** ;
2. installe Docker Engine et le plugin Compose depuis le dépôt officiel de Docker, après avoir
   vérifié l'empreinte de la clé de signature ;
3. écrit la pile dans `/opt/trimtab` (même durcissement que le cas 1 : non-root, lecture seule,
   aucune capacité, Qdrant interne) et les secrets en `0400` ;
4. démarre la pile, attend `/healthz`, lance `trimtab doctor` et échoue s'il n'est pas `PRÊT` ;
5. programme une sauvegarde à chaud quotidienne (minuteur systemd `trimtab-backup.timer`).

Il est idempotent : un second passage ne change rien.

## Accéder à Trimtab

Par défaut, Trimtab n'écoute que sur `127.0.0.1` de la cible. On y accède par un tunnel SSH :

```bash
ssh -L 7420:127.0.0.1:7420 deploy@<cible>      # puis http://127.0.0.1:7420/
```

Sur un VPS, avec un nom de domaine qui pointe sur la cible, Caddy sert Trimtab en HTTPS
(certificat Let's Encrypt automatique) ; OIDC est alors obligatoire :

```yaml
trimtab_tls_domain: "trimtab.example.com"
trimtab_tls_email: "admin@example.com"
trimtab_oidc_issuer: "https://auth.example.com"
trimtab_oidc_client_id: "123456789"
trimtab_oidc_audience: "123456789"
```

`/metrics` n'est pas servi par Caddy : collectez-le depuis la cible.

## Secrets

Jamais en clair dans l'inventaire : chiffrez-les avec `ansible-vault encrypt_string`. Ils sont écrits
dans `/opt/trimtab/secrets/<nom>` (lisibles par le seul utilisateur du conteneur) et montés en
lecture seule sur `/run/secrets` ; pointez-y les variables `*_FILE` :

```yaml
trimtab_secrets:
  github-token: !vault |
    $ANSIBLE_VAULT;1.1;AES256
    ...
trimtab_env:
  TRIMTAB_GITHUB_TOKEN_FILE: /run/secrets/github-token
```

## Variables principales

Toutes sont dans [`roles/trimtab/defaults/main.yml`](roles/trimtab/defaults/main.yml), commentées.

| Variable | Défaut | Rôle |
|---|---|---|
| `trimtab_version` / `trimtab_image` | `v1.17.0` / `ghcr.io/cloudtodoor/trimtab-community:<version>` | image ; épinglez un digest en production |
| `trimtab_bind_address` | `127.0.0.1` | adresse d'écoute sur la cible |
| `trimtab_tls_domain` | vide | active Caddy et HTTPS |
| `trimtab_oidc_issuer` | vide | OIDC, obligatoire pour exposer |
| `trimtab_allow_exposure_without_oidc` | `false` | dérogation si un VPN ou un proxy authentifiant protège l'accès |
| `trimtab_backup_enabled` / `_on_calendar` / `_keep_days` | `true` / 03:00 / 14 | sauvegarde quotidienne |
| `trimtab_install_docker` | `true` | `false` si Docker est déjà géré ailleurs |

Les sauvegardes restent dans le volume de données de la cible : copiez-les ailleurs
(`/var/lib/docker/volumes/trimtab_trimtab_data/_data/backups`), un disque perdu emporterait tout.

## Essai sans machine

`tests/run.sh` monte une cible Debian 12 « nue » (systemd, SSH, sudo) et un poste de contrôle Ansible
en conteneurs, puis vérifie : `ansible-lint` (profil production), premier déploiement, idempotence,
santé, écoute sur `127.0.0.1` seulement, sauvegarde, refus d'une exposition sans OIDC.

```bash
docker build --target runtime -t trimtab:local .        # depuis la racine du dépôt
TRIMTAB_TEST_IMAGE=trimtab:local bash deploy/ansible/tests/run.sh
bash deploy/ansible/tests/run.sh --cleanup
```
