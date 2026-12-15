# RFC-0001 — Politique de versionnement SemVer, synchronisation des artefacts & cadence de releases

- **Statut** : Adoptée (en vigueur à partir de `v1.14.0`)
- **Auteur** : Équipe Trimtab / CloudToDoor
- **Date** : 2026-12-15
- **Portée** : moteur `trimtab`, compagnon `trimtab-sync`, image Docker `ghcr.io/cloudtodoor/trimtab-community`, chart Helm OCI `oci://ghcr.io/cloudtodoor/charts/trimtab`, manifests `deploy/{compose,ansible,helm}`, documentation publique.

---

## 1. Motivation

Trimtab itère rapidement (plusieurs lots validés par semaine) tout en distribuant **quatre artefacts synchronisés** sous **GitHub Immutable Releases** :
1. le moteur Rust `trimtab` (`Cargo.toml`) ;
2. le compagnon poste `trimtab-sync` (`crates/trimtab-sync/Cargo.toml`, binaires Windows `.exe` et Linux + `.sha256`) ;
3. l'image Docker `ghcr.io/cloudtodoor/trimtab-community:vX.Y.Z` (avec SBOM et provenance) ;
4. le chart Helm OCI `oci://ghcr.io/cloudtodoor/charts/trimtab`.

Jusqu'en `v1.13.2`, le chart Helm conservait une version figée `0.1.0`, écrasant le même tag OCI à chaque release, et les critères d'arbitrage entre patch (`Z`) et mineure (`Y`) restaient informels. Cette RFC fixe un contrat **déterministe, rapide et vérifié mécaniquement par la CI**.

---

## 2. Règles SemVer (`vMAJEUR.MINEUR.CORRECTIF`)

Trimtab suit **Semantic Versioning 2.0.0** avec un tag Git annoté `vX.Y.Z` (ex. `v1.14.0`) :

### 2.1 Correctif — `Z` (`vX.Y.(Z+1)`, ex. `v1.13.2`)
Incrémenté pour :
- les **correctifs de bugs** sans changement d'interface publique ;
- les **correctifs et durcissements de sécurité** rétrocompatibles ;
- les **correctifs de packaging / CI / Release** (imposés par GitHub Immutable Releases : on ne réécrit ni ne déplace jamais un tag publié).

**Garanties d'un correctif** :
- aucune migration SQLite destructrice ;
- aucune rupture sur les routes `/v1/*`, `/mcp`, la CLI ou le schéma des packs YAML ;
- mise à niveau *drop-in* sans action manuelle (`docker compose pull && docker compose up -d` ou `helm upgrade`).

### 2.2 Mineure — `Y` (`vX.(Y+1).0`, ex. `v1.14.0`)
Incrémenté pour :
- toute **nouvelle fonctionnalité** rétrocompatible (nouvel endpoint HTTP, nouvel outil MCP, nouveau panneau UI, nouvelle commande CLI, nouveau champ YAML optionnel avec valeur par défaut sûre) ;
- toute **migration SQLite additive** (nouvelles tables/colonnes compatibles avec l'existant) ;
- toute **mise à jour structurante de dépendances ou d'images tierces** (Qdrant, OpenPencil, Caddy, analyseur YAML, GitHub Actions) ;
- toute **dépréciation annoncée** (une fonctionnalité dépréciée reste supportée au moins **2 versions mineures** avant suppression en majeure).

### 2.3 Majeure — `X` (`v(X+1).0.0`, ex. `v2.0.0`)
Incrémenté uniquement en cas de **rupture de compatibilité volontaire** :
- suppression ou changement incompatible d'un endpoint REST, d'un outil MCP ou d'une option YAML ;
- changement cassant de schéma SQLite nécessitant une migration dédiée ;
- changement incompatible du modèle d'authentification ou de sécurité.

### 2.4 Pré-releases (`vX.Y.Z-rc.N`)
- Réservées aux validations anticipées de changements majeurs ou d'architecture (ex. `v2.0.0-rc.1`).
- Jamais marquées *Latest* sur GitHub Releases et **ignorées par défaut** par le vérificateur de mise à jour de l'interface Web (`GET /v1/system/update-check`).

---

## 3. Verrouillage *Lockstep* des artefacts (vérifié par CI)

Pour éliminer toute ambiguïté côté exploitation, tous les artefacts d'une même release partagent **exactement la même version `X.Y.Z`** :

| Artefact | Fichier source | Contrainte vérifiée |
|---|---|---|
| Moteur `trimtab` | `Cargo.toml` | `version = "X.Y.Z"` |
| Compagnon `trimtab-sync` | `crates/trimtab-sync/Cargo.toml` | `version = "X.Y.Z"` |
| Chart Helm OCI | `deploy/helm/trimtab/Chart.yaml` | `version: X.Y.Z` **et** `appVersion: "vX.Y.Z"` |
| Compose & Ansible | `deploy/compose/*`, `deploy/ansible/*` | `trimtab:vX.Y.Z` / `trimtab_version: "vX.Y.Z"` |
| Documentation | `README.md`, `CHANGELOG.md`, `SECURITY.md` | badge `version-vX.Y.Z`, entrée `## [X.Y.Z]`, série `` `X.Y.x` `` |

Ce verrouillage est appliqué automatiquement par `tests/docs_consistency.rs` à chaque `cargo test` et par la CI GitHub Actions.

---

## 4. Protocole de livraison rapide (aligné Trimtab)

1. **Branche dédiée** depuis `main` (`fix/vX.Y.Z-...` ou `feat/vX.Y.0-...`) gouvernée par une tâche Trimtab.
2. **Contrôles locaux complets** : `node --check`, `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (incluant `tests/docs_consistency.rs`).
3. **Pull Request → CI 100 % verte** (Rust + Windows `trimtab-sync` + `cargo audit` + Docker runtime/OpenPencil + déploiements from scratch Compose/Helm/Ansible).
4. **Fusion squash sur `main` → Tag annoté `vX.Y.Z`** → le workflow `.github/workflows/release.yml` publie atomiquement l'image GHCR, le chart Helm OCI versionné `X.Y.Z`, et la GitHub Release immuable avec les binaires `trimtab-sync` + `.sha256`.
5. **Notification automatique des utilisateurs** : dès la GitHub Release publiée (non draft, non pre-release), toutes les instances Trimtab connectées (hors `TRIMTAB_DISABLE_UPDATE_CHECK=1`) affichent la pastille de mise à jour dans leur interface Web.

---

## 5. Support sécurité

Conformément à [`SECURITY.md`](../../SECURITY.md), les correctifs de sécurité sont livrés sur la **dernière série mineure publiée (`1.Y.x`)** sous forme de hotfix `v1.Y.(Z+1)` prioritaire, sans attendre les chantiers fonctionnels en cours de la mineure suivante.
