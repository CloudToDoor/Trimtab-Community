# RFC-0002 — `Trimtab Bridge` : contrôle de flotte Zero-Trust pour instances Trimtab standalone

- **Statut** : **Validée (D024, D025)** — **Lot M1 livré en `v1.15.0`** (`crates/trimtab-fleet-proto`, `src/fleet/`, `PolicyEnforcer`) ; Lot M2 prêt dans un dépôt dédié (`trimtab-bridge`).
- **Auteur** : Équipe Trimtab / CloudToDoor
- **Date** : 2026-12-15
- **Cible** : déploiements entreprise / ESN / flottes de postes consultants exécutant Trimtab en mode standalone.

---

## 1. Contexte & besoin

Les organisations déployant Trimtab sur une flotte d'ordinateurs individuels (ex. postes de consultants, développeurs nomades en environnement client) souhaitent conserver les bénéfices du **Trimtab local / standalone** (latence nulle, travail hors ligne, souveraineté du code sur le poste) tout en disposant d'un **plan de contrôle centralisé** capable de :

1. **« harponner » (enrôler)** de manière authentifiée et révocable les instances standalone de la flotte ;
2. **autoriser ou restreindre finement la surface API/MCP** (ex. couper `exec_run`, `design_call_raw`, `backup/export` ou les webhooks sur certains profils) ;
3. **imposer des règles de gouvernance, un protocole minimal et des chemins de travail** (`workspace_roots`, `vault_root`, profils obligatoires) sans contournement local possible ;
4. **livrer et renouveler les licences commerciales signées** (`LicenseVerification::Signed`, déjà préparée dans `src/licensing/mod.rs`) ;
5. **superviser l'état de conformité de la flotte** (version installée, empreinte de politique active, dérive de sécurité) et **révoquer un poste à distance** en cas de perte, compromission ou fin de mission.

### Propositions de nommage pour le service
Alignées sur l'univers maritime/aéronautique de *Trimtab* (la gouverne compensatrice) :
- **`Trimtab Bridge`** *(recommandé)* — la passerelle de commandement qui oriente la flotte ; sobre, international, zéro collision.
- **`Trimtab Fleet`** *(alternative B2B directe)* — explicite pour les équipes DSI / Ops / Sécurité.
- **`Trimtab Harbor`** — port d'attache *pull-only* (légère collision avec CNCF Harbor).
- **`Trimtab Beacon`** — phare de conformité et de politique.
- **`Trimtab Admiral`** — autorité centrale de flotte.

---

## 2. Principes de sécurité non négociables

1. **100 % Pull / Outbound depuis les postes** : aucun port entrant n'est ouvert sur l'ordinateur du consultant. L'instance standalone initie uniquement des connexions HTTPS (TLS 1.3) sortantes vers le Control Plane, traversant NAT, VPN et réseaux clients sans règle pare-feu entrante.
2. **Zéro exfiltration de code ni de secrets** : le Control Plane ne reçoit jamais de code source, ni de noms de symboles, ni de notes Obsidian, ni de secrets `*_FILE`. Les échanges se limitent à l'identité d'instance, la version, l'empreinte SHA-256 de la politique active et des métriques agrégées de conformité.
3. **Enrôlement cryptographique à usage unique (Ed25519)** :
   - Un administrateur émet un jeton d'enrôlement éphémère (TTL 15 min, usage unique, scopé à un groupe/profil de flotte).
   - Le poste exécute `trimtab enroll --control-plane https://bridge.example.com --token <one-time>` (ou via l'assistant UI de `trimtab-sync`).
   - L'instance génère localement une paire de clés **Ed25519** (clé privée stockée en `0600` / DPAPI Windows / Keychain macOS, jamais transmise) et reçoit une identité signée + son premier *Policy Bundle*.
4. **Policy Bundle signé Ed25519 & opposable hors ligne** :
   - Signé par la clé de politique du Control Plane (clé publique épinglée à l'enrôlement avec support de rotation par `kid`).
   - Chaque bundle embarque un `issued_at`, un `expires_at` (grâce hors ligne configurable, ex. 7 jours) et un numéro de séquence monotone `policy_revision` (anti-rejeu / anti-rollback).
   - En cas d'expiration sans renouvellement ou de révocation explicite, l'instance bascule en mode *fail-closed* (lecture seule ou verrouillage contrôlé selon la politique d'organisation).
5. **Hiérarchie *Policy-Wins*** : les contraintes du *Policy Bundle* priment systématiquement sur les fichiers YAML locaux (`pack.yaml`, `protocols.yaml`, `rules.yaml`, `exec.yaml`, `design.yaml`) et sur les variables d'environnement locales.

---

## 3. Schéma d'architecture

```mermaid
flowchart LR
    subgraph Poste["Poste consultant (0 port entrant)"]
        T["Trimtab standalone\nPolicyEnforcer + Ed25519 keypair\nCache Policy Bundle signé"]
        S["trimtab-sync\nAssistant d'enrôlement & statut flotte"]
    end

    subgraph Bridge["Trimtab Bridge / Fleet Control Plane (TLS 1.3)"]
        API["API Fleet\n/v1/fleet/enroll\n/v1/fleet/policy\n/v1/fleet/heartbeat\n/v1/fleet/events"]
        SIGN["Signeur Ed25519\nPolicy Bundles + Licences"]
        DB[("SQLite / PostgreSQL\nInstances, groupes, politiques, audit")]
        UI["Console Flotte Apple HIG\nInventaire, politiques, révocation"]
    end

    T -- "1. Enrôlement 1-shot + clé publique Ed25519" --> API
    API -- "2. Identité d'instance + Policy Bundle signé" --> T
    T -- "3. Heartbeat minimal + pull / SSE sortant" --> API
    SIGN --> API
    UI --> API
    API --> DB
    S -. "Statut & enrôlement local" .-> T
```

---

## 4. Contrat du *Policy Bundle* signé (aperçu v1)

```json
{
  "schema_version": 1,
  "fleet_id": "cloudtodoor-consultants",
  "instance_id": "inst_01J...",
  "policy_revision": 42,
  "issued_at": "2026-12-15T08:00:00Z",
  "expires_at": "2026-12-22T08:00:00Z",
  "offline_grace_mode": "read_only",
  "endpoints": {
    "allow_http_prefixes": ["/v1/projects/", "/v1/system/", "/mcp", "/healthz"],
    "deny_http_prefixes": ["/v1/admin/backup/export", "/v1/projects/*/exec"],
    "deny_mcp_tools": ["exec_run", "design_call_raw"]
  },
  "governance": {
    "mandatory_rules": [
      { "id": "CORP-SEC-01", "level": "must", "instruction": "Aucun secret dans Git ni dans les prompts." }
    ],
    "min_rigour_profile": "standard",
    "lock_human_gates": true
  },
  "filesystem": {
    "allowed_workspace_roots": ["C:/Work/Clients", "/home/consultant/clients"],
    "allowed_vault_roots": ["C:/Work/Vaults"],
    "forbid_local_file_git_urls": true
  },
  "security": {
    "min_trimtab_version": "1.14.0",
    "require_oidc": false,
    "forbid_local_policy_override": true
  },
  "license": {
    "edition": "commercial",
    "licensee": "Acme Consulting",
    "license_id": "LIC-2026-0042",
    "expires_at": "2027-12-31",
    "entitlements": ["*"]
  }
}
```

Le JSON canonique est enveloppé avec `{ "payload_b64": "...", "key_id": "k1", "signature_ed25519_b64": "..." }`.

---

## 5. Découpage en lots d'implémentation

| Lot | Périmètre | Livrables clés |
|---|---|---|
| **Lot M1 — Protocole & `PolicyEnforcer` (livré `v1.15.0`)** | Workspace `crates/trimtab-fleet-proto` + `src/fleet/` dans `trimtab` | Types signés Ed25519, middleware HTTP/MCP `PolicyEnforcer` (`endpoints.allow/deny`, `deny_mcp_tools`), règles obligatoires + `min_rigour_profile` + confinement `allowed_*_roots`, `SignedBundleLicenseProvider` (`LicenseVerification::Signed`), `GET /v1/system/fleet`, CLI `trimtab enroll` & `trimtab fleet {status,keygen,sign-bundle,verify-bundle}`. |
| **Lot M2 — Serveur `Trimtab Bridge` (dépôt dédié, D025)** | Dépôt séparé consommant `trimtab-fleet-proto` | Serveur Rust léger (Axum + SQLite/Postgres), émission de jetons d'enrôlement 1-shot, groupes & éditeur de politiques, signature Ed25519 + rotation de clés, révocation instantanée, console Web Apple HIG (0 CDN), image Docker & chart Helm dédiés. |
| **Lot M3 — Expérience poste & flotte** | `crates/trimtab-sync` + observabilité | Assistant d'enrôlement 1-clic dans `trimtab-sync`, badge de conformité dans la barre d'état, métriques Prometheus flotte (`trimtab_fleet_instances_total`, `trimtab_fleet_policy_drift_total`), alertes de version obsolète (couplées à `GET /v1/system/update-check`). |

---

## 6. Arbitrages validés (D024, D025)

1. **Nom officiel (D024)** : **`Trimtab Bridge`**.
2. **Mode d'expiration du bail hors ligne (D025, `1=A`)** : **`read_only`** par défaut (`OfflineGraceMode::ReadOnly`), avec support de **`locked`** lorsque la politique signée de l'organisation l'impose.
3. **Hébergement du serveur Control Plane (D025, `2=B`)** : **dépôt GitHub dédié** pour le serveur `Trimtab Bridge` (Lot M2), consommant le crate autonome `crates/trimtab-fleet-proto` (zéro dépendance interne à `trimtab`).
