# Changelog — Trimtab

Toutes les évolutions notables du moteur **Trimtab** sont consignées ici.

## [1.20.2] — 2027-01-02

### Corrigé — Résolution d'arêtes AST O(N) hors verrou SQLite (`trimtab-R-0006` / [#30](https://github.com/CloudToDoor/Trimtab-Community/issues/30))
- **Goulot SQLite `O(N^2)` dans `resolve_internal_edge_targets_batched` (`src/codegraph/store.rs`)** :
  - Remplacement de la sous-requête corrélée SQLite à 4 tables avec prédicats `LIKE '%...%'` (étape 3 `confidence = 'imported'`) exécutée deux fois par arête sous verrou SQLite — qui pouvait saturer un cœur CPU et geler `/healthz` pendant 25+ min sur un dépôt Rust de 140+ fichiers — par un index en mémoire Rust (`EdgeResolutionIndex`, complexité linéaire `O(S + I + E)`).
  - La construction des tables de correspondance (`qualified_name`, `(file_id, name)`, `name`, `imports_by_file`) et le calcul des 5 paliers (`exact`, `same_file`, `imported`, `unique_name`, `ambiguous`) s'exécutent entièrement **hors verrou SQLite**, suivis de courtes transactions d'écriture par lots (`EDGE_RESOLVE_BATCH`) maintenant `/healthz` sous `< 1 ms`.
- **Test de charge & non-régression (`tests/lot27_v1_20_graph_precision_mcp_timeline.rs`)** :
  - Nouveau test `edge_resolution_scales_linearly_on_150_rust_files_regression_r0006` indexant 150 fichiers Rust avec imports croisés et homonymes (`new`, `run`) en quelques centaines de millisecondes.

## [1.20.1] — 2027-01-02

### Ajouté — Clôture & archivage administrateur des rapports `R-XXXX` + OpenPencil `read_only` (Dogfooding)
- **Migration `0011_v1_20_1_report_resolution.sql` (`src/storage/mod.rs`, `src/storage/backup.rs`)** :
  - Extension du domaine `trimtab_reports.status` avec `resolved` et `archived` ;
  - Colonnes de traçabilité `resolved_by`, `resolved_at` et `resolution_note` (incluses dans l'export/restauration JSON avec rétrocompatibilité ascendante `#[serde(default)]`).
- **Moteur, API HTTP & MCP (`src/reporting/mod.rs`, `src/api/system_handlers.rs`, `src/api/openapi.rs`, `src/mcp/mod.rs` → 53 outils MCP)** :
  - Nouvelle route `POST /v1/system/reports/{report_id}/resolve` (`status: "resolved" | "archived"`, `note` optionnelle purgée des secrets et détails privés) ;
  - Nouvel outil MCP **`resolve_trimtab_report`** (`readOnlyHint: false`, `idempotentHint: true`) ;
  - Contrôle d'autorité strict réservé aux administrateurs de l'instance (`403 Forbidden` pour tout agent non-admin ou `viewer` OIDC) ;
  - Un rapport `resolved`/`archived` est retiré des compteurs « À publier », n'expose plus d'instructions de publication et libère la déduplication pour un éventuel retour ultérieur du bug.
- **Interface Web 0-CDN (`src/ui/experience.js`, `src/ui/index.html`)** :
  - Badges `Résolu` et `Archivé`, bandeau de traçabilité et bloc **Clôture administrateur** dans la modale de détail d'un rapport (*Licence & confiance*).
- **Pack `packs/trimtab/` (`packs/trimtab/design.yaml`, `packs/trimtab/pack.yaml`)** :
  - Activation du studio OpenPencil en mode **lecture seule strict** (`read_only: true`, repli `headless_stdio` sur `/design/trimtab`, 0 Mo RAM au repos).
- **Tests (`tests/lot17_v1_8_1_licence_reports.rs`, `tests/docs_consistency.rs`)** :
  - Non-régression complète HTTP, MCP, contrôle d'accès admin/agent/`viewer`, déduplication post-résolution et round-trip sauvegarde/restauration.

## [1.20.0] — 2027-01-02

### Ajouté — Précision AST 5 paliers, ponts inter-dépôts persistés, 4 outils MCP & banc d'évals (D029 Lot 3)
- **Migration `0010_v1_20_graph_precision_and_timeline.sql` (`src/storage/mod.rs`, `src/storage/backup.rs`)** :
  - Colonne `code_edges.confidence` (`exact | same_file | imported | unique_name | ambiguous`) avec index dédié ;
  - Table `code_cross_edges` persistant les ponts inter-dépôts détectés (`crate_dep`, `npm_dep`, `http_route`, `shared_symbol`) ;
  - Table `task_symbol_links` reliant explicitement les tâches Trimtab aux symboles AST (`code_symbols`) pour la traçabilité temporelle.
- **Résolution d'arêtes AST à 5 paliers (`src/codegraph/store.rs`, `src/codegraph/bridges.rs`)** :
  - Priorisation stricte `exact` → `same_file` → `imported` → `unique_name` → `ambiguous` (`dst_symbol_id = NULL`) ;
  - Exclusion des arêtes `ambiguous` des correspondances aveugles par nom simple dans `callers` et `blast_radius`, supprimant les faux positifs sur les noms génériques (`new`, `init`, `run`, `parse`) ;
  - Traversée transparente des ponts persistés `code_cross_edges` dans `callers`, `graph_impact` et `graph_blast_radius`.
- **Frise de connaissance temporelle (`src/codegraph/memory.rs`)** :
  - `build_knowledge_timeline` reconstruit chronologiquement l'historique décisionnel d'un sujet (`KnowledgeTimeline` de `trimtab-retrieval` : notes Vault actives et `superseded`, tâches, preuves, symboles liés) avec citations canoniques (`EvidenceCitation`), `current_authority_summary` et empreinte déterministe `bundle_sha256`.
- **4 nouveaux outils MCP lecture seule (`src/mcp/mod.rs` → 52 outils MCP) & routes HTTP (`src/api/`)** :
  - Outils MCP `readOnlyHint: true` compatibles OIDC `viewer` : `graph_blast_radius`, `graph_semantic_drift`, `graph_bridges` et `knowledge_timeline` ;
  - Routes HTTP OpenAPI 3.1 : `GET /v1/projects/{id}/graph/bridges`, `GET /v1/projects/{id}/knowledge/timeline` et `POST /v1/projects/{id}/tasks/{task_id}/symbol-links` (refusé `403` pour `viewer`).
- **Tests & banc d'évaluation retrieval (`tests/lot27_v1_20_graph_precision_mcp_timeline.rs`, `tests/retrieval_eval_bench.rs`)** :
  - Validation complète des 5 paliers de confiance AST, des ponts persistés multi-dépôts, des 4 outils MCP (`agent` et `viewer`) et de la timeline canonique ;
  - Banc d'évaluation déterministe CI mesurant `Recall@5`, `MRR` et taux de fuite `superseded` (0,0 %), complété par un test hybride optionnel contre LM Studio local.

## [1.19.0] — 2027-01-02

### Ajouté — Hybrid Search FTS5/BM25 + RRF, ingestion Vault sans perte & filtres Niveau 6 (D029 Lot 2)
- **Socle partagé `trimtab-retrieval` (`CloudToDoor/Trimtab-Library v0.3.0`)** : intégration dans `Cargo.toml` du crate partagé `Apache-2.0 OR MIT` sans duplication avec `Trimtab-Enterprise`.
- **Ingestion Vault Obsidian sans perte (`src/codegraph/memory.rs`)** :
  - Correction de la troncature silencieuse à 1 200 caractères par section Markdown dans `split_markdown_sections` : découpage en sous-chunks glissants avec chevauchement (180 chars), respect des blocs de code clôturés, conservation exacte de `start_line..=end_line`, `section_path` et du frontmatter YAML (`type`, `status`, `updated`, `superseded_by`) dans Qdrant et `VaultHit`.
- **Index SQLite FTS5/BM25 (`migrations/0009_v1_19_hybrid_fts5.sql`, `src/codegraph/store.rs`, `src/codegraph/memory.rs`)** :
  - Tables `vault_chunks` + `vault_chunks_fts` (triggers SQLite synchronisés, `unicode61 remove_diacritics 2 tokenchars '-_'` préservant les codes exacts `P-017`, `D027`, `TRIMTAB_*`) et `code_symbols_fts` (avec backfill idempotent et trigger de purge `ON DELETE CASCADE`).
  - Recherche lexicale BM25 opérationnelle sur le vault même lorsque `docs_embeddings` est `off`.
- **Vraie fusion hybride parallèle RRF + pondération d'autorité** :
  - `hybrid_search_filtered`, `semantic_code_search` et `enrich_task_context_with` fusionnent désormais en parallèle **SQLite FTS5/BM25** et **Qdrant cosinus** via *Reciprocal Rank Fusion* (`RRF`), avec priorisation des décisions actives (`04-Decisions/` > `07-Sujets/`) et exclusion par défaut des notes `superseded`/`archived`.
- **Filtres structurés Niveau 6 sur `memory_search` (MCP & HTTP)** :
  - Nouveaux paramètres optionnels rétrocompatibles : `repo_id`, `vault_id`, `vault_role`, `language`, `path_prefix`, `doc_type` et `include_superseded` (`false` par défaut).
- **Tests de non-régression** : nouvelle suite `tests/lot26_v1_19_hybrid_fts5_rrf.rs` (section > 4 500 chars sans troncature, scénario `P-017` vs `P-071` face à un Qdrant biaisé, autorité/`superseded_by`, FTS5 hors ligne, filtres MCP & HTTP).

## [1.18.1] — 2026-12-21

### Sécurité & Corrigé
- **Durcissement OIDC *fail-closed* & support Machine User Zitadel (`src/security/oidc.rs`, `src/api/auth.rs`)** :
  - Suppression du repli implicite sur `ActorRole::Agent` lorsqu'un jeton OIDC valide ne contient aucun rôle reconnu : Trimtab applique désormais un refus strict *fail-closed* (`HTTP 403 Forbidden`, code `oidc_role_required`).
  - Prise en charge des claims de rôles qualifiés Zitadel (`urn:zitadel:iam:org:project:<audience>:roles` et `urn:zitadel:iam:org:projects:roles`) et résolution de secours via `userinfo_endpoint` (cache borné EROM à TTL court de 30 s, sans jamais élever un rôle déjà présent dans le JWT) pour les comptes Machine User (`client_credentials`), avec précédence `human > agent > viewer`.
- **Flux temps réel SSE OIDC dans l'interface Web (`src/ui/app.js`)** :
  - Correction de l'appel inversé `api("POST", "/v1/projects/.../events/ticket")` dans `connectLiveEvents()` vers la signature réelle `api(path, { method: "POST" })`, supprimant les requêtes erronées `GET /POST` en boucle lors de la demande de ticket SSE en mode OIDC.
  - Unification du timer de reconnexion sur `state.sseReconnectTimer` (suppression de `state.sseRetryTimer`) avec annulation systématique (`clearTimeout`) avant toute replanification, empêchant l'empilement de boucles de reconnexion SSE.
  - Ajout d'un test anti-régression automatisé dans `tests/lot13_v1_4_1_realtime_backup.rs` couvrant tous les fichiers JS de l'UI (`src/ui/` et `crates/trimtab-sync/src/ui/`).

## [1.18.0] — 2026-12-21

### Ajouté — Rôle OIDC `viewer` lecture seule strict (D027 / D443)
- **Sécurité & OIDC (`src/security/mod.rs`, `src/security/oidc.rs`, `src/cli/mod.rs`)** :
  - Nouveau rôle `ActorRole::Viewer` configurable via `TRIMTAB_OIDC_VIEWER_ROLE` / `--oidc-viewer-role` (défaut `"viewer"`, rétrocompatible si absent).
  - Principe de moindre privilège à l'extraction des claims OIDC : si le jeton porte le rôle `viewer`, il prévaut sur `human` et `agent`.
- **Défense en profondeur HTTP, moteur & MCP (`src/api/mod.rs`, `src/api/auth.rs`, `src/domain/`, `src/mcp/mod.rs`)** :
  - Middleware HTTP `viewer_read_only_middleware` bloquant en `403 Forbidden` toute requête mutante (`POST`/`PUT`/`PATCH`/`DELETE`) sur `/v1/*` et `/api/*` pour le rôle `viewer`, tout en autorisant les endpoints de lecture purs (`GET`/`HEAD`/`OPTIONS` et `POST` lecture seule : `/events/ticket`, `/vectors/beacon`, `/design/{inspect,screenshot,lint,export-code}`).
  - Garde-fou domaine `ensure_can_write` sur l'ensemble des mutations tâches, preuves, attentes, Inbox et interruptions, et refus systématique des endpoints `/v1/admin/*` et `/v1/system/flags/*`.
  - Filtrage MCP strict : pour `viewer`, `tools/list` n'expose que les outils annotés `readOnlyHint: true` et `tools/call` rejette tout outil non lecture seule ; `initialize` annonce le mode lecture seule.
- **Interface Web (`src/ui/app.js`, `src/ui/index.html`)** :
  - Affichage du badge `lecture seule` (`body.role-viewer`), prise en charge de `viewer_role_value` dans `/auth/config` et option `viewer` dans le sélecteur de rôle local.

### Retiré — Assainissement Open Source & étanchéité `Trimtab-Community` (D026 / D446)
- Retrait complet du code propriétaire **Trimtab Bridge / Enterprise** du dépôt public `CloudToDoor/Trimtab-Community` (`crates/trimtab-fleet-proto/`, `src/fleet/`, `src/cli/fleet.rs`, endpoint `/v1/system/fleet`, onglet et routes `/api/fleet*` dans `trimtab-sync`, `docs/rfc/RFC-0002-fleet-control-plane.md`, migration `0009_v1_15_fleet_bridge.sql` et `tests/lot24_v1_15_0_bridge_policy_enforcer.rs`).
- **Rétrocompatibilité base SQLite** : les bases existantes ayant déjà appliqué `0009_v1_15_fleet_bridge` continuent de s'ouvrir sans erreur ni perte de données.
- Purge des noms de projets internes et chemins personnels résiduels dans les fixtures de tests et placeholders UI (D001).

### Corrigé
- **Scoping OIDC `sub:` sur `claim_task` (`src/mcp/mod.rs`, `src/api/handlers.rs`)** : aligne `claim_task` sur le même identifiant de session scopé par sujet OIDC (`{sub}:{session_id}`) que `record_evidence`, `open_wait` et `transition_task`, supprimant les faux conflits de propriété de session en mode OIDC.
- **Tolérance de dérive d'horloge OIDC dans `trimtab-sync` (`crates/trimtab-sync/src/oidc.rs`)** : antidate `iat` de 30 secondes dans l'assertion JWT-bearer RS256 afin d'éviter les rejets `HTTP 400 invalid_grant / invalid assertion` de Zitadel lorsque l'horloge du poste est légèrement en avance.

## [1.17.0] — 2026-12-15

### Ajouté & Corrigé — Réalignement `CloudToDoor/Trimtab-Community` & Hotfix terrain `trimtab-sync` (Lot A)
- **Compagnon poste `trimtab-sync` (`crates/trimtab-sync/`)** :
  - **Authentification OIDC Zitadel JWT Profile automatique (`src/oidc.rs`)** : prise en charge native du profil JSON Service Account / Application (`urn:ietf:params:oauth:grant-type:jwt-bearer`, signature RS256 100 % Rust pur via `jsonwebtoken` `rust_crypto`, zéro secret dans `config.yaml`, résolution `<VAR>_FILE` prioritaire D010), découverte automatique via `/auth/config` et `.well-known/openid-configuration`, cache mémoire avec marge avant expiration et renouvellement automatique transparent sur `HTTP 401`.
  - **Démarrage automatique Windows sans UAC (`src/windows.rs`)** : migration de `schtasks.exe /Create /SC ONLOGON` vers la clé registre utilisateur `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\TrimtabSyncCompanion` via `reg.exe` (zéro UAC, détection et nettoyage des anciennes tâches planifiées).
  - **Zéro fenêtre console / zéro flash PowerShell Windows (`src/main.rs`, `src/windows.rs`, `src/git.rs`, `src/tray.rs`, `src/fleet.rs`)** : `#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]` tout en préservant les sous-commandes CLI, et `CREATE_NO_WINDOW` (`0x08000000`) sur l'ensemble des sous-processus Windows (`git`, `powershell.exe`, `schtasks.exe`, `reg.exe`, `trimtab`).
  - **Encodage UTF-8 / OEM CP850 Windows & diagnostics « Bridge & Flotte » (`src/windows.rs`, `src/fleet.rs`, `src/ui/`)** : décodage UTF-8 prioritaire + repli OEM CP850 des sorties Windows (fin des `Accs refus`), et messages explicites dans « Bridge & Flotte » lorsque un serveur `< v1.15.0` répond `HTTP 404` sur `/v1/system/fleet` ou en cas de `HTTP 401`.
- **Réalignement organisation `CloudToDoor/Trimtab-Community`** :
  - Mise à jour cohérente des dépôts, workflows de release (`ghcr.io/cloudtodoor/trimtab-community:v1.17.0` et chart Helm OCI `oci://ghcr.io/cloudtodoor/charts/trimtab`), manifests `deploy/{compose,ansible,helm}`, `packs/trimtab/repos.yaml`, `REPORT_REPOSITORY`, `update-check` et documentation publique (`README.md`, `SECURITY.md`, `NOTICE`, `COMMERCIAL-LICENSE.md`, `RFC-0001`).

## [1.16.0] — 2026-12-15

### Ajouté — Trimtab Bridge Lot M3 (`trimtab-sync` & alertes proactives de conformité, RFC-0002)
- **Supervision Trimtab Bridge & licences signées dans `trimtab-sync` (`crates/trimtab-sync/src/fleet.rs`, `engine.rs`, `web.rs`)** :
  - Inspection périodique non bloquante (toutes les 60 s + rafraîchissement à la demande) de `/v1/system/fleet`, `/v1/system/licence` et `/v1/system/update-check` sur chaque serveur Trimtab configuré (avec résolution prioritaire `*_FILE` D010, zéro secret persisté).
  - Nouvelles routes locales protégées par le garde-fou Host/Origin/Fetch-Metadata/CSRF 256 bits : `GET /api/fleet`, `POST /api/fleet/refresh` et `POST /api/fleet/enroll`, plus remontée de `fleet_alerts_count`, `fleet_alert_level` et `fleet_alert_summary` dans `/healthz`.
- **Assistant graphique d'enrôlement 1-clic & onglet « Bridge & Flotte » (`crates/trimtab-sync/src/ui/`)** :
  - Vue Apple HIG 0-CDN listant la conformité Bridge (`Conforme`, `Lecture seule`, `Verrouillé`, `Révoqué`, `Mise à jour requise`), la révision de politique, l'expiration imminente du bail (`< 48 h`), la licence commerciale signée Ed25519 (`LicenseVerification::Signed`) et les mises à jour Trimtab disponibles.
  - Enrôlement 1-clic d'une instance locale exécutant `trimtab enroll` avec passage exclusif du jeton 1-shot par variable d'environnement enfant `TRIMTAB_ENROLL_TOKEN` (jamais sur la ligne de commande, jamais dans `config.yaml`, binaire restreint à `trimtab`/`trimtab.exe`, HTTPS obligatoire hors loopback dev), ou génération/copie de la commande CLI pour un serveur distant ou conteneur Docker.
- **Alertes System Tray Windows enrichies (`crates/trimtab-sync/src/tray.rs`)** :
  - Icône ambre (`#F59E0B`) en cas d'avertissement flotte (`grace_read_only`, `version_outdated`, bail `< 48 h`, licence expirée ou MAJ disponible) et rouge (`#EF4444`) en cas d'alerte critique (`revoked`, `locked`), avec info-bulle bornée à 63 caractères.
- **Serveur `trimtab` (`src/fleet/mod.rs`, `src/ui/experience.js`)** :
  - `GET /v1/system/fleet` expose désormais `lease_remaining_secs` et `expiring_soon` (`true` sous 48 h avant expiration), relayés par un bandeau proactif dans « Licence & confiance ».
- **Tests E2E** : couverture complète dans `crates/trimtab-sync/tests/sync_integration.rs` (supervision Bridge mockée `warning` → `critical`, `/healthz`, `POST /api/fleet/enroll` `dry_run` + rejets sécurité) et `tests/lot24_v1_15_0_bridge_policy_enforcer.rs` (`lease_remaining_secs` & `expiring_soon`).

## [1.15.0] — 2026-12-15

### Ajouté — Trimtab Bridge (RFC-0002, D024, D025 — Lot M1)
- **Contrat cryptographique et filaire indépendant (`crates/trimtab-fleet-proto`, zéro nouvelle dépendance externe)** :
  - Primitives Ed25519 (`ed25519-dalek` 3.0.0 en Rust pur, `#![forbid(unsafe_code)]`) avec séparation de domaine stricte (`DOMAIN_POLICY_BUNDLE`, `DOMAIN_HTTP_REQUEST`), vérification `verify_strict`, trousseau multi-clés `TrustedKeyRing` (rotation par `key_id`) et enveloppe signée `SignedEnvelope<T>` (vérification avant désérialisation JSON).
  - Schéma typé `PolicyBundleV1` (`endpoints`, `governance`, `filesystem`, `security`, `license`, `offline_grace_mode: read_only | locked`, `policy_revision` monotone anti-rollback) et types filaires (`EnrollmentRequest`, `EnrollmentResponse`, `HeartbeatRequest` sans code ni secret, `PolicyPullResponse`).
- **Moteur flotte embarqué & `PolicyEnforcer` *policy-wins* (`src/fleet/`, migration `0009_v1_15_fleet_bridge.sql`)** :
  - **Double mode d'activation** : fichier *Policy Bundle* signé Ed25519 statique pour déploiements MDM/Intune/Docker (`TRIMTAB_POLICY_BUNDLE_FILE` + `TRIMTAB_BRIDGE_PUBKEY_FILE`, démarrage *fail-closed* si invalide) **et** enrôlement pull-only TLS 1.3 auprès d'un serveur **Trimtab Bridge** (paire Ed25519 locale en `0600`, re-vérification à chaque redémarrage, worker de synchronisation périodique).
  - **Application non contournable** : middleware HTTP Axum (`deny_http_prefixes` / `allow_http_prefixes` / `forbid_local_pack_edits`), filtrage MCP sur `tools/list` **et** `tools/call` (`deny_mcp_tools` / `allow_mcp_tools`), injection en tête des `mandatory_rules` dans `get_task_context` et `initialize.instructions`, contrôle `min_rigour_profile` sur `create_task`, confinement `allowed_*_roots`, et bascule *fail-closed* à expiration du bail hors ligne (`read_only` par défaut selon D025, `locked` ou `revoked` instantané).
  - **Licence commerciale signée Ed25519 (`src/licensing/mod.rs`)** : `SignedBundleLicenseProvider` produisant `LicenseVerification::Signed` directement depuis le *Policy Bundle*.
- **CLI, API & Interface Web (`src/cli/fleet.rs`, `src/api/system_handlers.rs`, `src/ui/experience.js`)** :
  - Commandes `trimtab enroll --bridge <url> --token <one-time>` et `trimtab fleet {status|keygen|sign-bundle|verify-bundle}`.
  - Endpoint authentifié `GET /v1/system/fleet` (documenté dans `/openapi.json`) et encart de conformité **Trimtab Bridge** dans « Licence & confiance » (invisible sur une instance autonome).
- **Tests & cohérence** : nouvelle suite anti-bypass `tests/lot24_v1_15_0_bridge_policy_enforcer.rs` (MDM statique, altération, clé inconnue, rollback, expiration `read_only`/`locked`, révocation, enrôlement + heartbeat signé sur mock Bridge) et verrouillage lockstep de `crates/trimtab-fleet-proto/Cargo.toml` dans `tests/docs_consistency.rs`.

## [1.14.0] — 2026-12-15

### Ajouté
- **Notification de mise à jour dans l'interface Web (`src/api/update_check.rs`, `src/ui/`)** :
  - Nouvel endpoint authentifié `GET /v1/system/update-check` interrogeant l'API publique GitHub Releases avec cache serveur 6 h (repli négatif 15 min hors ligne), désactivable explicitement par `TRIMTAB_DISABLE_UPDATE_CHECK=1` pour les environnements *air-gapped*, filtrage strict des pré-releases/brouillons, redirections désactivées, corps borné à 128 Kio et assainissement strict de `release_url`.
  - Pastille discrète `#updatePill` dans la barre supérieure et fenêtre `<dialog id="updateDialog">` présentant version installée vs nouvelle version, lien direct GitHub Release, commandes Docker Compose / Helm à copier et masquage par version (toujours consultable dans « Licence & confiance »).
- **RFCs d'architecture et de gouvernance (`docs/rfc/`)** :
  - [`RFC-0001-semver-et-releases.md`](docs/rfc/RFC-0001-semver-et-releases.md) : politique SemVer 2.0.0 adaptée aux itérations rapides, alignement en lockstep de tous les artefacts publiés (`trimtab`, `trimtab-sync`, image Docker, chart Helm `Chart.yaml`), fenêtre de dépréciation et garde-fous automatisés (`tests/docs_consistency.rs`).
  - [`RFC-0002-fleet-control-plane.md`](docs/rfc/RFC-0002-fleet-control-plane.md) : architecture préparatoire du futur plan de contrôle de flotte d'instances Trimtab standalone (enrôlement Zero-Trust, profils de politiques signés, confinement des chemins de travail et filtrage des endpoints/outils).
- **Hygiène sécurité au démarrage (`src/cli/mod.rs`)** : avertissement explicite (`tracing::warn!`) lorsque `trimtab serve` écoute sur une interface non-loopback sans OIDC activé.

### Chaîne d'approvisionnement, dépendances & CI
- **Zéro alerte RustSec (fin de `RUSTSEC-2024-0449`)** : remplacement complet de `serde_yaml_ng` (`unsafe-libyaml`) par `serde-saphyr` 3.1.0 (100 % Rust sûr, `#![forbid(unsafe_code)]`) dans tout le workspace (`trimtab` et `trimtab-sync`) et vidage de `ignore = []` dans `.cargo/audit.toml`.
- **Déduplication cryptographique** : montée de `hmac` (`0.12 → 0.13`) et `sha2` (`0.10 → 0.11`), éliminant les doublons de crates cryptographiques dans `Cargo.lock`.
- **Images & composants embarqués** :
  - **OpenPencil `v0.9.3`** embarqué dans le `Dockerfile` (empreintes SHA-256 vérifiées au build, `NOTICE` et `README.md` alignés).
  - **Qdrant `v1.20.3-unprivileged`** épinglé par digest SHA-256 sur `compose.yaml`, `deploy/compose/compose.yaml`, `deploy/ansible/` et `deploy/helm/trimtab/`.
  - **Caddy `2.11.9-alpine`** épinglé par digest SHA-256 dans le rôle Ansible.
  - **Chart Helm `version: 1.14.0`** aligné en lockstep avec `appVersion: "v1.14.0"` et verrouillé dans `tests/docs_consistency.rs` (avec `crates/trimtab-sync/Cargo.toml`).
- **GitHub Actions (Node 24 & veille hebdomadaire)** : migration des 5 actions CI/Release (`actions/checkout` v7.0.1, `docker/setup-buildx-action` v4.4.1, `docker/build-push-action` v7.4.0, `actions/upload-artifact` v7.0.2, `actions/download-artifact` v8.0.2) vers leurs empreintes Node 24 natives, et ajout d'un déclencheur hebdomadaire (`cron: "0 4 * * 1"`) sur la CI pour `cargo audit`.
- **Documentation, packs & templates** : commandes `--workspace` alignées dans `README.md`, `CONTRIBUTING.md`, `.github/PULL_REQUEST_TEMPLATE.md` et `packs/trimtab/` ; ajout de la Recette J (`trimtab-sync`, Vault Git natif, notification MAJ) ; gabarits `templates/project-vault/` et règles `R-SEC-01` / `R-TRIMTAB-SEC` / `R-TRIMTAB-VAULT` étendues à tous les profils (`["*"]`).
- **Tests** : nouveau lot `tests/lot23_v1_14_0_updates_and_supply_chain.rs`.

## [1.13.2] — 2026-12-15

### Sécurité & Durcissement (ACL, RBAC & défenses en profondeur)
- **Gouvernance & portes humaines (`src/domain/engine.rs`)** : interdiction stricte pour un acteur non `human` de satisfaire une porte via `resolve_wait(satisfies_gate_id)` (D010) ; vérification de propriété de session (`check_owner`) étendue à `record_evidence` et `open_wait` (avec exemption `ActorRole::System` pour les ponts internes).
- **Unification RBAC `/v1/admin/*` & isolation secrets (`src/api/auth.rs`, `src/api/admin_handlers.rs`, `src/inference/lifecycle.rs`)** : unification des routes d'administration (packs, découverte d'inférence, sauvegardes/restaurations, préférences, bootstrap) sur `require_instance_admin` (`human` + `TRIMTAB_ADMIN_GROUP` en mode OIDC) ; masquage des chemins serveur internes sur `/v1/admin/overview` pour les non-administrateurs ; validation stricte de `base_url` (sans redirection) et restriction d'`api_key_env` aux couples `(base_url, api_key_env)` explicitement déclarés dans un pack chargé.
- **Durcissement Git, CodeGraph & Forge (`src/codegraph/store.rs`, `src/codegraph/reindex_jobs.rs`, `src/forge/transport.rs`, `src/forge/replicator.rs`, `src/forge/adapters.rs`)** : liaison stricte entre `clone_url` et `auth_token_env` (et blocage des surcharges ad hoc par `agent`), validation stricte de `ref_name` (`refs/heads/` ou `refs/tags/`), séparateurs `--` / `--end-of-options`, options `-c protocol.ext.allow=never -c core.symlinks=false -c core.fsmonitor=false`, webhooks Forge en mode *fail-closed* obligatoire (`webhook_secret_env` requis) et comparaison en temps constant par clé HMAC éphémère (`getrandom`).
- **Confinement Vaults, Design & Radar (`src/api/memory_handlers.rs`, `src/design/mod.rs`, `src/design/openpencil.rs`, `src/pack/design.rs`, `src/radar/mod.rs`)** : désactivation du champ `vault_dir` libre sur `POST /memory/index-vault` ; filtrage des clés de chemin dans `design_call_raw`, écrasement forcé de `filePath`, détection anti-symlink (y compris liens cassés) sur les écritures Design/Radar, et allowlist stricte des binaires OpenPencil dans `design.yaml` (opt-in `TRIMTAB_ALLOW_CUSTOM_DESIGN_BINARY=1`).
- **OIDC, sessions & flux SSE temps réel (`src/security/oidc.rs`, `src/domain/models.rs`, `src/api/events.rs`, `src/api/mod.rs`, `src/ui/app.js`)** : repli d'audience OIDC sur `client_id`, contrôle `doc.issuer` et filtres JWK `use == sig` / `alg`, désactivation des redirections, déverrouillage du `RwLock` JWKS hors I/O réseau ; verrouillage de `session_id` OIDC (scopé par `sub`, non surchargeable si `sid` vérifié) et contrôles d'identité sur `principal_id()` (`sub`) ; tickets SSE éphémères à usage unique (`POST /v1/projects/{project_id}/events/ticket`, TTL 30 s) remplaçant `?access_token=` dans l'URL, CSP durcie (`script-src 'self'; object-src 'none'; frame-ancestors 'none'`) et filtrage `safeHttpUrl()` sur les liens dynamiques de l'UI.
- **Exécution distante Zero Trust, MCP & Sauvegardes (`src/exec/`, `src/mcp/mod.rs`, `src/storage/backup.rs`, `src/api/handlers.rs`)** : lecture streaming bornée de `stdout`/`stderr` SSH, création atomique `0700`/`0600` des fichiers éphémères, `cd --`, ré-évaluation `denied_patterns` à l'approbation et détection renforcée de l'élévation de privilèges ; filtrage `project_id` sur MCP `graph_reindex_status`/`graph_reindex_cancel`, synchronisation `reject_wait`/`resolve_wait` + `MODULE_EXEC` ; exigence de checksum `payload_sha256` non vide et validation anti-traversal/symlink en restauration.
- **Tests** : nouveau lot d'intégration `tests/lot22_v1_13_2_security_hardening.rs` vérifiant l'ensemble des durcissements P0/P1.

## [1.13.1] — 2026-12-15

### Corrigé
- **Workflow Release GitHub (`.github/workflows/release.yml`)** : filtrage `pattern: companion-*` lors du téléchargement d'artefacts (évite le conflit avec l'artefact interne `.dockerbuild` de Buildx) et création atomique de la GitHub Release immuable incluant directement `trimtab-sync-windows-x86_64.exe`, `trimtab-sync-linux-x86_64` et leurs empreintes `.sha256`.

## [1.13.0] — 2026-12-15

### Ajouté
- **Compagnon local `trimtab-sync` (D022 — crate workspace `crates/trimtab-sync`, zéro impact sur l'image Docker serveur)** :
  - **Binaire léger Rust pur** (`trimtab-sync-windows-x86_64.exe` et `trimtab-sync-linux-x86_64` publiés avec leurs empreintes `.sha256` dans les GitHub Releases) remplaçant la prolifération de tâches planifiées Windows en usage Trimtab déporté.
  - **Icône System Tray native Windows** (`System.Windows.Forms.NotifyIcon` intégré, zéro Electron/GTK/WebView2, zéro `unsafe`, zéro alerte RustSec) avec statut visuel en direct, menu contextuel (*Ouvrir*, *Tout synchroniser*, *Pause globale*, *Quitter*) et option **1 seule entrée au démarrage de session Windows** (`TrimtabSyncCompanion`).
  - **Interface Web locale embarquée (`http://127.0.0.1:7421`)** : direction artistique Apple HIG (thèmes sombre/clair, 0 CDN, flux **SSE temps réel** véritablement asynchrone), protégée par vérification stricte `Host` + port (anti-DNS-rebinding), `Origin`, `Sec-Fetch-Site: cross-site` et jeton CSRF 256 bits CSPRNG (`getrandom`).
  - **Gestion unifiée des Vaults Obsidian (`--git-dir` hors cloud) et des dépôts Git code** : modes `auto_commit_push`, `monitor_only`, `fetch_only`, `pull_ff_only`, surveillance *file watcher* (`notify` v8) avec debounce réglable + planificateur périodique, verrou *singleflight* par cible, historique persistant JSONL borné avec compaction automatique, et **garde-fou anti-force-push D013** (refspecs complets non forcés `refs/heads/<br>:refs/heads/<br>`, refus de `HEAD` détachée, blocage sur divergence).
  - **Migration assistée des tâches planifiées Windows existantes** : détection des tâches `Trimtab*` (ex. `TrimtabVaultSync-*`), extraction automatique de `--work-tree` / `--git-dir` depuis les scripts `.ps1`, import 1-clic dans `trimtab-sync`, puis désactivation ou suppression sécurisée des anciennes tâches à la demande.
  - **Raccordement optionnel au serveur Trimtab déporté** : découverte `/v1/projects` et déclenchement automatique du rafraîchissement `?refresh=true` après chaque push de vault réussi (secrets résolus exclusivement via `<VAR>_FILE` / env, D010).
- **CI & Releases (`.github/workflows/ci.yml`, `.github/workflows/release.yml`)** : ajout du job natif `windows-latest` (`cargo clippy`, `cargo test`, `cargo build --release` pour `trimtab-sync.exe`) et publication automatisée des binaires compagnons Windows/Linux + `.sha256` sur chaque GitHub Release.

## [1.12.0] — 2026-12-14

### Ajouté
- **Vault Git natif sans sidecar (`pack.yaml` `vaults[].git_url`, migration `0008_v1_12_vault_git_cache.sql`)** :
  - Déclaration native d'un vault Obsidian distant via `git_url`, `branch`, `token_env` (résolu via `*_FILE` / env, D010) et `subdir` (confinement strict, sans bind-mount ni conteneur `git-sync`).
  - Synchronisation éphémère sur demande (`EphemeralWorkspace`, D012) avec pré-contrôle `git ls-remote`, verrou *singleflight* par `(project_id, vault_id)`, cache SQLite WAL (`vault_sync_state` + `vault_notes_cache`) servant `vault_list` et `vault_read` en `<1 ms`, support du rafraîchissement forcé (`refresh=true`), indexation Qdrant native et prise en charge complète dans l'assistant UI Projets & Setup et le panneau Notes Obsidian.
  - Durcissement transport Git async (`src/forge/transport.rs`) : rejet par défaut de `file://` (opt-in `TRIMTAB_ALLOW_FILE_GIT_URL=1` réservé aux tests/dev), interdiction d'identifiants/tokens en clair dans les URLs HTTP(S)/SSH, validation stricte des hôtes SCP/SSH, `protocol.ext.allow=never`, `core.symlinks=false`, `core.fsmonitor=false`, `GIT_SSH_COMMAND` non interactif, timeout borné avec `kill_on_drop`, masquage des en-têtes `Authorization` dans stderr et bornes anti-DoS (2 000 notes / 32 Mio).
- **CLI `trimtab init --remote <url>` (`src/cli/init.rs`)** :
  - Initialise en une commande un projet relié à une instance Trimtab distante (`/v1/admin/bootstrap`) : dépôt code Git (`main`), `AGENTS.md` / `CLAUDE.md`, `.mcp.json`, Vault Obsidian avec `--git-dir` séparé hors dossier cloud (Google Drive / OneDrive / iCloud), génération du pack YAML prêt à l'import et scripts de synchronisation `.trimtab/sync-<projet>.{sh,ps1}`.
- **Annotations MCP `ToolAnnotations` explicites sur les 48 outils (`src/mcp/mod.rs`)** :
  - Chaque outil exposé par `tools/list` (protocole `2025-03-26`) déclare explicitement les 4 booléens standards (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) alignés sur le comportement réel de son handler, verrouillés par tests unitaires et HTTP (`tests/lot2_interfaces.rs`).
- **Ergonomie & noms lisibles (`GET /v1/system/preferences`, `PUT /v1/admin/preferences`, UI & OIDC)** :
  - Projet par défaut d'instance configurable par un humain (stocké en SQLite, audité dans `audit_events`, réinitialisable, exposé via `is_default` dans `GET /v1/projects` et `list_projects` MCP) avec mémorisation locale du dernier projet ouvert et suppression du hardcoding `"trimtab"`.
  - Affichage des noms humains lisibles pour les projets, comptes OIDC (ignorant les `sub` numériques/UUID/Auth0/Zitadel opaques au profit de `preferred_username`/`name`/`email`) et sessions dans toute l'interface.
  - Écran de connexion épuré : retrait du jargon technique (« OIDC PKCE », « PKCE S256 ») au profit de libellés clairs pour l'utilisateur final.

### Corrigé
- **Studio Design `design_screenshot` sans `node_id` (`src/design/mod.rs`)** : lorsque `node_id` est omis et que le fichier `.op` ne possède pas de nœud nommé `"root"`, Trimtab résout désormais automatiquement le premier nœud racine (`children[0].id`, en lecture plafonnée à 16 Mio) ou renvoie une erreur explicite listant les identifiants disponibles (`tests/lot15_v1_6_design.rs`).
- **Restauration de sauvegarde JSON (`src/storage/backup.rs`)** : `import_json_snapshot(..., replace = true)` purge désormais `vault_notes_cache` et `vault_sync_state` avant de remplacer la table `projects` afin de préserver l'intégrité des clés étrangères.
- **Nettoyage `EphemeralWorkspace` sous Windows (`src/forge/mod.rs`)** : retrait récursif de l'attribut lecture seule sur les packfiles Git avant suppression du dossier temporaire.
- **Essais** : nouveau lot d'intégration `tests/lot20_v1_12_vault_git_ux.rs` couvrant le vault Git natif, le durcissement D010/C1/C2/C3/H1/M7, `trimtab init --remote`, le projet par défaut et l'ergonomie UI.

## [1.11.1] — 2026-12-14

### Ajouté
- **Kit complet d'onboarding projet sans friction (retour terrain `le-chalet` — API `GET /v1/admin/bootstrap`, `src/cli/bootstrap.rs` & UI Projets & Setup)** :
  - **Pré-prompt IA d'initialisation (`onboarding_prompt`)** : guide la création alignée du dépôt code, du Vault Obsidian (avec `--git-dir` hors dossier Google Drive/OneDrive/iCloud), du dossier `pack/*.yaml` prêt à glisser-déposer dans Trimtab et du jeton PAT minimal `*_FILE`.
  - **Scripts autonomes de synchronisation local ↔ distant (`sync_script_bash` / `sync_script_ps1`) + téléchargement 1-clic (`.sh`/`.ps1`)** : initialisent le dépôt code, le Vault Obsidian avec `--git-dir` isolé hors dossier cloud et la synchronisation périodique (cron Unix / Tâche planifiée Windows).
  - **Extrait Docker Compose `git-sync` durci (`remote_sync_compose`)** : raccorde proprement en lecture seule un vault distant sur une instance Trimtab standalone distante (`read_only: true`, `cap_drop: [ALL]`, non-root, token via `*_FILE`).
  - **Prompt de « Check Total / Preflight » (`preflight_check_prompt`)** : à coller dans l'agent dédié au nouveau projet avant le premier prompt de code pour valider MCP, `project_id`, règles custom (`get_task_context`), vault + Qdrant (`vault_list`/`memory_search`), CodeGraph (`graph_search`), Git local et zéro secret en clair.
- **Bootstrap v2 & poignée de main MCP `initialize`** :
  - `AGENTS.md` / `CLAUDE.md` générés par `render_bootstrap_markdown` imposent désormais le **Rituel Tour 0** bloquant (`list_tasks`, `list_inbox`, `list_open_waits` + état Git avant toute lecture de code), la priorité du canal MCP monté, la convention `session_id`/`takeover` et le contrôle docs avant clôture.
  - Le handshake MCP `initialize` (`src/mcp/mod.rs`) injecte désormais systématiquement la boucle protocole compacte dans `result.instructions` (en complément des éventuelles consignes `self_report`).
  - **Verrouillage mécanique de cohérence documentaire (PR #12 intégrée)** : test d'intégration `tests/docs_consistency.rs` exécuté par `cargo test` et la CI GitHub, porte `docs_repo_synchronises` dans `packs/trimtab/protocols.yaml` et règle `R-TRIMTAB-DOCS-REPO` (`always: true`) dans `packs/trimtab/rules.yaml`.

### Corrigé
- **Assistant UI Projets & Setup (`src/ui/app.js`)** : garde-fou `flushPendingWizardDraftInputs()` avant `Vérifier` et `Enregistrer & activer` — si des champs d'ajout (dépôt, règle, vault ou ressource) sont remplis sans clic préalable sur `+ Ajouter`, ils sont automatiquement intégrés au brouillon avec notification toast.

## [1.11.0] — 2026-12-14

### Ajouté
- **Pack d'améliorations terrain v1.11.0 (D021 — sobriété MCP, cycle de vie étendu, réindexation maîtrisée, overlay & import YAML, découverte `llama.cpp`)** :
  - **Sobriété & pertinence du contexte MCP (Lot 1)** :
    - `list_tasks` (MCP, API HTTP et CLI) passe en **mode résumé compact par défaut** (`TaskSummary` sans `description`, enrichi de `open_waits_count`), avec `detail: "full"` / `include_description: true` (ou `--full` en CLI) pour la vue intégrale.
    - `get_task_context` remonte toujours les règles actives du pack : support des wildcards `stages: ["*"]` / `profiles: ["*"]` et `always: true` dans `rules.yaml`, évaluation de `previous_state` sur les tâches en pause/attente, et remontée des règles `must` globales sur les tâches en triage/clôture.
    - Enrichissement `context_bundle` filtré par profil et domaines : aucun symbole code injecté sur les tâches purement documentaires / pilotage, filtrage ciblé par `repo_id` / langage, seuil minimal de similarité cosinus sur les hits Qdrant (`0.25`), et options explicites `include_code` / `include_vault`.
  - **Cycle de vie des tâches, sessions & attentes humaines (Lot 2 — migration `0007_v1_10_lifecycle.sql`)** :
    - Reprise propre et auditée d'une tâche à session morte : `claim_task` accepte `takeover: true` avec `takeover_reason` obligatoire et `expected_version` exacte (événement d'audit dédié `task_taken_over`).
    - Contrôle d'ownership durci et homogène sur tous les champs d'`amend_task` (normalisation `session_id`, schéma MCP complété avec `domains`, `git_branch`, `base_commit`, message d'erreur enrichi avec la session appelante reçue, tests de non-régression sur chaque champ).
    - Issue `rejected` sur les attentes utilisateur (`POST .../waits/{id}/reject`, outil MCP `reject_wait`, CLI `wait reject`, bouton « Refuser » dans l'UI), protégée par D010 (`human` obligatoire si `blocking`), reprise automatique vers `previous_state` et exposition des refus récents dans `get_task_context.recent_wait_outcomes`.
    - Annulation / doublon de cartes : nouvel état terminal `annulee` avec `close_reason` (`completed | cancelled | duplicate | obsolete`) et `duplicate_of`, accessible depuis tout état non terminal sans portes techniques (`POST .../tasks/{id}/cancel`, outil MCP `cancel_task`, CLI `task cancel`, bouton « Annuler » dans l'UI).
    - Profils de rigueur extensibles déclaratifs définis dans `protocols.yaml` (`tasks.profile` relâché en SQLite), avec ajout natif des profils sans code `doc` et `pilotage` dans les packs par défaut et gabarits.
  - **Stabilité `graph_reindex` & ergonomie des packs (Lot 3 + `trimtab-I-0008`)** :
    - Maîtrise au démarrage : le planificateur ne tire plus immédiatement au boot (`reindex_on_boot: false` par défaut).
    - Pré-contrôle `git ls-remote` sur `HEAD` + empreinte des filtres `ignore_patterns` avant tout clone : les dépôts inchangés sont court-circuités sans clone ni parsing (`skipped_unchanged: true`, contournable avec `force: true`).
    - Purge des curseurs orphelins des dépôts retirés de `repos.yaml`, tolérance explicite des dépôts `codegraph.optional: true`, et métriques Prometheus par dépôt (`trimtab_reindex_repo_last_success_timestamp`, `trimtab_reindex_repo_errors_total`).
    - Administration sécurisée des packs (rôle `human`, D010) : `POST /v1/admin/packs/reload?dry_run=true` avec diff SHA-256, mode overlay explicite `POST .../pack/promote-overlay` / `DELETE .../pack/overlay` (sans modifier `/config/packs:ro`), endpoints granulaires `GET/PUT .../pack/files/{file}` avec validation complète avant écriture atomique + reload immédiat, signal `SIGHUP` et commande CLI `trimtab reload-packs`.
    - **Import direct de fichiers `.yaml` dans l'UI Projets & Setup (`trimtab-I-0008`)** : glisser-déposer, sélecteur de fichiers ou dossier `pack/`, ou collage YAML avec validation live (`POST /v1/admin/projects/parse-yaml` + `POST /v1/admin/projects/validate`), contrôle zéro-secret D010, aperçu/diff ligne à ligne et persistance atomique dans `/data/packs/<project_id>` (+ boutons UI « Activer overlay » / « Revenir :ro »).
    - **Découverte modèles `llama.cpp` / OpenAI-compatible (`/v1/models`, `trimtab-I-0008`)** : presets `llamacpp` et `openai_compat` ajoutés dans l'assistant UI et `GET /v1/admin/inference/discover`, avec repli automatique sur `GET /v1/models` lorsque `/api/v1/models` (LM Studio) répond `404`/`405`/`501`.
  - **Catalogue MCP** : **48 outils** au total (+`cancel_task`, +`reject_wait`).
  - **Essais** : lot `tests/lot19_v1_10_field_improvements.rs` (couverture complète Lots 1, 2, 3, import YAML zéro-secret, découverte `llama.cpp` et cycle sauvegarde/restauration JSON).

### Corrigé
- **Transport Git sans prompt OS (`src/forge/transport.rs`)** : ajout de `GCM_INTERACTIVE=never` et `-c credential.helper=` dans `apply_git_http_auth` afin d'empêcher tout prompt interactif (notamment Git Credential Manager sous Windows) et toute fuite accidentelle du trousseau système (D010).

## [1.10.0] — 2026-12-13

### Ajouté
- **Trois déploiements from scratch, durcis par défaut et essayés de bout en bout** ([`deploy/`](deploy/README.md)) :
  - **Essai local sans compiler** (`deploy/compose/compose.yaml`) : image publiée, repli sur un build si elle manque ; Trimtab sur `127.0.0.1` seulement, Qdrant jamais publié, systèmes de fichiers en lecture seule, aucune capacité Linux, `no-new-privileges`, télémétrie de Qdrant coupée, mémoire et journaux bornés.
  - **Machine distante avec Ansible** (`deploy/ansible/`, rôle `trimtab`) : Debian et Ubuntu x86_64 ; Docker installé depuis le dépôt officiel après vérification de l'empreinte de sa clé ; pile durcie dans `/opt/trimtab`, secrets `ansible-vault` en `0400` montés sur `/run/secrets` ; santé et `trimtab doctor` vérifiés ; sauvegarde quotidienne par minuteur systemd ; HTTPS automatique optionnel (Caddy, Let's Encrypt). Idempotent, `ansible-lint` profil production.
  - **Chart Helm** (`deploy/helm/trimtab`) bâti sur le gabarit de chart de [This-Is-Tobi](https://github.com/this-is-tobi/helm-charts/tree/main/template) : composants `server` (StatefulSet, PVC) et `qdrant` (désactivable au profit d'un Qdrant existant) ; Pod Security `restricted`, NetworkPolicies (Qdrant joignable des seuls pods Trimtab), aucun jeton de ServiceAccount, Service de métriques et ServiceMonitor optionnel.
  - Tous **refusent d'exposer Trimtab sans OIDC** (Ingress, HTTPRoute, NodePort, LoadBalancer, écoute hors `127.0.0.1`, HTTPS), sauf dérogation explicite : sans OIDC, Trimtab fait confiance à l'en-tête de rôle.
- **Essais** rejoués par la CI (job « Déploiements from scratch ») : `deploy/helm/test-chart.sh` (lint, rendus validés par kubeconform, 10 configurations refusées), `deploy/helm/test-e2e.sh` (k3s neuf, santé, MCP, métriques, NetworkPolicy, persistance, mise à niveau), `deploy/ansible/tests/run.sh` (cible Debian neuve en SSH).
- **Publication à chaque tag** (`.github/workflows/release.yml`) : image `ghcr.io/thibautchoppy/trimtab:vX.Y.Z` avec SBOM et attestation de provenance, chart `oci://ghcr.io/thibautchoppy/charts/trimtab`.

### Modifié
- **Image** : le groupe `trimtab` a désormais le GID fixe `10001` (il valait `999`, attribué par `useradd --system`), aligné sur l'UID pour les `fsGroup` / `runAsGroup` de Kubernetes. Les volumes existants restent lisibles (propriétaire inchangé).

## [1.9.0] — 2026-12-12

### Corrigé
- **Une réindexation ne bloque plus le serveur.** Auparavant, `graph_reindex` lisait, analysait et écrivait tous les fichiers d'un dépôt dans une seule transaction qui tenait le verrou de la base : l'interface, le MCP et `/healthz` restaient muets jusqu'à la fin.
  - Lecture, empreinte SHA-256 et analyse AST se font hors verrou, en parallèle sur un nombre borné de fils (`IndexOptions::threads`, réglable).
  - Les écritures passent par des lots courts (`batch_files`, 64 fichiers par défaut, 1 000 au plus) ; le verrou est relâché entre deux lots. Suppressions et résolution des liens internes sont elles aussi découpées en lots.
  - `/healthz` ne dépend plus du verrou d'écriture : une connexion SQLite en lecture seule lui est dédiée, le mode de journal est lu une fois à l'ouverture et l'état de l'accueil se lit sans attendre.
  - Un seul job de réindexation tourne à la fois sur l'instance, un seul par projet ; le parallélisme entre dépôts d'un job est borné (`parallel_repos`).
- **Clonage durci** : une adresse de clonage qui commence par `-` ou utilise le transport `ext::` est refusée, et l'adresse est passée à `git clone` après `--`. Une requête API ou MCP ne peut nommer qu'une variable de jeton (`auth_token_env`) déclarée dans `repos.yaml`, et le jeton déclaré d'un dépôt ne part que vers l'adresse déclarée de ce dépôt.

### Ajouté
- **Jobs de réindexation** (migration `0006_reindex_jobs.sql`) :
  - `graph_reindex` (MCP et `POST /v1/projects/{project_id}/graph/reindex`) répond tout de suite avec un `job_id` (`202`) ; `wait: true` garde l'ancien comportement synchrone pour les scripts.
  - Phases suivies par dépôt : clonage, analyse AST, embeddings, bascule Qdrant ; fichiers traités sur total, durée, ETA, erreurs.
  - Historique des jobs récents (200 par projet) : début, fin, résultat, déclencheur (`human`, `agent`, `schedule`, `model_change`) et auteur.
  - Un job resté actif lors d'un arrêt du serveur est marqué `interrupted` au redémarrage.
  - Routes `GET /v1/projects/{project_id}/graph/reindex/jobs` et `GET …/jobs/{job_id}`.
- **Avancement en direct** par le flux SSE existant, sans sondage : événements `codegraph_reindex_progress` (au plus un toutes les 500 ms, plus chaque changement de phase) et `codegraph_reindex_finished`.
- **Interface** :
  - Barre d'avancement globale dans l'en-tête, visible depuis toutes les vues.
  - Panneau « Réindexation » dans « Graphe & Vecteurs » : phase, fichiers, durée, ETA et erreurs par dépôt, historique des jobs.
  - Panneau d'administration dans « Projets & Setup » (administrateur seulement, chaque action auditée) : lancer, mettre en pause, reprendre ou annuler un job, relancer un seul dépôt ; planification par projet sur une fenêtre de nuit (fuseau IANA, fenêtre à cheval sur minuit) ; revectorisation au changement de modèle d'embeddings (immédiate, au prochain créneau, jamais) ; limites (cœurs CPU, dépôts en parallèle, taille des lots, taille des lots d'embeddings, appels par minute au moteur d'embeddings, délai maximal par dépôt) ; dépôts inclus ou exclus, branche par dépôt, motifs de fichiers ignorés ; bouton « Tester le moteur d'embeddings » (latence, dimensions) ; vue en lecture seule des profils d'inférence actifs et de leur origine (fichier `inference.yaml` du pack).
  - Routes `GET`/`PUT /v1/admin/projects/{project_id}/reindex/settings`, `POST /v1/admin/projects/{project_id}/reindex/jobs`, `POST /v1/admin/reindex/jobs/{job_id}/{pause|resume|cancel}`, `POST /v1/admin/projects/{project_id}/reindex/test-embeddings`, `GET /v1/admin/projects/{project_id}/inference/profiles`.
- **Supervision `/metrics`** : `trimtab_reindex_running`, `trimtab_reindex_progress_ratio{project,repo,phase}`, `trimtab_reindex_files_done`, `trimtab_reindex_files_total`, `trimtab_reindex_last_success_timestamp`, `trimtab_reindex_duration_seconds`, `trimtab_reindex_errors_total`, histogramme `trimtab_embeddings_request_duration_seconds` et compteur `trimtab_embeddings_request_errors_total`. `/healthz` indique `reindex_running`.
- **MCP** : `graph_reindex_status(job_id)` et `graph_reindex_cancel(job_id)` (auteur du job ou administrateur, audité), **46 outils** au total.
- Essais : lot `tests/lot18_v1_9_reindex_jobs.rs` (900 fichiers indexés pendant que `/healthz` répond en moins de 200 ms, phases SSE, droits et audit des actions d'administration, filtres de dépôts, branches et fichiers, outils MCP, test du moteur d'embeddings, planification, changement de modèle, reprise après redémarrage), essais unitaires de `/healthz` sous verrou, des motifs ignorés et des fenêtres de nuit.

### Modifié
- Dépendance ajoutée : `jiff` 0.2 (fuseaux horaires IANA embarqués) pour la planification.
- Les lots 8 et 9 passent `wait: true` à la réindexation et lisent le rapport dans `result`.

## [1.8.1] — 2026-12-11

### Ajouté
- **Édition de licence et feature flags** (`src/licensing/`, migration `0005_licensing_reports.sql`) :
  - Éditions `personal` (défaut, gratuite) et `commercial` via `TRIMTAB_EDITION` ; licence déclarée (`TRIMTAB_LICENSEE`, `TRIMTAB_LICENSE_ID`, `TRIMTAB_LICENSE_EXPIRES_AT`, `TRIMTAB_LICENSE_ENTITLEMENTS`) derrière un trait `LicenseProvider` prêt pour une licence signée.
  - Licence validée au démarrage : une édition, un droit ou une échéance inconnus arrêtent le serveur au lieu de changer d'édition en silence ; l'échéance est appliquée.
  - Catalogue statique de flags (`self_report.bugs`, `self_report.security`, `module.exec`, `module.design`, `module.forge`, `module.radar`) évalué selon l'édition, les droits de licence et les surcharges du groupe administrateur (`feature_flag_overrides`).
  - Modules réellement verrouillés hors licence : `402 not_entitled` sur l'API, refus sur le MCP et la CLI, worker de réplication suspendu, entrée de menu verrouillée dans l'interface.
  - Groupe administrateur `TRIMTAB_ADMIN_GROUP` (défaut `administrateur`) lu dans `TRIMTAB_OIDC_GROUPS_CLAIM` (défaut `groups`) et dans les rôles OIDC ; sans OIDC, tout humain est administrateur.
  - Routes `GET /v1/system/licence`, `PUT /v1/system/flags/{flag_key}` (409 si verrouillé, 403 hors groupe), `licensing` dans `/healthz`.
- **Rapport automatique sur Trimtab lui-même** (`src/reporting/`) :
  - *Audité* : masquage des secrets (`exec::redact`), puis filtre de confidentialité (`reporting::privacy`) qui retire adresses IP et MAC, noms d'hôte, e-mails et noms de compte ; champs bornés ; corps Markdown inerte (chaque champ fourni par l'agent est cité dans un bloc de code).
  - *Vérifié* : reproduction exigée, version en service, empreinte SHA-256 anti-doublon, quotas horaire et journalier (`429`).
  - *Documenté* : issue publique pour un bug, **GitHub Security Advisory privé** pour une faille. Une URL d'issue est refusée pour un rapport de sécurité et une faille déclarée comme bug est requalifiée vers le canal privé ; le contenu d'un signalement de sécurité est réservé à son auteur et aux administrateurs.
  - *Publié avec l'identité GitHub de l'utilisateur*, jamais avec un jeton du mainteneur : commande `gh` constante (corps dans un fichier JSON, aucune donnée du rapport n'atteint un shell), ou publication par l'instance si l'utilisateur lui confie son propre jeton (`TRIMTAB_GITHUB_TOKEN_FILE`, hôte figé, redirections refusées).
  - Obligatoire et verrouillé en édition personnelle, sans dépendre de la base ; coupé par défaut en édition commerciale, activable par le groupe administrateur.
  - 3 outils MCP (`report_trimtab_issue`, `confirm_trimtab_report`, `list_trimtab_reports`, **44 outils** au total), routes `/v1/system/reports`, `instructions` au handshake MCP et règles JIT `trimtab.self_report.*` (`must`) dans chaque `get_task_context`.
  - Formulaire d'issue dédié (`.github/ISSUE_TEMPLATE/rapport-automatique.yml`).
- **Accueil du premier lancement** : 4 étapes (bienvenue, édition, rapport automatique, acceptation). Seul un humain peut accepter (`POST /v1/system/onboarding/accept`) ; l'accueil se referme avec un rappel persistant et se relit en lecture seule.
- **Vue « Licence & confiance »** : édition, état de la licence, flags avec interrupteurs (verrouillés en or), modules, historique et détail des rapports (audit, corps, publication, confirmation de l'URL).
- **Sauvegarde** : l'export JSON porte l'état d'instance (conditions acceptées, surcharges de flags, rapports) dans une section facultative `instance`, réservée au groupe administrateur à l'export comme à la restauration.
- **CI** : audit des dépendances (`cargo audit`), lint de la variante `onnx-embed`, compilations `--locked`, actions épinglées par empreinte de commit.
- Essais : lot `tests/lot17_v1_8_1_licence_reports.rs`, essais unitaires `licensing` et `reporting` (moteur, confidentialité, publication), droits OIDC réels (jetons signés) sur toutes les nouvelles routes, non-régression de l'interface.

### Modifié
- **Refonte visuelle Noir, Blanc, Or, Violet** (`tokens.css` réécrit, nouvelle couche `@layer experience`) : violet pour l'action et le focus, or pour la signature et les états de confiance, dégradé de marque or → violet, fond noir absolu ou blanc papier, contrastes AA, transitions de vues respectant `prefers-reduced-motion`.
- **Graphe de code** : disposition isotrope (la portée de répulsion correspond au voisinage réellement parcouru, les nœuds ne s'alignent plus en quadrillage), « Tout voir » cadre le graphe sans passer sous la légende, la fiche d'un symbole ne recouvre plus la légende, les pastilles de territoires restent entières dans la scène.
- **Carte vectorielle** : légende en colonne dans la scène, cadrage calculé sur le nuage réellement affiché, scène ajustée à la hauteur restée libre (les résultats du télescope ne poussent plus la carte hors de l'écran), étiquette du phare sur une pastille lisible dans les deux thèmes, halo du télescope sans graduation trompeuse, libellés de couleur et de périmètre en clair.
- **Vues 3D** (graphe et carte) : « Tout voir » cadre la silhouette vue sous l'angle courant au lieu d'une sphère englobante ; le nuage remplit la scène, légende comprise (`fitOrbitCamera`, calcul exact par recherche convexe).
- **Graphe et carte au doigt** : les deux scènes suivent les événements pointeur (souris, stylet, doigt). Un doigt déplace ou fait tourner la vue, deux doigts zooment et déplacent, toucher un nœud ouvre sa fiche (`PinchTracker`).
- **Conseiller et veille** : synthèses déterministes rédigées (accords en nombre, listes lisibles, libellés de rôle), résumés de veille sur une ligne, sans balisage ni empreinte de commit en tête de puce, adresses de demandes de fusion et de tickets réduites à leur référence (`#42`), définitions de liens de référence écartées.
- **Mémoire** : les extraits de vault sont coupés au mot entier et suivis de points de suspension.
- **Journal d'audit** : sans filtre, les événements les plus récents arrivent en premier ; l'historique d'une entité reste chronologique. Le journal et le fil d'activité affichent l'heure du navigateur, l'horodatage UTC exact reste en infobulle.
- Nombres et pluriels au format français dans toute l'interface (`3 000 nœuds`, `0,70`).
- `ActorContext` porte les groupes OIDC vérifiés.
- Dépendances : `jsonwebtoken` 9 → 12 (backend `rust_crypto`, sans chaîne de compilation C), `rusqlite` 0.33 → 0.44, `tract-onnx` 0.21 → 0.23 ; sept avis OSV/RustSec levés. Exception documentée dans `.cargo/audit.toml` (`unsafe-libyaml`, non maintenu, sans vulnérabilité connue).
- `compose.yaml` transmet `TRIMTAB_LICENSE_ENTITLEMENTS`, `TRIMTAB_LICENSE_EXPIRES_AT` et `TRIMTAB_GITHUB_TOKEN_FILE`.
- Documentation : README illustré par de nouvelles captures, schéma d'architecture aux couleurs de la refonte, adresses d'exemple prises dans la plage de documentation `192.0.2.0/24` (RFC 5737).

### Sécurité
- **Masquage des secrets étendu** (`exec::redact`) : en-têtes `Cookie`, `Set-Cookie`, `Authorization` et `Proxy-Authorization` masqués jusqu'en fin de ligne, clés à tiret (`X-Api-Key`, `api-key`), identifiants embarqués dans une URL (`scheme://user:pass@hôte`), jetons Slack, Google, Stripe, npm, Hugging Face, Docker, PyPI, DigitalOcean et SendGrid.
- **Nom de compte masqué dans tout le rapport** (`reporting::privacy`) : un compte reconnu dans un chemin (`C:\Users\<compte>`, `/home/<compte>`) ou une variable d'identité (`USERNAME=<compte>`) est aussi retiré des autres champs et du titre, où il n'apparaît que comme un mot. Ce second passage a lieu avant la coupe des champs : un nom à cheval sur une borne ne laisse aucun fragment. Les comptes génériques et les mots techniques courants (`admin`, `runner`, `root`) ne sont pas recherchés.
- **En-têtes de réponse** : `X-Frame-Options`, `frame-ancestors`, `X-Content-Type-Options: nosniff` et `Referrer-Policy` sur toutes les réponses ; liens externes sans `Referer`.
- URL de confirmation d'un rapport strictes et canoniques, première confirmation conservée (`409`).
- L'acceptation des conditions n'est jamais réécrite ; l'identifiant de licence n'est montré qu'aux administrateurs.
- `Cargo.lock` obligatoire et compilations `--locked` dans le `Dockerfile`.

### Corrigé
- OpenPencil sous Windows : un port fermé était classé « délai dépassé » et le mode `auto` ne basculait pas vers le headless (lot 15).
- Packs : un chemin enraciné sans lettre de lecteur (`/vault`, `/design`) est traité comme un chemin de conteneur et confiné sous la racine autorisée, comme sous Linux.
- Sauvegarde : l'empreinte accepte de nouveau les exports antérieurs à la v1.7.0, calculés sans `exec_runs`.
- Graphe sur téléphone et tablette : la scène retrouve sa hauteur (elle retombait à 180 px), la ligne d'état passe à la ligne au lieu de pousser les boutons hors de l'écran, le tiroir de réglages démarre fermé sur petit écran, « Tout voir » fait tenir tout le graphe dans une scène étroite.
- Légendes sur téléphone : celles du graphe et de la carte vectorielle tiennent sur une ligne qui défile au doigt, au lieu de recouvrir la scène.
- Journal d'audit sous 900 px : chaque événement devient une fiche, au lieu d'un tableau dont la colonne « Détails » s'écrasait sur plusieurs centaines de pixels.
- Accueil : la feuille garde la même hauteur d'une étape à l'autre, la progression et les boutons ne bougent plus quand on avance.
- Accueil sur téléphone : « Retour » et le bouton principal se partagent la ligne au lieu de déborder.
- Accessibilité : anneau de focus plein (au moins 3:1 dans les deux thèmes), texte en dégradé lisible en thème clair, progression de l'accueil annoncée aux lecteurs d'écran, messages longs visibles en entier.

## [1.8.0] — 2026-12-11

### Ajouté
- **OpenPencil headless embarqué dans l'image Docker** (étape `openpencil` du `Dockerfile`) : `openpencil-desktop` et `op` **v0.9.1** (MIT) copiés dans `/usr/local/bin`, exécutés sous l'utilisateur `trimtab` (uid 10001), aucun port ouvert ni jeton.
  - Version et empreintes en `ARG` (`OPENPENCIL_VERSION`, `OPENPENCIL_DESKTOP_SHA256`, `OPENPENCIL_CLI_SHA256`) vérifiées par `sha256sum -c` : le build échoue au moindre écart.
    - `openpencil-desktop-linux-x86_64.tar.gz` : `e5d04445a9fc3094083978fb8b5ce8c0f80a127b4ed32af590ca394af5d312a1`
    - `op-cli-linux-x86_64.tar.gz` : `a7a7b5f8b0a12a1e2a2112fb63b797dc54b0618a0cced88e3fbcff3f60519dff`
  - Rendu GL logiciel pour `design_screenshot` sans GPU ni écran (Mesa llvmpipe, EGL *surfaceless*) : `libfontconfig1`, `fonts-dejavu-core`, `libegl1`, `libgl1-mesa-dri`, contrôlés par `ldd` au build.
  - `--build-arg WITH_OPENPENCIL=false` construit l'image sans OpenPencil ni bibliothèques GL.
  - Cible d'essai `openpencil-check` (jamais publiée) : exécute le lot 16 avec le vrai binaire dans le runtime.
  - Licence MIT et notices de polices copiées sous `/usr/share/doc/openpencil/` ; `NOTICE` complété.
  - Procédure de montée de version d'OpenPencil : README, recette F.
- **Mode réel du studio partout** : `design_status` indique `headless` (binaire présent, GUI absente) avec la raison et la version détectée ; `/healthz` expose par projet `state` (`disabled` / `headless` / `live` / `unreachable`, sans sonde réseau), `binary` et `version` ; `trimtab doctor` affiche `projet:headless(ro, openpencil 0.9.1)`.
- **Détection de version bornée** (5 s, mise en cache, préchauffée au démarrage de `serve`) : poignée de main `initialize` headless sur un `.op` minimal temporaire, repli `op --version`. `openpencil-desktop --version` ouvre une fenêtre et échoue sans écran : il n'est pas utilisé.
- Exemple `docs/exemples/carte.op` et bloc commenté « headless en conteneur » dans `packs/default/design.example.yaml`.
- Essais : lot `tests/lot16_v1_8_openpencil_headless.rs` (bascule auto vers headless avec stub, essai réel sauté proprement sans binaire, erreur de porte inconnue), essai unitaire de bascule dans `design::openpencil`, étapes CI de présence et de version des binaires dans l'image.

### Modifié
- **Runtime Debian 13 « trixie » épinglé par digest** (au lieu de `bookworm-slim` non épinglé) : OpenPencil exige glibc ≥ 2.39.
- **`mcp_url: auto` sans fichier de découverte** (`~/.openpencil/.op-mcp-port` absent, cas du conteneur) : plus d'essai réseau vers `127.0.0.1:3100`, bascule directe en headless, sans erreur bloquante ni lecture du secret `token_env`.
- **`record_evidence` sur une porte inconnue** : le message liste désormais les portes valides du protocole du projet.
- **`trimtab doctor` ne crée plus de base** : lancé hors du dossier de travail (défaut relatif `./data/trimtab.db`), il signale « base absente … (non créée par doctor) » avec le chemin absolu au lieu de créer `./data/trimtab.db` dans le dossier courant.
- `trimtab design status` affiche la version détectée.

### UI (peaufinage, sans refonte)
- Contrastes WCAG AA : `--soft` passe à 5,3:1 (sombre) et 4,5:1 (clair) sur les panneaux, `--muted` clair renforcé.
- Focus clavier visible sur les liens, résumés et zones à `tabindex` ; contour transparent à la place de `outline: none` pour le mode Contraste élevé, et bloc `forced-colors` pour les états actifs.
- États vides : un texte contenant du `code` ou un lien n'est plus découpé ligne par ligne (carte Studio Design).
- Teintes d'accent unifiées (pastille de navigation active, badges et filtres suivent `--accent` en clair, sombre et OKLCH).
- Accent « or » discret inspiré de [CloudToDoor](https://cloudtodoor.fr) (sélection de texte, lien de pied de barre latérale).

## [1.7.0] — 2026-12-10

### Ajouté
- **Moteur d'exécution de commandes distantes Zero Trust (`src/exec/`, `src/pack/exec.rs`, migration `0004_exec_runs.sql`)** :
  - Désactivé par défaut (*fail-closed*, `enabled: false`) tant qu'aucun `exec.yaml` valide n'est déclaré dans le pack projet (modèle générique `packs/default/exec.example.yaml`, validation via `trimtab validate-pack`).
  - Interface découplée `trait ExecTransport: Send + Sync` avec implémentation prioritaire **`SshExecTransport`** durcie : clé privée Ed25519 / certificat SSH chargé **exclusivement via `<VAR>_FILE`** en fichier éphémère `0600` (effacé et écrasé au `Drop`), `StrictHostKeyChecking=yes` avec empreinte `known_host_fingerprint` épinglée (`SHA256:...` vérifié cryptographiquement ou clé publique OpenSSH), mode non-interactif (`BatchMode=yes`, zéro forwarding, timeout strict avec `kill_on_drop`).
  - Politique à 3 classes (`src/exec/policy.rs`) : `read_only` (allowlist stricte sans métacaractères shell, liée à une `task_id` active détenue par la session), `write` (`become: false`, approbation humaine bloquante obligatoire) et `privileged` (`become: true` / `sudo -n`, refusé si `allow_become: false`, sinon approbation humaine explicite obligatoire).
  - Intégrité cryptographique & anti-rejeu : empreinte `command_sha256` recalculée et vérifiée à l'approbation, usage unique atomique (`consumed_at IS NULL`), expiration TTL stricte, contrainte SQLite `CHECK (approved_by IS NULL OR approved_by_role = 'human')`, liaison automatique à une `user_wait` bloquante.
  - Filtre anti-fuite de secrets obligatoire (`src/exec/redact.rs`, 0 dépendance regex) masquant Bearer/JWT, clés privées PEM, `ghp_`/`github_pat_`, `SCW*`, OpenBao `hvs.`/`s.`, `AKIA*`, `glpat-`, `sk-` et paires `*_SECRET*`/`*_TOKEN*`/`PASSWORD=` avant persistance SQLite et retour MCP/REST, avec troncature UTF-8 bornée (`64 KiB` par défaut).
  - **3 outils MCP** (`exec_run`, `exec_status`, `exec_list`, **41 outils MCP** au total), routes REST (`/v1/projects/{id}/exec*` et `/api/projects/{id}/exec*` avec `approve`/`reject` réservés au rôle `human` + pont de résolution `user_wait`), événements SSE (`exec.pending`, `exec.approved`, `exec.finished`, `exec.rejected`), métriques Prometheus (`trimtab_exec_runs_total`, `trimtab_exec_pending_approvals`, `trimtab_exec_duration_seconds`), sauvegarde/restauration JSON incluant `exec_runs`, et UI Apple HIG (carte d'approbation dans la Boîte d'attentes avec badge rouge `BECOME / SUDO`, commande monospace, SHA-256, compte à rebours TTL, boutons `Approuver & Exécuter` / `Refuser` et panneau dédié **Exécutions** avec `stdout`/`stderr` pliables).
  - Tests unitaires (10 nouveaux tests `pack::exec`, `exec::policy`, `exec::redact`, `exec::transport`) et suite d'intégration dédiée `tests/lot_exec.rs` (3 scénarios complets : fail-closed, `read_only` + redaction + métacaractères/denied, `become: true`/`write` + blocage auto-approbation `agent` 403 + approbation `human` + anti-rejeu 409 + intégrité SHA-256 409 + expiration TTL 410 + SSE + `/metrics` + backup/restore + UI — **131 tests verts, 0 échec, 0 warning `clippy`** dans `trimtab-dev`).

## [1.6.0] — 2026-12-10

### Ajouté
- **Studio de design vectoriel local-first 100 % Rust (`src/design/`, ADR D016)** intégré à **[`ZSeven-W/openpencil`](https://github.com/ZSeven-W/openpencil)** (`v0.9.x`, licence MIT, moteur pur Rust `wgpu` + `jian-render` + `jian-text` + PDF `krilla`, format JSON `.op` Git-first) :
  - Trait découplé `DesignAdapter: Send + Sync` et moteur `DesignEngine` injecté dans `AppState` (mode dégradé propre `disabled` | `unreachable` | `live` | `headless` sans jamais bloquer Trimtab ni contourner `ProtocolEngine`).
  - `OpenPencilAdapter` à double transport :
    1. **Live HTTP MCP** (`POST /mcp` avec auto-découverte JSON de `~/.openpencil/.op-mcp-port`, ping identitaire `openpencil-mcp`, handshake `initialize` et en-tête `X-OpenPencil-Token` ou secret `token_env` / `*_FILE`).
    2. **Repli Headless file-backed** (`openpencil-desktop --mcp <path.op>`, JSON-RPC NDJSON stdio avec timeout strict et 0 Mo de RAM au repos) + import `.fig` natif via `op import:figma`.
- **Configuration multi-projets & sécurité stricte (`src/pack/design.rs`)** :
  - Support déclaratif via `packs/<projet>/design.yaml` (`files.design`) ou bloc inline `design:` dans `pack.yaml` (modèle `packs/default/design.example.yaml`).
  - `read_only: true` par défaut (bloque `design_apply`, `design_import_figma`, les écritures disque et les outils bruts mutatifs).
  - Confinement disque anti-path-traversal par canonicalisation sur `workspace_roots` et `TRIMTAB_DESIGN_ROOT` (`/design`), plus politique allowlist/denylist sur `design_call_raw`.
- **Façade MCP curatée (`src/mcp/mod.rs`)** : 9 outils compacts scopés par `project_id` (**38 outils MCP** au total) — `design_status`, `design_list_files`, `design_inspect`, `design_screenshot` (avec `record_evidence` automatique optionnel), `design_apply`, `design_lint`, `design_export_code`, `design_import_figma`, `design_call_raw`.
- **API HTTP REST, OpenAPI 3.1, `/healthz`, CLI & Micro-UI** :
  - 9 endpoints sous `/v1/projects/{project_id}/design/*` (`src/api/design_handlers.rs`, portant le contrat OpenAPI à **81 routes**), résumé léger `design` dans `/healthz`.
  - Sous-commandes CLI `trimtab design {status,files,inspect,screenshot,lint,export-code,import-figma}` (`src/cli/design.rs`) et sonde non bloquante dans `trimtab doctor`.
  - Encart léger **Studio Design** dans le tableau de bord de la Micro-UI embarquée (statut OpenPencil + fichiers `.op` détectés, 0 CDN, 0 dépendance).
- **Tests (`tests/lot15_v1_6_design.rs`)** : serveur mock JSON-RPC HTTP avec vérification `X-OpenPencil-Token`, stubs headless/CLI portables Linux & Windows, tests `disabled`/`unreachable`, `read_only`, path traversal, timeout, `record_evidence` SQLite et intégration MCP/OpenAPI/UI (**118 tests verts**, 0 warning `clippy`).

## [1.5.2] — 2026-12-09

### Corrigé & amélioré
- Résolution complète du nom d'utilisateur OIDC (Zitadel, Keycloak, IdP standards) via `userinfo_endpoint` caché (TTL/LRU borné, vérification `sub`, sans altération du rôle D010) et lecture UTF-8 de `id_token` côté UI.
- Passe UX/UI responsive multi-écrans (Ultrawide `100 %` sur Kanban/Graphe → Tablette → Mobile avec sidebar off-canvas et tiroir `<dialog>` plein écran).

## [1.5.1] — 2026-12-09

### Modifié
- Modularisation de l'UI embarquée (`tokens.css`, `components.css`, `app.js` via `include_str!`), Top Layer natif (`<dialog>`, `[popover]`), couleurs `oklch`, `corner-shape: squircle`, `@container` queries, switches `role="switch"`, tri `aria-sort` et combobox filtrable.

## [1.5.0] — 2026-12-09

### Modifié
- Refonte UX/UI inspirée Apple HIG (thèmes *Obsidian Pro* & *Porcelain*, palette **Spotlight `⌘K`**, tiroir latéral inspecteur de tâche, vue Tableau/Liste).

## [1.4.2] — 2026-12-08

### Corrigé & amélioré
- Correctif rendu WebGL2/WebGPU 3D grands graphes (clipping plan proche, centroïdes 3D, double passe `baseEdges`/`focusEdges`, anti-collision AABB).
- Parcours guidé 1-clic des portes humaines (`user_wait`) et transitions jusqu'à `clos`.

## [1.4.1] — 2026-12-07

### Ajouté
- Temps réel natif SSE (`GET /v1/projects/{project_id}/events`) + client UI `EventSource` sans polling.
- Sauvegarde atomique à chaud SQLite WAL (`VACUUM INTO`) + export/restauration JSON portable (`trimtab backup`/`restore`).
- Exposition MCP `release_task` et alignement `session_id`.
