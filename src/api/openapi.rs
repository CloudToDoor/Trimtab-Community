use serde_json::{json, Map, Value};

/// Génère le contrat OpenAPI 3.1 compact des endpoints V1 (zéro macro récursive lourde, D015).
pub fn openapi_document() -> Value {
    let mut paths = Map::new();

    add_ops(
        &mut paths,
        "/healthz",
        &[("get", "État de santé SQLite WAL et projets chargés")],
    );
    add_ops(
        &mut paths,
        "/metrics",
        &[(
            "get",
            "Métriques Prometheus / VictoriaMetrics (format texte 0.0.4)",
        )],
    );
    add_ops(
        &mut paths,
        "/auth/config",
        &[(
            "get",
            "Configuration publique OIDC PKCE pour l'interface web (zéro secret)",
        )],
    );
    add_ops(
        &mut paths,
        "/auth/callback",
        &[("get", "Callback SPA OIDC Authorization Code + PKCE")],
    );
    add_ops(
        &mut paths,
        "/openapi.json",
        &[("get", "Spécification OpenAPI 3.1")],
    );
    add_ops(
        &mut paths,
        "/mcp",
        &[("post", "Endpoint MCP JSON-RPC 2.0 (Streamable HTTP)")],
    );
    add_ops(
        &mut paths,
        "/v1/projects",
        &[("get", "Liste des projets chargés depuis les packs YAML")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/events",
        &[(
            "get",
            "Flux temps réel natif Server-Sent Events (SSE, keep-alive 25 s, compatible mode local et OIDC via ticket éphémère ou Bearer)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/events/ticket",
        &[(
            "post",
            "Émet un ticket SSE éphémère à usage unique (30 s) évitant l'exposition du JWT dans l'URL",
        )],
    );

    // Pilier 1 : Noyau Protocole
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks",
        &[
            (
                "get",
                "Liste bornée des tâches d'un projet (?state=&limit=)",
            ),
            ("post", "Crée une tâche dans l'état initial triage"),
        ],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}",
        &[("get", "Détail d'une tâche")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/context",
        &[("get", "Paquet JSON Just-In-Time (?include_advisor=true)")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/claim",
        &[(
            "post",
            "Revendique une tâche (owner_session + verrou optimiste)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/release",
        &[("post", "Libère owner_session sur une tâche")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/cancel",
        &[(
            "post",
            "Annule ou marque comme doublon une tâche (état terminal annulee, sans portes techniques)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/amend",
        &[("post", "Amende une tâche active")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/urgent",
        &[(
            "post",
            "Push urgence : suspend la tâche parent et crée une tâche urgente",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/transition",
        &[(
            "post",
            "Transition d'état avec vérification des portes et Pop auto si clos",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/evidences",
        &[("post", "Enregistre une preuve de porte")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/tasks/{task_id}/symbol-links",
        &[(
            "post",
            "Relie explicitement une tâche à un symbole AST du graphe de code (traçabilité temporelle)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/waits",
        &[
            ("get", "Liste les attentes utilisateur ouvertes"),
            ("post", "Ouvre une attente utilisateur typée"),
        ],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/waits/{wait_id}/resolve",
        &[(
            "post",
            "Résout une attente utilisateur (rôle human obligatoire si blocking=true)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/waits/{wait_id}/reject",
        &[(
            "post",
            "Refuse une attente utilisateur avec motif (statut rejected, rôle human obligatoire si blocking=true)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/inbox",
        &[
            ("get", "Liste les éléments de l'Inbox"),
            ("post", "Capture une demande annexe dans l'Inbox"),
        ],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/inbox/{item_id}/promote",
        &[("post", "Promeut un élément Inbox en tâche")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/inbox/{item_id}/dismiss",
        &[("post", "Écarte un élément Inbox")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/audit",
        &[(
            "get",
            "Consulte le journal d'audit immuable : événements les plus récents d'abord, ou historique chronologique d'une entité (?entity_id=&limit=)",
        )],
    );

    // Pilier 2 : Graphe de code & Mémoire Qdrant
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/reindex",
        &[(
            "post",
            "Lance la réindexation d'un dépôt ou de tous les dépôts en tâche de fond : répond tout de suite avec un job_id (202) ; wait=true attend la fin du job",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/reindex/jobs",
        &[("get", "Jobs de réindexation : job actif et historique récent (début, fin, résultat, déclencheur) (?limit=)")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/reindex/jobs/{job_id}",
        &[("get", "Détail d'un job : phase par dépôt, fichiers traités/total, durée, ETA, erreurs, rapport final")],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/reindex/settings",
        &[("get", "Réglages de réindexation du projet (planification, revectorisation, limites, dépôts, branches, motifs ignorés)"), ("put", "Enregistre les réglages de réindexation (administrateur, audité)")],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/reindex/jobs",
        &[(
            "post",
            "Lance un job de réindexation, tout le projet ou un dépôt (administrateur, audité)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/reindex/test-embeddings",
        &[(
            "post",
            "Teste le moteur d'embeddings : latence et dimensions (administrateur, audité)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/inference/profiles",
        &[(
            "get",
            "Profils d'inférence actifs et leur origine (fichier du pack), en lecture seule",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/reindex/jobs/{job_id}/{action}",
        &[("post", "Pause, reprise ou annulation d'un job (action = pause | resume | cancel ; administrateur, audité)")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/search",
        &[(
            "get",
            "Recherche bornée de symboles (?q=&repo_id=&language=&path_prefix=&limit=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/semantic-search",
        &[(
            "get",
            "Recherche sémantique vectorielle (Qdrant + repli SQLite) (?q=&repo_id=&language=&path_prefix=&limit=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/symbol",
        &[("get", "Résout un symbole exact (?name=&repo_id=)")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/callers",
        &[("get", "Liste les appelants et tests d'un symbole")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/callees",
        &[("get", "Liste les cibles appelées par un symbole")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/impact",
        &[("get", "Analyse d'impact bornée (?target=&depth=&limit=)")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/network",
        &[(
            "get",
            "Graphe complet multi-dépôts borné (jusqu'à 35 000 nœuds) avec communautés Louvain, PageRank, ponts inter-dépôts et métriques de couverture (?repo_id=&language=&kind=&include_orphans=&limit_nodes=&compact=&include_cross_edges=&q=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/blast-radius",
        &[(
            "get",
            "Onde d'impact bidirectionnelle par distance de saut (upstream, downstream, tests, synthèse par dépôt) (?symbol_id=&target=&depth=&limit=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/semantic-drift",
        &[(
            "get",
            "Radar Code <-> Documentation : jumeaux sémantiques, îlots non documentés, docs orphelines et références obsolètes",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/bridges",
        &[(
            "get",
            "Liste les ponts inter-dépôts persistés (code_cross_edges) avec filtres optionnels (?repo_id=&limit=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/knowledge/timeline",
        &[(
            "get",
            "Frise chronologique unifiée (décisions Vault actives/superseded, tâches, preuves et symboles liés) avec citations canoniques et empreinte SHA-256 (?q=&limit=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/graph/communities/enrich",
        &[(
            "post",
            "Nommage architectural optionnel des territoires/communautés via Conseiller LLM (lecture seule, cache SQLite)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/vectors/map",
        &[(
            "get",
            "Projection UMAP & PCA 2D/3D en Rust pur avec graphe k-NN cosinus, communautés Louvain et cache SQLite (?scope=code|docs|bi&projection=pca|umap&dims=2|3&repo_id=&vault_id=&sample_limit=&k=&include_edges=&include_both=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/vectors/beacon",
        &[(
            "post",
            "Télescope Sémantique en direct : embedding requête live, top-K voisins code+docs et projection out-of-sample PCA/UMAP",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/memory/index-vault",
        &[(
            "post",
            "Indexe un vault Obsidian ciblé (vault_id/vault_dir) ou tous les vaults déclarés (all) dans Qdrant avec alias atomique",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/vault/list",
        &[(
            "get",
            "Liste les vaults Obsidian déclarés et leurs notes Markdown (?vault_id=&prefix=&limit=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/vault/read",
        &[(
            "get",
            "Lit en toute sécurité une note Markdown d'un vault Obsidian (?vault_id=&path=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/memory/sync-code",
        &[(
            "post",
            "Synchronise les vecteurs des symboles code vers Qdrant",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/memory/search",
        &[(
            "get",
            "Recherche hybride Qdrant + graphe SQLite (?q=&limit=)",
        )],
    );

    // Pilier 4 : Dépôts & Réplication événementielle
    add_ops(&mut paths, "/v1/projects/{project_id}/webhooks/{provider}", &[("post", "Webhook signé (9 providers Git : forgejo, gitea, codeberg, gitlab, github, bitbucket, azure_devops, gogs, generic_git)")]);
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/repos/status",
        &[(
            "get",
            "Supervision de l'état de synchronisation et des jobs",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/repos/{repo_id}/sync",
        &[("post", "Déclenche une réplication éphémère ciblée")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/repos/process-jobs",
        &[(
            "post",
            "Exécute les jobs de réplication en attente ou en retry",
        )],
    );

    // Pilier 3 : Conseiller cognitif (lecture seule)
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/advisor/triage-inbox",
        &[(
            "post",
            "Conseiller lecture seule : triage et dédoublonnage Inbox",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/advisor/tasks/{task_id}/contradictions",
        &[(
            "post",
            "Conseiller lecture seule : contradictions potentielles avec le vault",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/advisor/tasks/{task_id}/review",
        &[(
            "post",
            "Conseiller lecture seule : revue avocat du diable avant clôture",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/advisor/tasks/{task_id}/resume-brief",
        &[("post", "Conseiller lecture seule : synthèse de reprise")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/advisor/tasks/{task_id}/jit-tests",
        &[(
            "post",
            "Conseiller lecture seule : Catching Just-in-Time Tests (paradigme Meta 2026)",
        )],
    );

    // Catalogue de Ressources & Agent de Veille Technologique (Pilier 3, advisory_only: true)
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/resources",
        &[("get", "Liste filtrable du catalogue de ressources approuvées (?category=&status=&tag=&q=&limit=)")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/resources/search",
        &[(
            "get",
            "Recherche dans le catalogue de ressources approuvées (?q=&category=&status=&tag=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/radar/findings",
        &[(
            "get",
            "Liste les fiches de veille technologique Tech Radar (?status=&limit=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/radar/scan",
        &[(
            "post",
            "Lance un scan Tech Radar (releases suivies + découverte émergente, rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/radar/findings/{finding_id}/promote-resource",
        &[(
            "post",
            "Promeut une fiche de veille en ressource du catalogue (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/radar/findings/{finding_id}/promote-task",
        &[(
            "post",
            "Crée une tâche triage depuis une fiche de veille (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/radar/findings/{finding_id}/dismiss",
        &[("post", "Ignore une fiche de veille (rôle human requis)")],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/radar/findings/{finding_id}/export-markdown",
        &[("post", "Exporte une fiche de veille au format Markdown vers 05-Radar-Veille/ (rôle human requis)")],
    );

    // Administration (D010 : mutations réservées au rôle human)
    add_ops(
        &mut paths,
        "/v1/system/preferences",
        &[(
            "get",
            "Lit les préférences globales de l'instance (notamment default_project_id, V1.12.0)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/system/update-check",
        &[(
            "get",
            "Vérifie avec cache (6 h, désactivable via TRIMTAB_DISABLE_UPDATE_CHECK=1) si une nouvelle version stable de Trimtab est disponible (V1.14.0)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/preferences",
        &[(
            "put",
            "Met à jour les préférences globales de l'instance (default_project_id, rôle human requis, D010)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/overview",
        &[(
            "get",
            "Vue d'administration consolidée (moteur, SQLite WAL, Qdrant, OIDC, métriques projets)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/system/licence",
        &[(
            "get",
            "Édition, licence et son statut, mode d'authentification, feature flags effectifs, onboarding et droits du lecteur (V1.8.1 ; identifiant de licence réservé au groupe administrateur)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/system/onboarding/accept",
        &[(
            "post",
            "Accepte les conditions d'usage de l'onboarding (rôle human, version exacte exigée ; la première acceptation fait foi)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/system/flags/{flag_key}",
        &[(
            "put",
            "Active ou coupe un feature flag (groupe administrateur ; 409 si verrouillé par l'édition, 402 sans le droit de licence)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/system/reports",
        &[
            (
                "get",
                "Liste les rapports automatiques sur Trimtab, sans leur corps (?limit= ; contenu d'une faille réservé à son auteur et au groupe administrateur)",
            ),
            (
                "post",
                "Soumet un rapport de bug ou de faille sur Trimtab : audité (secrets et détails d'installation masqués), vérifié, documenté, puis publié par l'instance si l'utilisateur lui a confié son jeton GitHub (403 si désactivé, 429 au-delà du quota)",
            ),
        ],
    );
    add_ops(
        &mut paths,
        "/v1/system/reports/{report_id}",
        &[(
            "get",
            "Rapport complet et, s'il reste à publier, ses instructions de publication",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/system/reports/{report_id}/published",
        &[(
            "post",
            "Enregistre l'URL GitHub publiée, par l'auteur du rapport ou un administrateur (issue du dépôt pour un bug, advisory privé GHSA pour une faille ; 409 si une autre URL est déjà enregistrée)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/system/reports/{report_id}/resolve",
        &[(
            "post",
            "Clôt (resolved) ou archive (archived) un rapport automatique résolu ou obsolète (réservé aux administrateurs ; 403 sinon)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects",
        &[(
            "post",
            "Crée un nouveau pack projet persistant dans /data/packs et recharge à chaud (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/validate",
        &[(
            "post",
            "Valide en direct un brouillon de pack projet sans écrire sur disque (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/parse-yaml",
        &[(
            "post",
            "Analyse, valide (zéro-secret D010 + parseurs canoniques) et calcule l'aperçu/diff d'un ou plusieurs fichiers .yaml importés depuis l'UI (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}",
        &[(
            "put",
            "Met à jour un pack projet persistant dans /data/packs (interdit sur /config/packs:ro, rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/pack",
        &[(
            "get",
            "Inspection complète du pack déclaratif actif d'un projet (zéro secret)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/inference/discover",
        &[(
            "get",
            "Découverte live des modèles installés/chargés sur un serveur local LM Studio v1 ou Ollama (?preset=&base_url=)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/inference/models",
        &[(
            "get",
            "Découverte live des modèles locaux du projet (installés, chargés en VRAM et conflits potentiels)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/inference/sync",
        &[(
            "post",
            "Pré-charge et synchronise le modèle d'un rôle sur LM Studio / Ollama (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/packs/reload",
        &[(
            "post",
            "Rechargement atomique à chaud des packs YAML depuis le disque (rôle human requis ; ?dry_run=true pour diff à blanc)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/pack/files",
        &[("get", "Liste les fichiers YAML du pack actif")],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/pack/files/{file_name}",
        &[
            ("get", "Lit le contenu YAML brut d'un fichier de pack autorisé"),
            (
                "put",
                "Valide et met à jour atomiquement un fichier YAML du pack éditable/overlay avec reload immédiat (rôle human requis)",
            ),
        ],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/pack/promote-overlay",
        &[(
            "post",
            "Promeut un pack /config/packs:ro en overlay éditable dans /data/packs (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/projects/{project_id}/pack/overlay",
        &[(
            "delete",
            "Supprime l'overlay /data/packs et revient au pack immuable /config/packs:ro (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/db/checkpoint",
        &[(
            "post",
            "Compactage SQLite PRAGMA wal_checkpoint(TRUNCATE) (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/backup/export",
        &[(
            "get",
            "Export JSON portable complet (tâches, preuves, attentes, inbox, audit, radar, exec + /data/packs, rôle human requis ; état d'instance — conditions, flags, rapports — pour le groupe administrateur uniquement)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/backup/snapshot",
        &[(
            "post",
            "Sauvegarde atomique à chaud SQLite WAL via VACUUM INTO vérifiée par integrity_check (rôle human requis)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/backup/restore",
        &[(
            "post",
            "Restauration atomique depuis un snapshot JSON portable + /data/packs (rôle human requis ; 403 hors groupe administrateur si le snapshot contient l'état d'instance)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/admin/bootstrap",
        &[(
            "get",
            "Génération en direct du kit bootstrap AGENTS.md + configuration MCP JSON",
        )],
    );

    // Studio de Design local-first (OpenPencil — D016)
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/status",
        &[(
            "get",
            "État du studio de design OpenPencil (disabled/live/headless/unreachable) et inventaire .op",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/files",
        &[(
            "get",
            "Liste confinée des fichiers .op (et .fig) dans les workspace_roots du projet",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/inspect",
        &[(
            "post",
            "Inspecte pages, arbre de nœuds et variables/tokens d'un .op ou du canvas live",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/screenshot",
        &[(
            "post",
            "Rendu visuel PNG/JPEG/WebP/PDF avec enregistrement automatique optionnel record_evidence",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/apply",
        &[(
            "post",
            "Applique un lot transactionnel batch_design (bloqué si read_only=true)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/lint",
        &[(
            "post",
            "Exécute le linter design OpenPencil (lint_document)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/export-code",
        &[(
            "post",
            "Export code déterministe multi-framework (codegen_export)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/import-figma",
        &[(
            "post",
            "Importe un fichier .fig local confiné vers un .op Git-friendly (op import:figma)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/design/raw",
        &[(
            "post",
            "Appel contrôlé d'un outil op-mcp spécifique (gardé par allowlist/denylist et read_only)",
        )],
    );

    // Exécution de commandes distantes Zero Trust (V1.7.0)
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/exec",
        &[
            (
                "get",
                "Liste l'historique audité des exécutions distantes (?task_id=&status=&limit=)",
            ),
            (
                "post",
                "Soumet une commande distante (exécution directe si read_only, sinon approbation humaine bloquante)",
            ),
        ],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/exec/{run_id}",
        &[(
            "get",
            "Détail d'une exécution distante avec sorties stdout/stderr redactées",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/exec/{run_id}/approve",
        &[(
            "post",
            "Approuve et exécute une commande en attente (rôle human obligatoire, usage unique, vérification command_sha256 & TTL)",
        )],
    );
    add_ops(
        &mut paths,
        "/v1/projects/{project_id}/exec/{run_id}/reject",
        &[(
            "post",
            "Refuse une commande en attente et annule la user_wait associée (rôle human obligatoire)",
        )],
    );
    add_ops(
        &mut paths,
        "/api/projects/{project_id}/exec",
        &[
            (
                "get",
                "Alias REST : liste l'historique audité des exécutions distantes",
            ),
            (
                "post",
                "Alias REST : soumet une commande distante Zero Trust",
            ),
        ],
    );
    add_ops(
        &mut paths,
        "/api/projects/{project_id}/exec/{run_id}",
        &[("get", "Alias REST : détail d'une exécution distante")],
    );
    add_ops(
        &mut paths,
        "/api/projects/{project_id}/exec/{run_id}/approve",
        &[(
            "post",
            "Alias REST : approuve et exécute (rôle human obligatoire)",
        )],
    );
    add_ops(
        &mut paths,
        "/api/projects/{project_id}/exec/{run_id}/reject",
        &[(
            "post",
            "Alias REST : refuse une exécution en attente (rôle human obligatoire)",
        )],
    );

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Trimtab API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Contrat HTTP JSON unique du moteur multi-projets Trimtab (4 piliers + MCP)."
        },
        "paths": Value::Object(paths)
    })
}

fn add_ops(paths: &mut Map<String, Value>, path: &str, ops: &[(&str, &str)]) {
    let mut item = Map::new();
    for (method, summary) in ops {
        item.insert((*method).to_string(), json!({ "summary": summary }));
    }
    paths.insert(path.to_string(), Value::Object(item));
}
