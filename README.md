<h1 align="center">
  <img src="docs/assets/hero-banner.webp" alt="Trimtab — Deterministic AI Agent Governance &amp; Code Graph Engine" width="100%">
</h1>

<p align="center">
  <strong>Trimtab garde vos agents IA (Claude, Cursor, Codex, Antigravity…) dans un flux déterministe : tâches, portes de preuve et validations humaines non contournables.</strong><br>
  Il leur sert le juste contexte au bon moment — graphe de code AST, mémoire vectorielle et vaults Obsidian — dans un binaire Rust léger, sans CDN, en local comme sur serveur souverain.
</p>

<p align="center">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-v1.20.0-8B5CF6?style=flat-square&labelColor=0B0B0D" alt="Version v1.20.0"></a>
  <a href="https://github.com/CloudToDoor/Trimtab-Community/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/CloudToDoor/Trimtab-Community/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0B0B0D" alt="État de la CI"></a>
  <img src="https://img.shields.io/badge/Rust-unsafe%20interdit-E2BC63?style=flat-square&logo=rust&logoColor=white&labelColor=0B0B0D" alt="Rust, unsafe interdit">
  <img src="https://img.shields.io/badge/MCP-52%20outils-8B5CF6?style=flat-square&labelColor=0B0B0D" alt="MCP, 52 outils">
  <img src="https://img.shields.io/badge/Docker-image%20non--root-E2BC63?style=flat-square&logo=docker&logoColor=white&labelColor=0B0B0D" alt="Image Docker non-root">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-PolyForm%20Noncommercial%201.0.0-E2BC63?style=flat-square&labelColor=0B0B0D" alt="PolyForm Noncommercial 1.0.0"></a>
  <a href="COMMERCIAL-LICENSE.md"><img src="https://img.shields.io/badge/usage%20commercial-licence%20dédiée-8B5CF6?style=flat-square&labelColor=0B0B0D" alt="Licence commerciale dédiée"></a>
  <a href="https://github.com/CloudToDoor/Trimtab-Community/discussions"><img src="https://img.shields.io/github/discussions/CloudToDoor/Trimtab-Community?style=flat-square&label=Discussions&color=8B5CF6&labelColor=0B0B0D" alt="GitHub Discussions"></a>
  <a href="https://cloudtodoor.fr"><img src="https://img.shields.io/badge/par-CloudToDoor.fr-FFFFFF?style=flat-square&labelColor=0B0B0D" alt="Par CloudToDoor"></a>
</p>

<p align="center">
  <a href="docs/decouvrir-trimtab.md">Comprendre en 3 min</a> ·
  <a href="docs/installation-locale-et-maison.md">Installer (PC / RPi / vieux PC)</a> ·
  <a href="docs/exploitation-faq-depannage.md">FAQ, Dépannage &amp; MAJ</a> ·
  <a href="#galerie">Galerie</a> ·
  <a href="#architecture--fonctionnement">Architecture</a> ·
  <a href="#recettes-pretes-a-copier">Recettes</a> ·
  <a href="#ecosysteme-cloudtodoor">CloudToDoor</a> ·
  <a href="#licence-securite--contributions">Licence</a>
</p>

## Par où commencer ?

> Que vous soyez **développeur**, **vibe codeur**, **étudiant** ou simplement curieux, ces trois guides vont droit au but :

| Vous voulez… | Guide |
|---|---|
| **Comprendre simplement** ce que fait Trimtab, ce qu'il change avec vos agents IA et comment il marche | 👉 [**Comprendre Trimtab en 3 minutes**](docs/decouvrir-trimtab.md) |
| **L'installer** sur votre PC, sur un **vieux PC / mini-PC maison** ou sur un **Raspberry Pi (`ARM64`)** | 👉 [**Installer en local ou sur un petit serveur maison**](docs/installation-locale-et-maison.md) |
| **Trouver une réponse**, résoudre un blocage, **mettre à jour**, **sauvegarder / restaurer** ou **tout supprimer** | 👉 [**FAQ, Dépannage, Mise à jour, Sauvegarde & Suppression**](docs/exploitation-faq-depannage.md) |

<a id="galerie"></a>
<p align="center">
  <img src="docs/captures/graphe-communautes.webp" alt="Graphe de code de Trimtab : 3 000 nœuds répartis en communautés nommées, rendus en WebGPU" width="100%">
  <br>
  <sub><em>Graphe de code vivant : 18 224 symboles extraits de quatre dépôts publics, 3 000 nœuds priorisés rendus en WebGPU, communautés Louvain nommées hors ligne.</em></sub>
</p>

<table>
  <tr>
    <td width="33%" valign="top">
      <img src="docs/captures/carte-vectorielle-code.webp" alt="Carte vectorielle du code projetée en UMAP 2D, territoires nommés et légende" width="100%">
      <br><sub><strong>Carte vectorielle</strong> — les embeddings du code projetés en UMAP 2D, voisinage k-NN et territoires nommés.</sub>
    </td>
    <td width="33%" valign="top">
      <img src="docs/captures/carte-vectorielle-bi-espace.webp" alt="Carte vectorielle Bi-Espace : code et notes Obsidian dans le même nuage" width="100%">
      <br><sub><strong>Bi-Espace</strong> — code et vaults Obsidian dans un même nuage : la dérive code ↔ doc se voit d'un coup d'œil.</sub>
    </td>
    <td width="33%" valign="top">
      <img src="docs/captures/carte-vectorielle-3d.webp" alt="Nuage vectoriel du code en UMAP 3D" width="100%">
      <br><sub><strong>Nuage 3D</strong> — la même carte en volume, navigable à la souris.</sub>
    </td>
  </tr>
</table>

<a id="demarrage-rapide"></a>
## Démarrage rapide

Seul prérequis : Docker (Desktop ou Engine + Compose).

```bash
git clone https://github.com/CloudToDoor/Trimtab-Community.git && cd Trimtab-Community
cp .env.example .env
docker compose up -d --build
```

Puis ouvrez `http://127.0.0.1:7420/` (interface) et branchez vos agents sur `http://127.0.0.1:7420/mcp`. Pas à pas détaillé, Windows compris : [Guide 5 minutes](#guide-5-minutes).

**Déployer pour de bon**, from scratch et durci par défaut : [`deploy/`](deploy/README.md).

| Cas | Commande |
|---|---|
| Essai local sans compiler | `docker compose -f deploy/compose/compose.yaml up -d --wait` |
| Machine distante (PC du réseau, VM Proxmox, VPS) | `ansible-playbook deploy/ansible/site.yml` ([rôle Ansible](deploy/ansible/README.md)) |
| Cluster Kubernetes | `helm install trimtab ./deploy/helm/trimtab -n trimtab --create-namespace` ([chart Helm](deploy/helm/trimtab/README.md), bâti sur le gabarit de [This-Is-Tobi](https://github.com/this-is-tobi/helm-charts)) |

---

> **Pourquoi « Trimtab » ?** Sur un navire ou un avion, le *trim tab* (compensateur) est une minuscule surface placée à l'arrière du gouvernail : un effort minime suffit à orienter toute la masse sans dérive. **Trimtab** joue ce rôle auprès de vos agents IA (Claude, Antigravity, Cursor, Codex, etc.) : un noyau procédural 100 % déterministe, léger et non contournable qui cadre le flux, prémâche le contexte juste-à-temps et garde l'humain aux commandes.
>
> **Conçu par [Thibaut CHOPPY](https://github.com/ThibautChoppy) dans le cadre de [CloudToDoor](https://cloudtodoor.fr)** — *Source-Available (double licence)* : **gratuit** pour tout usage privé, personnel, académique ou non commercial ([`PolyForm Noncommercial 1.0.0`](LICENSE)), **licence commerciale** requise pour tout usage professionnel ou en entreprise ([`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md)).

---

## En un coup d'œil

| Capacité | Détails clés |
|---|---|
| **1. Noyau Protocole Déterministe** | Machine à états (`triage → plan → execution → verification → clos` + `annulee`, `suspendue`, `en_attente_utilisateur`), profils déclaratifs extensibles (`doc`, `pilotage`, `leger`, `standard`, `critique`), portes vérifiées (`record_evidence`), boîte d'attentes humaine (`resolved` / `rejected`), reprise auditée de session (`takeover`), Inbox, interruptions Push/Pop, contexte JSON *Just-In-Time* (JIT) filtré et `list_tasks` compact par défaut. |
| **2. Graphe AST & Mémoire Sémantique** | Indexation incrémentale **Tree-sitter 9 langages** (Rust, TS, JS, Python, Go, C, C++, Java, C#) sans bind-mount de dépôt, **Qdrant** scopé par projet, pont **multi-vaults Obsidian**, visualiseur **WebGPU / WebGL2** 2D/3D (UMAP/PCA, communautés Louvain, onde d'impact, dérive Code ↔ Doc). |
| **3. Conseiller Cognitif & Tech Radar** | Strictement en lecture seule (`advisory_only: true`) : *Catching JiT Tests*, revue avocat du diable, triage Inbox, Catalogue de Ressources approuvées, veille technologique, gestion VRAM **LM Studio / Ollama** et découverte `/v1/models` **`llama.cpp` / OpenAI-compatible**. |
| **4. Réplication Multi-Forges (9 providers)** | Forgejo, GitHub, GitLab, Gitea, Codeberg, Bitbucket, Azure DevOps, Gogs, Generic Git — webhooks HMAC, clones éphémères `tmpfs`, garde-fou anti-force-push sur divergence. |
| **5. Studio Design Local-First (V1.6.0)** | Façade MCP compacte de **9 outils `design_*`** vers [`ZSeven-W/openpencil`](https://github.com/ZSeven-W/openpencil) (100 % Rust, `wgpu`, fichiers `.op` Git-first), double transport Live HTTP + Headless 0 Mo RAM, `read_only` par défaut. |
| **6. Exécution Distante Zero Trust (V1.7.0)** | Transport SSH Ed25519 durci (`*_FILE` uniquement, empreinte `known_host_fingerprint` épinglée), 3 classes (`read_only` / `write` / `privileged` `BECOME`), approbation humaine obligatoire avec `command_sha256`, TTL anti-rejeu et masquage anti-fuite des secrets. |
| **7. Édition, licence & rapport automatique (V1.8.1)** | Éditions `personal` (gratuite) et `commercial`, feature flags liés aux droits de licence, accueil en 4 étapes accepté par un humain, rapport de bug audité (secrets et données d'infrastructure masqués), vérifié et publié avec l'identité GitHub de l'utilisateur ; une faille part uniquement en *Security Advisory* privé. |
| **8. Réindexation suivie, incrémentale et administrable (V1.9.0 / V1.11.0)** | Jobs de fond sans bloquer le serveur (lots courts, `/healthz` hors verrou), `reindex_on_boot: false` par défaut, pré-contrôle `git ls-remote` sur `HEAD` + empreinte des filtres (`skipped_unchanged: true`), tolérance `codegraph.optional: true`, purge des curseurs orphelins, SSE, métriques `/metrics` par dépôt et administration auditée. |
| **9. Déploiements from scratch durcis (V1.10.0)** | Trois chemins prêts à l'emploi et rejoués en CI ([`deploy/`](deploy/README.md)) : Docker Compose local sans compilation, rôle Ansible distant (HTTPS Caddy optionnel + sauvegarde systemd) et chart Helm Kubernetes (PSA `restricted`, NetworkPolicies), avec image `ghcr.io` (SBOM + provenance) et chart OCI. |
| **10. Sobriété MCP, cycle de vie étendu, packs à chaud & onboarding (V1.11.0 / V1.11.1)** | `list_tasks` compact par défaut, `get_task_context` avec règles toujours actives et filtrage par domaines, `claim_task(takeover: true)`, `reject_wait`, `cancel_task` (`annulee`), profils `doc`/`pilotage`, overlay éditable sans toucher `/config/packs:ro`, import direct `.yaml` / `pack/` dans l'UI (contrôle zéro-secret D010), `SIGHUP`, `trimtab reload-packs`, et **kit complet d'onboarding projet** (Bootstrap v2 Tour 0, pré-prompt IA, scripts Bash/PowerShell `--git-dir` hors cloud + Compose `git-sync` distant, prompt **Check Total / Preflight**). |
| **11. Vault Git natif, `trimtab init --remote`, annotations MCP & ergonomie (V1.12.0)** | **Vaults Obsidian Git natifs** dans `pack.yaml` (`vaults[].git_url`, `branch`, `token_env` via `*_FILE`, `subdir`, clones éphémères `EphemeralWorkspace` + cache SQLite WAL `<1 ms`, `refresh=true`, indexation Qdrant sans sidecar `git-sync`), **CLI `trimtab init --remote <url>`** (bootstrap dépôt code, vault `--git-dir` hors cloud, pack YAML et scripts sync), **`ToolAnnotations` MCP explicites sur 100 % des outils**, **projet par défaut configurable** + noms humains lisibles + écran de connexion épuré, et **résolution automatique du nœud racine** dans `design_screenshot`. |
| **12. Compagnon local `trimtab-sync` (V1.13.0 – V1.17.0, D022)** | **1 seul binaire léger Rust (`trimtab-sync`)** remplaçant toutes les tâches planifiées Windows en usage Trimtab déporté : icône **System Tray Windows** + démarrage HKCU sans UAC (zéro console flash), **UI Web locale Apple HIG** (`127.0.0.1:7421`, 0 CDN, SSE, défense CSRF/Host/Origin), authentification OIDC Zitadel JWT Profile (`*_FILE`), gestion unifiée des **Vaults Obsidian (`--git-dir` hors cloud) et dépôts Git code** (*file watcher* debouncé + zéro force-push D013) et notification `?refresh=true`. Binaires `.exe` Windows et Linux publiés dans les GitHub Releases. |
| **13. Rôle OIDC `viewer` lecture seule, *fail-closed* & socle OSS étanche (V1.18.0 – V1.18.1)** | Rôle OIDC strict **`viewer`** (`TRIMTAB_OIDC_VIEWER_ROLE`, défaut `viewer`) : accès complet en lecture sur l'UI, l'API et le MCP (`readOnlyHint: true` filtré sur `tools/list` et `tools/call`), `HTTP 403` sur toute mutation ; mode OIDC ***fail-closed*** (`HTTP 403 oidc_role_required` si aucun rôle reconnu) + support Zitadel Machine User (`userinfo` cache 30 s) ; alignement du scoping OIDC `sub:` sur `claim_task` ; édition publique **Trimtab-Community** 100 % agnostique et étanche. |
| **14. Hybrid Search FTS5 + RRF & Vault sans perte (V1.19.0, D029)** | Consommation du socle partagé [`trimtab-retrieval`](https://github.com/CloudToDoor/Trimtab-Library) (`v0.3.0`, `Apache-2.0 OR MIT`) : découpage Markdown glissant sans perte (`start_line..=end_line`, `section_path`, frontmatter YAML & pondération d'autorité), tables SQLite **FTS5/BM25** (`code_symbols_fts`, `vault_chunks_fts` opérationnel même en `docs_embeddings: off`), fusion parallèle **Reciprocal Rank Fusion (RRF)** avec Qdrant et filtres structurés Niveau 6 sur `memory_search` MCP & HTTP (`repo_id`, `vault_id`, `vault_role`, `language`, `path_prefix`, `doc_type`, `include_superseded`). |
| **15. Graphe AST précis 5 paliers, ponts persistés, timeline & évals (V1.20.0, D029)** | Résolution AST à 5 niveaux de confiance (`exact`, `same_file`, `imported`, `unique_name`, `ambiguous` exclu des faux appelants), ponts inter-dépôts persistés (`code_cross_edges`) traversés par `graph_impact` et `graph_blast_radius`, liens tâche ↔ symbole (`task_symbol_links`), **4 nouveaux outils MCP lecture seule** (`graph_blast_radius`, `graph_semantic_drift`, `graph_bridges`, `knowledge_timeline` → **52 outils MCP**) compatibles OIDC `viewer`, routes HTTP OpenAPI 3.1 dédiées et banc d'évaluation retrieval déterministe (`Recall@5 = 0.950`, `MRR = 0.925`, `0 %` fuite `superseded`). |

---

<a id="apercu-de-linterface"></a>
## Aperçu de l'interface embarquée (0 CDN · temps réel SSE)

Toutes les captures viennent d'une instance de démonstration locale : tâches fictives, dépôts publics (axum, rusqlite, le SDK MCP Rust et Trimtab lui-même) et documentation de ce dépôt en guise de vault.

### Poste de pilotage, tâches et validations humaines
*Interface inspirée des Human Interface Guidelines d'Apple, en noir, blanc, or et violet : palette de commandes `⌘K`, suivi temps réel (« En direct »), indicateurs instantanés, thème sombre et thème clair.*

<p align="center">
  <img src="docs/captures/cockpit.webp" alt="Poste de pilotage de Trimtab : indicateurs, validations à traiter en priorité et activité récente" width="100%">
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/captures/taches.webp" alt="Tableau des tâches par état, de triage à clos" width="100%">
      <br><sub><strong>Tâches</strong> — un tableau par état, de <code>triage</code> à <code>clos</code>, avec profil et session propriétaire.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/captures/fiche-tache.webp" alt="Fiche d'une tâche : portes de preuve, règles actives et paquet de contexte" width="100%">
      <br><sub><strong>Fiche de tâche</strong> — portes de preuve, règles actives et contexte servi à l'agent, étape par étape.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/captures/attentes-inbox.webp" alt="Boîte d'attentes bloquantes et boîte de capture" width="100%">
      <br><sub><strong>Attentes &amp; Inbox</strong> — seul un humain résout une attente bloquante ; les demandes annexes sont capturées sans casser le flux.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/captures/executions.webp" alt="Exécutions distantes : approbation humaine d'une commande privilégiée avec son empreinte SHA-256" width="100%">
      <br><sub><strong>Exécutions distantes</strong> — une commande privilégiée attend l'approbation d'un humain, liée à son empreinte SHA-256.</sub>
    </td>
  </tr>
</table>

### Graphe de code — lentilles, onde d'impact et recherche sémantique
*Rendu instancié WebGPU avec repli WebGL2, sans CDN, plafond réglable de 400 à 35 000 nœuds : communautés Louvain, enveloppes convexes, nommage TF-IDF hors ligne, six lentilles d'architecture et onde d'impact. À la souris comme au doigt : un doigt déplace ou fait tourner la vue, deux doigts zooment.*

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/captures/graphe-recherche-semantique.webp" alt="Graphe de code avec le panneau Réglages : recherche sémantique, filtres par dépôt, type de symbole et langage" width="100%">
      <br><sub><strong>Recherche &amp; filtres</strong> — recherche instantanée ou sémantique, filtres par dépôt, type de symbole et langage.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/captures/graphe-onde-impact.webp" alt="Onde d'impact d'un symbole : appelants, dépendances et tests touchés" width="100%">
      <br><sub><strong>Onde d'impact</strong> — appelants, dépendances et tests touchés par un symbole, avant de modifier le code.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/captures/graphe-couverture.webp" alt="Lentille Couverture du graphe : symboles documentés, testés ou non couverts" width="100%">
      <br><sub><strong>Lentille « Couverture »</strong> — ce qui est documenté, testé, ou ni l'un ni l'autre.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/captures/graphe-3d.webp" alt="Vue orbitale 3D du graphe de code" width="100%">
      <br><sub><strong>Vue orbitale 3D</strong> — le même graphe en volume.</sub>
    </td>
  </tr>
</table>

### Carte vectorielle & télescope sémantique
*Les embeddings du modèle de votre choix (4 096 dimensions ici) projetés en UMAP ou PCA, en 2D comme en 3D. Le télescope projette une requête en langage naturel et allume ses plus proches voisins, code **et** documentation.*

<p align="center">
  <img src="docs/captures/carte-vectorielle-telescope.webp" alt="Télescope sémantique : la requête « masquer les secrets dans la sortie des commandes » et ses plus proches voisins, code et documentation" width="100%">
  <br>
  <sub><em>Requête « masquer les secrets dans la sortie des commandes » : le code et la documentation qui en parlent s'allument ensemble.</em></sub>
</p>

### Mémoire hybride, conseiller et veille
*Trois aides strictement en lecture seule (`advisory_only: true`) : l'IA suggère, l'humain décide. Sans modèle configuré, le conseiller reste déterministe.*

<table>
  <tr>
    <td width="33%" valign="top">
      <img src="docs/captures/memoire-vaults.webp" alt="Mémoire hybride : question posée aux notes du vault et au code, avec extraits et scores" width="100%">
      <br><sub><strong>Mémoire &amp; vaults</strong> — une question, des extraits du vault et du code classés par similarité.</sub>
    </td>
    <td width="33%" valign="top">
      <img src="docs/captures/conseiller-tests-jit.webp" alt="Conseiller : plan de tests juste-à-temps pour une tâche" width="100%">
      <br><sub><strong>Conseiller</strong> — tests juste-à-temps, avocat du diable, contradictions du vault, brief de reprise, triage de l'Inbox.</sub>
    </td>
    <td width="33%" valign="top">
      <img src="docs/captures/veille-tech.webp" alt="Veille : catalogue de ressources approuvées et découvertes à trier" width="100%">
      <br><sub><strong>Veille &amp; Tech Radar</strong> — catalogue approuvé et découvertes à trier : ressource, tâche ou ignorer.</sub>
    </td>
  </tr>
</table>

### Studio Design OpenPencil headless
*OpenPencil v0.9.3 embarqué dans l'image Docker : mode headless, lecture seule par défaut, aucun port ouvert (voir la recette F dans [Recettes prêtes à copier](#recettes-pretes-a-copier)).*

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/captures/cockpit-studio-design.webp" alt="Carte Studio Design du poste de pilotage en mode headless : OpenPencil 0.9.1, lecture seule" width="100%">
      <br><sub><strong>État du studio</strong> — mode, version détectée et fichiers du projet, sans ouvrir de port.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/captures/studio-design-rendu.png" alt="Rendu d'un fichier .op produit par l'outil design_screenshot, sans écran ni carte graphique" width="100%">
      <br><sub><strong>Rendu réel</strong> — un fichier <code>.op</code> rendu par <code>design_screenshot</code> dans le conteneur, sans écran ni carte graphique.</sub>
    </td>
  </tr>
</table>

### Licence & confiance (V1.8.1)
*L'édition, les feature flags et les rapports automatiques sont visibles au même endroit. En édition personnelle, les interrupteurs du rapport automatique sont verrouillés.*

<p align="center">
  <img src="docs/captures/licence-confiance.webp" alt="Vue Licence et confiance : édition personnelle, feature flags verrouillés, modules et rapports automatiques" width="100%">
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/captures/accueil-rapport-automatique.webp" alt="Accueil du premier lancement, étape 3 sur 4 : le rapport automatique et ses garanties" width="100%">
      <br><sub><strong>Accueil du premier lancement</strong> — quatre étapes qui annoncent la condition de l'édition personnelle. Seul un humain peut accepter.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="docs/captures/rapport-detail.webp" alt="Détail d'un rapport automatique : contrôles d'audit, corps de l'issue et publication" width="100%">
      <br><sub><strong>Rapport audité</strong> — contrôles passés, corps de l'issue tel qu'il sera publié, puis confirmation de l'URL.</sub>
    </td>
  </tr>
</table>

### Thème clair et téléphone
*Le thème clair repose sur les mêmes jetons de design que le thème sombre. Sur téléphone, le menu passe en tiroir et le graphe se manipule au doigt.*

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/captures/cockpit-clair.webp" alt="Poste de pilotage en thème clair" width="100%">
    </td>
    <td width="50%" valign="top">
      <img src="docs/captures/graphe-communautes-clair.webp" alt="Graphe de code en thème clair" width="100%">
    </td>
  </tr>
</table>

<table>
  <tr>
    <td width="25%" valign="top"><img src="docs/captures/mobile-cockpit.webp" alt="Poste de pilotage sur téléphone" width="100%"></td>
    <td width="25%" valign="top"><img src="docs/captures/mobile-graphe.webp" alt="Graphe de code sur téléphone, lentille Communautés" width="100%"></td>
    <td width="25%" valign="top"><img src="docs/captures/mobile-taches.webp" alt="Tâches sur téléphone" width="100%"></td>
    <td width="25%" valign="top"><img src="docs/captures/mobile-licence.webp" alt="Licence et confiance sur téléphone" width="100%"></td>
  </tr>
</table>

---

<a id="architecture--fonctionnement"></a>
## Architecture & fonctionnement

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Architecture globale de Trimtab : moteur Rust déterministe, quatre piliers, MCP et Zero Trust" width="100%">
</p>

### Cycle de vie déterministe & portes humaines non contournables

```mermaid
flowchart LR
    T["triage"] --> P["plan"]
    P -->|"portes: plan_valide + user_wait"| E["execution"]
    E -->|"portes: fmt, clippy, tests"| V["verification"]
    V -->|"portes: push, docs, validation"| C["clos"]

    E -. "interruption urgente" .-> S["suspendue (Push/Pop)"]
    S -. "reprise" .-> E

    E -. "write / BECOME / décision" .-> W["en_attente_utilisateur"]
    W -->|"approbation rôle human uniquement (OIDC/JWKS)"| E

    style W fill:#1A1400,stroke:#E2BC63,color:#F6E3A8
    style C fill:#150F2E,stroke:#8B5CF6,color:#E9E3FF
```

### Séquence Agent IA ↔ Trimtab MCP ↔ Opérateur Humain

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Agent IA (Claude / Cursor / Antigravity)
    participant MCP as Trimtab MCP (POST /mcp)
    participant DB as SQLite WAL + Qdrant
    participant Human as Opérateur Humain (UI / OIDC)

    Agent->>MCP: claim_task + get_task_context (JIT)
    MCP->>DB: Charge règles, portes suivantes, AST & mémoire scopés
    DB-->>MCP: Paquet JSON compact
    MCP-->>Agent: Contexte exact de l'étape courante

    Agent->>MCP: exec_run (write / become: true) ou open_wait
    MCP->>DB: Crée user_wait bloquante + empreinte command_sha256
    MCP-->>Human: Événement temps réel SSE (badge BECOME / attente)

    Note over Agent,MCP: Un acteur de rôle "agent" reçoit HTTP 403 s'il tente d'auto-approuver.

    Human->>MCP: Approbation cryptographique (rôle human)
    MCP->>DB: Vérifie SHA-256 + TTL + usage unique atomique
    MCP-->>Agent: Résultat vérifié, secrets masqués
```

---

<a id="guide-5-minutes"></a>
## Guide 5 minutes (sans connaître Docker, OpenBao ni Zitadel)

### Étape 1 — Prérequis (1 seule installation)
Installez **Docker Desktop** (Windows/macOS) ou **Docker Engine + Compose** (Linux). Aucune installation de Rust n'est nécessaire.

### Étape 2 — Démarrer Trimtab en 1 commande
À la racine du dépôt :

```powershell
# 1. Copier la configuration par défaut (mode solo local)
Copy-Item .env.example .env

# 2. Construire et démarrer Trimtab + Qdrant
docker compose up -d --build
```

*(Sous Linux/macOS : `cp .env.example .env && docker compose up -d --build`.)*

### Étape 3 — Vérifier que tout est vert
```powershell
# Auto-diagnostic complet en 1 commande (Linux/macOS : docker compose exec -T trimtab trimtab doctor)
.\trimtab.cmd doctor
```

Points d'accès immédiats :
- **Interface Web (Poste de pilotage & Admin)** : `http://127.0.0.1:7420/`
- **Santé JSON** : `http://127.0.0.1:7420/healthz`
- **Métriques Prometheus / VictoriaMetrics** : `http://127.0.0.1:7420/metrics`
- **Contrat OpenAPI 3.1** : `http://127.0.0.1:7420/openapi.json`
- **Endpoint MCP HTTP (52 outils agents IA, annotés `ToolAnnotations` + filtrage `viewer`)** : `http://127.0.0.1:7420/mcp`

Au premier lancement, l'interface affiche l'accueil en 4 étapes (édition, conditions d'usage, rapport automatique). Un humain l'accepte une fois ; il se relit ensuite depuis la vue **Licence & confiance**.

### Étape 4 — Créer votre premier projet en 10 secondes (UI Web ou CLI + Vault Obsidian)
- **Depuis l'UI Web (sans éditer de YAML)** : ouvrez `http://127.0.0.1:7420/`, cliquez sur **+ Projet** (**Projets & Setup**), suivez le parcours guidé en 6 étapes (gouvernance, règles sécurité, dépôts Git, vaults Obsidian, catalogue de ressources, inférence LM Studio/Ollama/OpenAI) avec validation live et rechargement à chaud, puis copiez en 1 clic `AGENTS.md` / `CLAUDE.md` et le snippet MCP.
- **Depuis la CLI avec Vault Projet Obsidian prêt à ouvrir** :
```powershell
# Instancie .env, packs/mon-projet/ ET un Vault Obsidian complet (templates/project-vault/)
docker compose --profile dev run --rm trimtab-dev cargo run -- init --project mon-projet --name "Mon Projet" --vault ./mon-vault-obsidian
```
Ouvrez ensuite `./mon-vault-obsidian` dans Obsidian (*Ouvrir un dossier comme coffre*).

---

<a id="recettes-pretes-a-copier"></a>
## Recettes prêtes à copier

### A. Activer l'authentification OIDC / Zitadel (Web PKCE + rôles `human`/`agent`/`viewer`)
1. Dans **Zitadel** (ou Keycloak / tout IdP OIDC standard), créez un projet avec les rôles `human`, `agent` et (optionnellement) `viewer` (lecture seule stricte), et une application **User Agent (PKCE)** :
   - **Redirect URI** : `https://<votre-trimtab>/auth/callback` (ou `http://127.0.0.1:7420/auth/callback` en local)
   - Activez **Access Token JWT** et l'inclusion des rôles (`urn:zitadel:iam:org:project:roles`).
2. Dans `.env` :
   ```env
   TRIMTAB_OIDC_ISSUER=https://auth.votre-domaine.tld
   TRIMTAB_OIDC_CLIENT_ID=<client_id_pkce>
   TRIMTAB_OIDC_ROLE_CLAIM=urn:zitadel:iam:org:project:roles
   TRIMTAB_OIDC_HUMAN_ROLE=human
   TRIMTAB_OIDC_AGENT_ROLE=agent
   TRIMTAB_OIDC_VIEWER_ROLE=viewer
   ```
3. Redémarrez (`docker compose up -d`) et vérifiez avec `.\trimtab.cmd doctor`.
   - L'UI bascule automatiquement sur **« Se connecter (OIDC PKCE) »** et l'option CLI `--as-human` en écriture SQLite directe est verrouillée automatiquement.

### B. Secrets OpenBao / Docker secrets (`*_FILE`), Multi-Vaults & Qdrant externe
- **Secrets `*_FILE`** : montez votre répertoire de secrets en lecture seule via `TRIMTAB_SECRETS_DIR=/chemin/secrets` (`/run/secrets:ro`). Pour toute variable `MON_SECRET`, Trimtab lit `MON_SECRET_FILE` en priorité.
- **Multi-vaults Obsidian & lecture MCP sécurisée** : montez vos vaults via `TRIMTAB_VAULT_DIR=/chemin/vaults` (`/vault:ro`), déclarez `vaults:` (`[{ id, name, path, role }]`) dans `pack.yaml`, puis :
  ```bash
  curl -X POST http://127.0.0.1:7420/v1/projects/<projet>/memory/index-vault -H "Content-Type: application/json" -d '{"all": true}'
  curl "http://127.0.0.1:7420/v1/projects/<projet>/vault/list?vault_id=principal&prefix=01-Plan"
  curl "http://127.0.0.1:7420/v1/projects/<projet>/vault/read?vault_id=principal&path=00-Accueil.md"
  ```
- **Qdrant externe** :
  ```bash
  TRIMTAB_QDRANT_URL=http://qdrant-externe:6333 \
    docker compose --profile external-qdrant up -d trimtab-external-qdrant
  ```
- **Instances isolées sur la même machine** : aucun `container_name` figé. Donnez un nom de projet Compose et un port à chaque instance :
  ```bash
  TRIMTAB_PORT=7422 docker compose -p trimtab-test up -d
  ```
  Sous PowerShell : `$env:TRIMTAB_PORT = "7422"; docker compose -p trimtab-test up -d`.

### C. Graphe AST + Qdrant, Catalogue de Ressources & Tech Radar
```bash
# Ré-indexer tous les dépôts ayant codegraph.enabled: true : réponse immédiate avec un job_id (202)
curl -X POST http://127.0.0.1:7420/v1/projects/<projet>/graph/reindex -H "Content-Type: application/json" -d '{"all": true}'
# Suivre le job (aussi en MCP : graph_reindex_status / graph_reindex_cancel, et en direct par le flux SSE)
curl "http://127.0.0.1:7420/v1/projects/<projet>/graph/reindex/jobs/<job_id>"
# Attendre la fin du job dans un script (ancien comportement synchrone)
curl -X POST http://127.0.0.1:7420/v1/projects/<projet>/graph/reindex -H "Content-Type: application/json" -d '{"all": true, "wait": true}'

# Recherche AST ou sémantique filtrée (aussi en MCP : graph_search / graph_semantic_search)
curl "http://127.0.0.1:7420/v1/projects/<projet>/graph/search?q=token&language=rust&path_prefix=src/security/"
curl "http://127.0.0.1:7420/v1/projects/<projet>/graph/semantic-search?q=verification%20jwt&language=rust"

# Scan Tech Radar en lecture seule (advisory_only: true)
curl -X POST http://127.0.0.1:7420/v1/projects/<projet>/radar/scan -H "Content-Type: application/json" -d '{}'
```

**Réindexation suivie, incrémentale et administrable (V1.9.0 / V1.11.0).** Chaque réindexation est un job de fond : un seul à la fois sur l'instance, lecture et analyse hors verrou sur un nombre borné de fils, écritures en lots courts. Le serveur reste disponible pendant le travail, `/healthz` compris. Depuis la V1.11.0, `reindex_on_boot` vaut `false` par défaut (aucune charge au redémarrage), un pré-contrôle `git ls-remote` sur `HEAD` (combiné à l'empreinte des motifs `ignore_patterns`) court-circuite tout dépôt inchangé sans clonage (`skipped_unchanged: true`, contournable avec `force: true`), les curseurs orphelins des dépôts retirés sont purgés, les dépôts marqués `codegraph.optional: true` n'empêchent pas `last_success`, et `/metrics` expose `trimtab_reindex_repo_last_success_timestamp` et `trimtab_reindex_repo_errors_total`.

### D. Inférence locale LM Studio / Ollama / `llama.cpp` & gestion automatique VRAM (opt-in)
Trimtab fonctionne 100 % sans LLM (`off`). Pour activer embeddings ou Conseiller avec un serveur local (LM Studio `:1234/v1`, Ollama `:11434`, `llama.cpp` / OpenAI-compatible `:8080/v1` — avec découverte automatique `/v1/models` en repli sur `404` depuis la V1.11.0), activez en option la gestion VRAM anti-OOM dans `packs/<projet>/inference.yaml` :
```yaml
auto_manage_models: true   # défaut false (préserve les serveurs partagés)
exclusive_vram: true       # décharge les autres instances avant chargement
context_length: 8192       # LM Studio context_length / Ollama num_ctx
flash_attention: true      # LM Studio v1
```

### E. Temps réel SSE, Sauvegarde atomique & Monitoring Prometheus
- **SSE temps réel** : `GET /v1/projects/{project_id}/events` (heartbeat 25 s, reconnexion auto, compatible OIDC).
- **Sauvegarde à chaud** : `VACUUM INTO` + `PRAGMA integrity_check` + SHA-256 + instantané JSON portable (`trimtab backup` / `trimtab restore` ou `/v1/admin/backup/*`). Depuis la V1.8.1, l'instantané JSON porte aussi l'état d'instance (conditions acceptées, feature flags, rapports) ; cette section est réservée au groupe administrateur.
- **Prometheus / VictoriaMetrics** : scrapez `GET /metrics` (`trimtab_up`, `trimtab_tasks_total`, `trimtab_waits_open`, `trimtab_code_symbols`, `trimtab_exec_runs_total`, `trimtab_sqlite_db_bytes`, etc.). Depuis la V1.9.0 : `trimtab_reindex_running`, `trimtab_reindex_progress_ratio{project,repo,phase}`, `trimtab_reindex_files_done` / `_total`, `trimtab_reindex_last_success_timestamp`, `trimtab_reindex_duration_seconds`, `trimtab_reindex_errors_total` et l'histogramme `trimtab_embeddings_request_duration_seconds`.

### F. Studio Design local-first OpenPencil (`ZSeven-W/openpencil` v0.9.x, MIT — V1.6.0)
Activez `packs/<projet>/design.yaml` (modèle : `packs/default/design.example.yaml`) pour piloter vos fichiers `.op` / `.fig` via **9 outils MCP `design_*`** (`read_only: true` par défaut, confinement disque anti-traversal, double transport Live HTTP + Headless 0 Mo RAM, `record_evidence` SHA-256 automatique).

#### Mode headless dans l'image Docker (V1.8.0)
L'image embarque **OpenPencil v0.9.3** (`/usr/local/bin/openpencil-desktop` et `/usr/local/bin/op`) : aucun port ouvert, aucun jeton, aucun processus au repos. Chaque appel lance `openpencil-desktop --mcp <fichier.op>` (stdio) sous l'utilisateur `trimtab` (uid 10001).
- **Activation** : bloc « headless en conteneur » de `packs/default/design.example.yaml` (`enabled: true`, `workspace_roots: ["/design/<projet>"]`, `mcp_url: "auto"`, `read_only: true`) et volume monté sur `/design`. En `auto`, l'absence de `~/.openpencil/.op-mcp-port` fait basculer directement en headless, sans essai réseau.
- **Contrôle** : `design_status` renvoie `state: "headless"`, la version détectée et la raison ; `/healthz` (`design.projects[].state`, `version`) et `trimtab doctor` (`projet:headless(ro, openpencil 0.9.3)`) affichent le même mode.
- **Rendu sans GPU ni écran** : `design_screenshot` passe par Mesa llvmpipe (EGL *surfaceless*). Paquets ajoutés au runtime : `libfontconfig1`, `fonts-dejavu-core`, `libegl1`, `libgl1-mesa-dri`.
- **Runtime Debian 13 (trixie)** : les binaires OpenPencil exigent glibc ≥ 2.39.
- **Image sans studio** : `docker build --build-arg WITH_OPENPENCIL=false .` (ni OpenPencil, ni bibliothèques GL).
- **Empreintes vérifiées au build** (`sha256sum -c`, le build échoue en cas d'écart) :

  | Archive (release `v0.9.3`) | SHA-256 |
  |---|---|
  | `openpencil-desktop-linux-x86_64.tar.gz` | `1fd0578b0affc019af207d10b20ab0f8ce18bb0e76c57b06ec62d0153839d002` |
  | `op-cli-linux-x86_64.tar.gz` | `66c6098f38f5fe79f06cdaf5994f82bd3ad3733b88a6b1a8c582b043601dac0b` |

- **Monter de version OpenPencil** :
  1. Télécharger les deux archives de la nouvelle release et calculer leurs empreintes (`sha256sum *.tar.gz`), en les comparant aux sommes publiées par le projet si disponibles.
  2. Mettre à jour `OPENPENCIL_VERSION`, `OPENPENCIL_DESKTOP_SHA256` et `OPENPENCIL_CLI_SHA256` en tête du `Dockerfile` (et ce tableau).
  3. Reconstruire puis vérifier : `docker build --target openpencil-check .` (essai réel `design_list_files`, `design_inspect`, `design_lint`, `design_screenshot` sous l'uid 10001), puis `docker run --rm --entrypoint op <image> --version`.
- **Licence** : MIT, texte copié dans l'image sous `/usr/share/doc/openpencil/` (voir aussi `NOTICE`).

### G. Exécution de commandes distantes Zero Trust (`exec.yaml` — V1.7.0)
Désactivée par défaut (*fail-closed*, modèle : `packs/default/exec.example.yaml`) :
- Clé SSH Ed25519 chargée exclusivement via `<VAR>_FILE` en fichier éphémère `0600` (`tmpfs`), `StrictHostKeyChecking=yes` + empreinte `known_host_fingerprint` épinglée ;
- Politique à 3 classes (`read_only`, `write`, `privileged` `BECOME / sudo -n`) avec approbation humaine obligatoire, `command_sha256`, TTL anti-rejeu et masquage automatique des secrets sur `stdout`/`stderr`.

### H. Édition, feature flags & rapport automatique (V1.8.1)

Au premier lancement, l'interface présente un **accueil en 4 étapes** : bienvenue, édition, rapport automatique, acceptation. Seul un humain peut l'accepter (`POST /v1/system/onboarding/accept`) ; un agent reçoit un refus.

| Édition (`TRIMTAB_EDITION`) | Rapport automatique des bugs de Trimtab | Signalement des failles |
|---|---|---|
| `personal` (défaut, gratuit) | **Obligatoire**, verrouillé | **Obligatoire**, en privé |
| `commercial` | Coupé par défaut, activable par le groupe `administrateur` | Idem, réglage séparé |

- **Audité, vérifié, documenté** : l'agent appelle l'outil MCP `report_trimtab_issue`. Trimtab masque les secrets puis retire les données d'infrastructure (adresses IP et MAC, noms d'hôte, e-mails, noms de compte), exige une reproduction et la version en service, écarte les doublons (empreinte SHA-256), applique des quotas et rédige l'issue. Ce filtre est une défense en profondeur, pas une garantie : un détail privé sans forme reconnaissable (un nom propre dans une phrase) peut lui échapper. Dans le mode par défaut, l'agent reçoit le rapport masqué et le relit avant de le publier.
- **Publié avec l'identité GitHub de l'utilisateur** : par défaut, l'agent publie lui-même avec la commande `gh` fournie, puis appelle `confirm_trimtab_report` ; l'instance ne détient alors aucun jeton. Si vous confiez votre propre jeton à l'instance (`TRIMTAB_GITHUB_TOKEN_FILE`), elle publie à la place de l'agent. Aucun jeton du mainteneur n'existe nulle part.
- **Faille de sécurité** : `kind=security` part **uniquement** en GitHub Security Advisory privé ; une URL d'issue publique est refusée, et une faille déclarée comme bug est requalifiée vers le canal privé.
- **Obligation visible par l'agent** : `instructions` du handshake MCP et règles `trimtab.self_report.*` (niveau `must`) dans chaque paquet `get_task_context`.
- **Feature flags** (`GET /v1/system/licence`, `PUT /v1/system/flags/{clé}`) : catalogue statique évalué selon l'édition, les droits de licence (`TRIMTAB_LICENSE_ENTITLEMENTS`, `*` par défaut) et les surcharges du groupe administrateur. Les modules `module.exec`, `module.design`, `module.forge` et `module.radar` portent un droit de licence : hors licence, l'API répond `402`, le MCP et la CLI refusent.
- **Groupe administrateur** : `TRIMTAB_ADMIN_GROUP` (défaut `administrateur`), lu dans le claim `TRIMTAB_OIDC_GROUPS_CLAIM` (défaut `groups`) ou dans les rôles OIDC. Sans OIDC (poste local), tout humain est administrateur et le rôle (humain ou agent) est déclaré par l'appelant, sans preuve : ce mode convient à un poste mono-utilisateur. La garantie « un humain seulement » (acceptation de l'accueil, feature flags) ne vaut qu'avec OIDC (recette A).
- **Licence déclarée** (`TRIMTAB_LICENSEE`, `TRIMTAB_LICENSE_ID`, `TRIMTAB_LICENSE_EXPIRES_AT`) : validée au démarrage (une valeur inconnue arrête le serveur, l'échéance est appliquée), mais non vérifiée cryptographiquement en V1.8.1 (`verification: declared`). La licence signée viendra se brancher sur le même trait `LicenseProvider`.

### I. Sobriété MCP, cycle de vie étendu & administration de packs à chaud (V1.11.0)
- **Sobriété MCP** : `list_tasks` renvoie par défaut un résumé léger (`TaskSummary` sans `description`, avec `open_waits_count` ; `detail: "full"` ou `--full` pour la vue complète). `get_task_context` remonte toujours les règles actives (`stages: ["*"]`, `profiles: ["*"]`, `always: true`) et filtre `context_bundle` par profil et domaines (aucun symbole code hors sujet sur les cartes `doc` / `pilotage`).
- **Cycle de vie complet** : reprise auditée d'une tâche à session morte (`claim_task` avec `takeover: true`, `takeover_reason` et `expected_version`), refus d'attente utilisateur (`reject_wait` / statut `rejected` exposé dans `recent_wait_outcomes`), clôture propre d'un doublon ou d'une annulation (`cancel_task` / état terminal `annulee` avec `close_reason` et `duplicate_of`), et profils déclaratifs extensibles dans `protocols.yaml` (avec `doc` et `pilotage` intégrés).
- **Packs rechargeables à chaud (`human` uniquement, D010)** : `POST /v1/admin/packs/reload?dry_run=true` avec diff SHA-256, signal `SIGHUP` (Unix), CLI `trimtab reload-packs`, mode **overlay éditable** (`POST .../pack/promote-overlay` / `DELETE .../pack/overlay`) sans modifier `/config/packs:ro`, endpoints granulaires `GET/PUT .../pack/files/{file}`, et **import direct `.yaml` / dossier `pack/`** dans l'UI Projets & Setup (`POST /v1/admin/projects/parse-yaml`) avec validation live et contrôle zéro-secret D010.

### J. Trimtab déporté, Vault Git natif, compagnon `trimtab-sync`, rôle `viewer` & gouvernance SemVer (V1.12.0 – V1.18.0)
- **Vault Git natif (`vaults[].git_url`)** : synchronisez directement un dépôt Git de notes Obsidian sans sidecar (`branch`, `token_env` via `*_FILE`, `subdir`, cache SQLite WAL `< 1 ms` et rafraîchissement `?refresh=true`). Initialisation en une commande via `trimtab init --remote <url> --project <id>`.
- **Compagnon poste `trimtab-sync`** : téléchargez `trimtab-sync-windows-x86_64.exe` (ou `trimtab-sync-linux-x86_64`) depuis les [GitHub Releases](https://github.com/CloudToDoor/Trimtab-Community/releases/latest) pour piloter vos vaults `--git-dir` et dépôts Git en System Tray + UI locale (`http://127.0.0.1:7421/`, démarrage auto HKCU sans UAC, zéro fenêtre console, renouvellement OIDC Zitadel JWT Profile via `*_FILE` avec tolérance de dérive d'horloge), migrer vos anciennes tâches Windows `TrimtabVaultSync-*` en 1 clic et notifier automatiquement votre Trimtab distant.
- **Notification de mise à jour dans l'UI (V1.14.0)** : l'interface consulte `GET /v1/system/update-check` (cache serveur 6 h, zéro requête en environnement *air-gapped* avec `TRIMTAB_DISABLE_UPDATE_CHECK=1`) et affiche une pastille discrète dès qu'une nouvelle version stable est publiée, avec lien direct vers la release et commandes de mise à jour.
- **Rôle OIDC `viewer` lecture seule strict (V1.18.0)** : attribuez le rôle `viewer` (`TRIMTAB_OIDC_VIEWER_ROLE`, défaut `viewer`) pour consulter le poste de pilotage, l'API et les outils MCP en lecture seule (`readOnlyHint: true`) sans pouvoir créer, modifier, réindexer, exécuter ou administrer (`HTTP 403 Forbidden`, principe de moindre privilège).
- **RFC & gouvernance des versions** : politique SemVer en lockstep ([`docs/rfc/RFC-0001-semver-et-releases.md`](docs/rfc/RFC-0001-semver-et-releases.md)). Les fonctions commerciales de contrôle de flotte et d'observabilité temps réel sont développées dans des dépôts privés dédiés de l'écosystème CloudToDoor.

### K. Context Engineering, Hybrid Search FTS5 + RRF, Graphe AST 5 paliers & Banc d'évals (V1.19.0 – V1.20.0)
Trimtab s'appuie sur le socle partagé [`trimtab-retrieval`](https://github.com/CloudToDoor/Trimtab-Library) (`v0.3.0`, `Apache-2.0 OR MIT`) pour servir aux agents un contexte **précis, traçable et mesuré** — même sans LLM actif (`docs_embeddings: off`) :
- **Hybrid Search FTS5/BM25 + Qdrant → RRF** : les codes exacts (`P-017`, `D027`, `TRIMTAB_*`) et les fins de longues sections Markdown (> 4 500 chars, sous-chunks glissants avec `start_line..=end_line`) sont retrouvés sans troncature ; les décisions actives (`04-Decisions/`) priment sur les études (`07-Sujets/`) et les notes `superseded` sont filtrées par défaut.
- **Graphe AST 5 paliers & ponts persistés (`code_cross_edges`)** : chaque arête AST porte un niveau de confiance (`exact | same_file | imported | unique_name | ambiguous`), éliminant les faux appelants sur les noms génériques (`new`, `init`, `run`) tout en traversant les dépôts dans `graph_impact` et `graph_blast_radius`.
- **4 nouveaux outils MCP `readOnlyHint: true` (compatibles OIDC `viewer`)** : `graph_blast_radius`, `graph_semantic_drift`, `graph_bridges` et `knowledge_timeline` (frise chronologique canonique avec `EvidenceCitation[]` et `bundle_sha256` déterministe).

```bash
# Recherche hybride filtrée Niveau 6 (FTS5/BM25 + Qdrant -> RRF, sans notes superseded par défaut)
curl "http://127.0.0.1:7420/v1/projects/<projet>/memory/search?q=P-017&doc_type=operations&include_superseded=false&limit=5"

# Onde d'impact multi-dépôts, ponts persistés et frise chronologique avec empreinte SHA-256
curl "http://127.0.0.1:7420/v1/projects/<projet>/graph/blast-radius?target=verify_bearer_token&depth=2"
curl "http://127.0.0.1:7420/v1/projects/<projet>/graph/bridges?limit=50"
curl "http://127.0.0.1:7420/v1/projects/<projet>/knowledge/timeline?q=D029&limit=20"

# Relier explicitement une tâche à un symbole AST / commit (refusé 403 pour viewer)
curl -X POST http://127.0.0.1:7420/v1/projects/<projet>/tasks/<task_id>/symbol-links \
  -H "Content-Type: application/json" \
  -d '{"symbol_qname":"src/security/oidc.rs::verify_bearer_token","repo_id":"main","link_kind":"touched"}'

# Banc d'évaluation retrieval déterministe CI (Recall@5=0.950, MRR=0.925, NDCG@5=0.932, 0 % fuite superseded)
cargo test --test retrieval_eval_bench -- --nocapture
# Optionnel : rejouer les 20 requêtes en vrai mode hybride contre LM Studio local (ex. bge-m3)
cargo test --test retrieval_eval_bench eval_bench_live_lmstudio_hybrid -- --ignored --nocapture
```

<details>
<summary><strong>Référence rapide CLI (cliquez pour dérouler)</strong></summary>

```powershell
# Diagnostic, état, validation et rechargement à chaud des packs
.\trimtab.cmd doctor
.\trimtab.cmd status --json
.\trimtab.cmd validate-pack --json
.\trimtab.cmd reload-packs --dry-run --json

# Pilier 1 : Tâches, Paquet JIT, Attentes et Inbox
.\trimtab.cmd task list --project default --json               # mode résumé compact par défaut (--full pour tout lire)
.\trimtab.cmd task create --project default --title "Exemple" --profile standard --json
.\trimtab.cmd task claim --project default default-T-0001 --version 1 --takeover --reason "Reprise session" --json
.\trimtab.cmd task context --project default default-T-0001 --json
.\trimtab.cmd task cancel --project default default-T-0001 --version 2 --reason duplicate --duplicate-of default-T-0000 --json
.\trimtab.cmd wait resolve --project default default-W-0001 --as-human --note "OK" --json
.\trimtab.cmd wait reject --project default default-W-0002 --as-human --note "Refusé" --json
.\trimtab.cmd inbox add --project default --title "Idée annexe" --json

# Pilier 2 : Graphe AST + Qdrant & Multi-vaults Obsidian
.\trimtab.cmd graph reindex --project default --all --json
.\trimtab.cmd graph search --project default token --language rust --path-prefix src/ --json
.\trimtab.cmd graph impact --project default calculate_score --depth 2 --json
.\trimtab.cmd memory index-vault --project default --all --json
.\trimtab.cmd memory search --project default "décision architecture" --json

# Pilier 3 : Conseiller, Ressources & Tech Radar
.\trimtab.cmd advisor triage-inbox --project default --json
.\trimtab.cmd advisor review --project default default-T-0001 --json
.\trimtab.cmd resources list --project default --status adopte --json
.\trimtab.cmd radar scan --project default --json

# Pilier 4, Design, Bootstrap & Sauvegarde atomique
.\trimtab.cmd repo status --project default --json
.\trimtab.cmd design status --project default --json
.\trimtab.cmd bootstrap --project default --target agents
.\trimtab.cmd backup --output /data/backups/latest --format bundle --json
.\trimtab.cmd restore --input /data/backups/latest --json
```

</details>

---

## Développement, qualité & tests (100 % Docker)

```powershell
# Vérification complète sans Rust local (une seule ligne, valable sous PowerShell comme sous bash)
docker compose --profile dev run --rm trimtab-dev bash -c "cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked"

# Arrêt propre
docker compose down
```

La CI GitHub Actions rejoue ces contrôles, audite les dépendances (`cargo audit`) et construit l'image.

---

<a id="ecosysteme-cloudtodoor"></a>
## Écosystème CloudToDoor

Trimtab est développé et maintenu par **Thibaut CHOPPY**, fondateur de **[CloudToDoor](https://cloudtodoor.fr)** — une plateforme d'IA souveraine & Cloud Zero-Trust conçue en Rust à Paris :

| Dépôt | Visibilité & licence | Rôle |
|---|---|---|
| **[`CloudToDoor/Trimtab-Community`](https://github.com/CloudToDoor/Trimtab-Community)** | `PUBLIC` · `PolyForm Noncommercial 1.0.0` (ou licence commerciale) | Moteur complet de gouvernance multi-agents, graphe AST 9 langages, Hybrid Search FTS5+RRF, 52 outils MCP, Studio Design OpenPencil, exécution distante Zero Trust, compagnon `trimtab-sync` |
| **[`CloudToDoor/Trimtab-Library`](https://github.com/CloudToDoor/Trimtab-Library)** | `PUBLIC` · `Apache-2.0 OR MIT` | Socle Rust pur partagé (6 crates sans `unsafe` : `trimtab-core`, `trimtab-auth`, `trimtab-retrieval`, `trimtab-observability`, `trimtab-telemetry`, `trimtab-ui-kit`) |
| **Trimtab Enterprise** *(suite commerciale)* | `PRIVATE` · Licence CloudToDoor | Trio modulaire **Map · Watch · Compass** + **Company Brain** (corrélation Watch ↔ Code, dossiers de preuves scellés Post-Quantique hybride `Ed25519 + ML-DSA-65 + SHA-512`, baux d'écriture Vault couplés à l'autorité) |
| **Trimtab Bridge** *(suite commerciale)* | `PRIVATE` · Licence CloudToDoor | Plan de contrôle de flotte Zero Trust & politiques signées PQC hybrides multi-instances |

- **Sobriété & ingénierie Rust (EROM)** : empreinte mémoire minimale, zéro dépendance superflue, du poste local au cluster Kubernetes européen ;
- **Zero-Trust natif** : identités fédérées OIDC/Zitadel *fail-closed* (`human`/`agent`/`viewer`), secrets isolés OpenBao (`*_FILE`), contrôle humain non contournable ;
- **IA ouverte & maîtrisée** : compatible avec vos modèles locaux (LM Studio, Ollama, `llama.cpp`, ONNX) comme avec les fournisseurs cloud, sans verrouillage propriétaire.

Découvrir la démarche et les offres souveraines & professionnelles : **[https://cloudtodoor.fr](https://cloudtodoor.fr)**

---

<a id="licence-securite--contributions"></a>
## Licence, sécurité & contributions

- **Licence (Source-Available — Double licence)** :
  - **Gratuit** pour tout usage privé, personnel, éducatif, académique ou non commercial sous [**PolyForm Noncommercial License 1.0.0**](LICENSE) (voir [`NOTICE`](NOTICE)).
  - **Payant** pour toute utilisation commerciale, professionnelle, freelance facturée, interne en entreprise ou SaaS : voir [**COMMERCIAL-LICENSE.md**](COMMERCIAL-LICENSE.md) ou contactez-nous via **[cloudtodoor.fr](https://cloudtodoor.fr)**.
- **Sécurité** : consultez [`SECURITY.md`](SECURITY.md) pour le signalement confidentiel d'une vulnérabilité (ne pas ouvrir d'issue publique).
- **Contributions** : consultez [`CONTRIBUTING.md`](CONTRIBUTING.md) (normes Docker/Rust strictes et accord de contribution CLA).
- **Communauté & Discussions** : questions (Q&A), idées, partage de packs et retours d'expérience sur les [GitHub Discussions](https://github.com/CloudToDoor/Trimtab-Community/discussions).
- **Code de conduite** : la communauté suit le [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) (Contributor Covenant 2.1) ; bugs et demandes suivies passent par les [modèles d'issues](https://github.com/CloudToDoor/Trimtab-Community/issues/new/choose).
- **Remerciements** : le chart Helm de [`deploy/helm/trimtab`](deploy/helm/trimtab) repose sur le gabarit de chart de **[This-Is-Tobi](https://github.com/this-is-tobi)** ([`this-is-tobi/helm-charts`](https://github.com/this-is-tobi/helm-charts/tree/main/template)), repris fidèlement : merci à lui. Le studio design embarque [OpenPencil](https://github.com/ZSeven-W/openpencil) (MIT).
