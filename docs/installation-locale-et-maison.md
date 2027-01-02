# Installer Trimtab — Sur son PC ou sur un petit serveur maison

> Ce guide couvre **tous les cas réels** : installation en 2 minutes sur votre ordinateur personnel, déploiement sur un **vieux PC ou mini-PC recyclé**, et installation sur **Raspberry Pi (ARM64)**.

---

## Quelle installation choisir ?

| Votre machine | Architecture | RAM conseillée | Difficulté | Temps |
|---|---|---|---|---|
| **1. Votre PC / Mac / laptop** (usage solo) | Windows, macOS, Linux | 2 Go libres (4 Go avec Qdrant) | Très facile | ~2 min |
| **2. Vieux PC / mini-PC / laptop recyclé** à la maison | Linux Debian/Ubuntu (`x86_64`) | 2–4 Go (8 Go confortable) | Facile | ~5 min |
| **3. Raspberry Pi 4 ou 5** (ou autre carte `ARM64`) | Raspberry Pi OS 64-bit / Debian `arm64` | 4 Go+ (2 Go possible sans embeddings) | Facile (build 1 fois) | ~15 min |
| **4. VPS / serveur d'équipe / Kubernetes** | Linux `x86_64` | 4 Go+ | Intermédiaire | Voir [`deploy/README.md`](../deploy/README.md) |

> [!tip] Pas besoin de GPU ni d'API payante
> Trimtab fonctionne **à 100 % en mode `TRIMTAB_LLM_MODE=off`** : tâches, portes, validations humaines, graphe de code AST 9 langages, recherche lexicale FTS5/BM25, vaults Obsidian et 53 outils MCP tournent sans aucun modèle IA. Vous pourrez brancher LM Studio, Ollama ou un provider cloud plus tard si vous le souhaitez.

---

## Cas 1 — Installer sur son ordinateur (Windows, macOS, Linux)

### Prérequis unique
Installez **[Docker Desktop](https://www.docker.com/products/docker-desktop/)** (Windows / macOS) ou **Docker Engine + plugin Compose** (Linux). Aucune installation de Rust, Python ou Node.js n'est requise.

### Option A — Essai immédiat sans rien compiler (recommandé pour débuter)

```bash
git clone https://github.com/CloudToDoor/Trimtab-Community.git
cd Trimtab-Community
docker compose -f deploy/compose/compose.yaml up -d --wait
```

Docker télécharge l'image officielle pré-compilée (`ghcr.io/cloudtodoor/trimtab-community:v1.20.1`) et démarre Trimtab + Qdrant en mode durci.

### Option B — Depuis le `compose.yaml` de la racine (si vous voulez personnaliser `.env`)

Sous **Windows (PowerShell)** :
```powershell
git clone https://github.com/CloudToDoor/Trimtab-Community.git
cd Trimtab-Community
Copy-Item .env.example .env
docker compose up -d --build
```

Sous **Linux / macOS** :
```bash
git clone https://github.com/CloudToDoor/Trimtab-Community.git
cd Trimtab-Community
cp .env.example .env
docker compose up -d --build
```

### Ouvrir et vérifier
1. Ouvrez **<http://127.0.0.1:7420/>** dans votre navigateur.
2. Validez l'écran d'accueil en 4 étapes (une seule fois).
3. Vérifiez que tout est sain en 1 commande :
   - Avec `deploy/compose/compose.yaml` : `docker compose -f deploy/compose/compose.yaml exec trimtab trimtab doctor`
   - Avec `compose.yaml` (Windows) : `.\trimtab.cmd doctor`
   - Avec `compose.yaml` (Linux/macOS) : `docker compose exec -T trimtab trimtab doctor`

### Brancher votre agent IA (Claude Code, Cursor, Antigravity, Codex…)
Dans l'interface Web, cliquez sur **Projets & Setup → + Projet** (ou ouvrez le projet `default`) : Trimtab génère en 1 clic le fichier `AGENTS.md` / `CLAUDE.md` et la configuration MCP à copier.

Configuration MCP HTTP standard :
```json
{
  "mcpServers": {
    "trimtab": {
      "url": "http://127.0.0.1:7420/mcp"
    }
  }
}
```

### Optionnel — Brancher LM Studio ou Ollama sur le même PC
1. Dans **LM Studio**, lancez le serveur local (`port 1234`) et activez l'option **« Serve on Local Network »** (pour que le conteneur Docker puisse le joindre).
2. Dans Trimtab (**Projets & Setup → Inférence**), choisissez le preset **LM Studio** (`http://host.docker.internal:1234/v1`) ou **Ollama** (`http://host.docker.internal:11434`).
3. Cliquez sur **Tester / Découvrir les modèles** : Trimtab liste automatiquement vos modèles chargés.

---

## Cas 2 — Installer sur un vieux PC, mini-PC ou laptop recyclé (serveur maison `x86_64`)

Recycler un ancien PC ou mini-PC (Debian 12/13 ou Ubuntu 22.04/24.04) pour laisser Trimtab allumé 24/7 sur le réseau de la maison est l'un des meilleurs usages.

### Le point sécurité à bien comprendre avant de commencer
Par défaut, **Trimtab n'écoute que sur `127.0.0.1`**. Pourquoi ? Parce que **sans authentification OIDC**, Trimtab fait confiance à l'en-tête qui dit *« je suis humain »*. Si vous ouvriez le port `7420` sur tout le réseau sans protection, n'importe quel programme sur le réseau pourrait valider une attente humaine à votre place.

Vous avez **3 façons propres et sûres** d'accéder à votre serveur maison depuis votre PC principal :

| Méthode | Pour qui ? | Sécurité | Difficulté |
|---|---|---|---|
| **A. Tunnel SSH** *(recommandé solo)* | Vous seul sur votre réseau local | Excellente (chiffré SSH, rien d'exposé) | 1 commande |
| **B. VPN privé (Tailscale / WireGuard)** | Vous sur PC + téléphone, même hors de chez vous | Excellente (réseau privé chiffré) | Facile |
| **C. Reverse proxy HTTPS + OIDC (Zitadel/Keycloak)** | Famille, équipe ou accès Internet | Cryptographique (`human` / `agent` / `viewer`) | Intermédiaire |

### Installation sur le vieux PC / mini-PC (2 options)

#### Option 1 — Docker Compose directement sur le vieux PC (le plus simple)
1. Installez Docker sur Debian/Ubuntu (cf. [documentation Docker officielle](https://docs.docker.com/engine/install/)).
2. Sur le vieux PC :
   ```bash
   git clone https://github.com/CloudToDoor/Trimtab-Community.git
   cd Trimtab-Community
   docker compose -f deploy/compose/compose.yaml up -d --wait
   ```
3. **Accès par Tunnel SSH** (depuis votre PC de travail, rien à changer sur le serveur !) :
   ```bash
   ssh -L 7420:127.0.0.1:7420 utilisateur@ip-du-vieux-pc
   ```
   Ouvrez ensuite **<http://127.0.0.1:7420/>** sur votre PC principal et gardez `http://127.0.0.1:7420/mcp` dans votre IDE — tout passe de façon transparente dans le tunnel !
4. **Accès via VPN privé (Tailscale / WireGuard)** :
   Créez `deploy/compose/.env` sur le vieux PC en écoutant **uniquement** sur l'IP de votre interface VPN (jamais `0.0.0.0` sans OIDC) :
   ```env
   TRIMTAB_BIND_ADDRESS=100.x.y.z
   TRIMTAB_PORT=7420
   ```
   Puis relancez : `docker compose -f deploy/compose/compose.yaml up -d`.

#### Option 2 — Déploiement automatisé avec Ansible (sauvegarde quotidienne incluse)
Si vous voulez installer Docker, Trimtab, le durcissement système et un minuteur de sauvegarde quotidienne automatiquement depuis votre PC, utilisez le rôle prêt à l'emploi dans [`deploy/ansible/README.md`](../deploy/ansible/README.md).

### Synchroniser votre Vault Obsidian & dépôts locaux vers votre serveur maison
En mode « serveur maison », utilisez le compagnon officiel **`trimtab-sync`** sur votre poste Windows ou Linux :
1. Téléchargez `trimtab-sync-windows-x86_64.exe` (ou `trimtab-sync-linux-x86_64`) depuis les **[GitHub Releases](https://github.com/CloudToDoor/Trimtab-Community/releases/latest)**.
2. Lancez-le : une icône apparaît dans la barre des tâches et son interface locale s'ouvre sur **<http://127.0.0.1:7421/>**.
3. Déclarez votre dossier Vault Obsidian (`--git-dir` hors OneDrive/Google Drive) et l'URL de votre serveur Trimtab : dès que vous modifiez une note, `trimtab-sync` pousse proprement (jamais de force-push) et notifie Trimtab (`?refresh=true`).

---

## Cas 3 — Installer sur un Raspberry Pi 4 / 5 (`ARM64` / `aarch64`)

> [!important] Point clé ARM64 à connaître
> L'image Docker pré-compilée sur `ghcr.io` est publiée en **`linux/amd64`** uniquement (car le binaire OpenPencil embarqué par défaut n'existe qu'en `x86_64`).
> **Bonne nouvelle** : le moteur Trimtab (Rust pur) et Qdrant (`v1.20.3-unprivileged`) fonctionnent **nativement sur Raspberry Pi 64-bit (`arm64`)** ! Il suffit de construire l'image une fois localement avec `WITH_OPENPENCIL=false` (image légère ~78 Mo).

### Prérequis sur le Raspberry Pi
- **Raspberry Pi OS 64-bit** (Bookworm ou Trixie) ou Ubuntu Server 64-bit (`uname -m` doit renvoyer `aarch64`).
- **4 Go de RAM recommandés** (2 Go fonctionnent avec `TRIMTAB_LLM_MODE=off` et un peu de swap pendant la compilation). Un SSD USB est préférable à une carte SD si vous indexez de gros dépôts.
- Docker + plugin Compose installés.

### Installation pas à pas sur Raspberry Pi

```bash
# 1. Cloner le dépôt
git clone https://github.com/CloudToDoor/Trimtab-Community.git
cd Trimtab-Community

# 2. Construire l'image ARM64 légère (sans OpenPencil x86_64 — ~8 à 15 min la 1re fois sur Pi 4/5)
docker build --build-arg WITH_OPENPENCIL=false --target runtime -t trimtab:arm64 .

# 3. Configurer deploy/compose/.env pour utiliser cette image locale
cat << 'EOF' > deploy/compose/.env
TRIMTAB_IMAGE=trimtab:arm64
TRIMTAB_BIND_ADDRESS=127.0.0.1
TRIMTAB_PORT=7420
TRIMTAB_LLM_MODE=off
EOF

# 4. Démarrer la pile durcie (Trimtab ARM64 + Qdrant ARM64)
docker compose -f deploy/compose/compose.yaml up -d --wait

# 5. Vérifier la santé
docker compose -f deploy/compose/compose.yaml exec trimtab trimtab doctor
```

> [!tip] Raspberry Pi 2 Go de RAM ou petite mémoire
> - Si la compilation manque de RAM, limitez les threads Cargo ou ajoutez 2 Go de swap temporaire.
> - Dans `deploy/compose/compose.yaml`, `mem_limit: 2g` est un plafond maximum (Trimtab lui-même consomme ~20–60 Mo au repos). Vous pouvez ajuster `mem_limit: 512m` pour `trimtab` et `768m` pour `qdrant` sur un Pi 2 Go.
> - Pour accéder à votre Raspberry Pi depuis votre PC principal, utilisez le **Tunnel SSH** (`ssh -L 7420:127.0.0.1:7420 pi@raspberrypi.local`) ou un **VPN privé (Tailscale / WireGuard)** comme dans le Cas 2.

---

## Repères essentiels (ports, volumes, variables)

| Élément | Valeur par défaut | Rôle |
|---|---|---|
| **Interface Web & API** | `http://127.0.0.1:7420/` | Poste de pilotage, tâches, graphe, admin |
| **Endpoint MCP agents** | `http://127.0.0.1:7420/mcp` | 53 outils MCP pour vos agents IA |
| **Santé / Métriques** | `/healthz` · `/metrics` | Sonde JSON + métriques Prometheus |
| **Volume `trimtab_data`** | `/data` (dans le conteneur) | Base SQLite WAL (`trimtab.db`), packs édités dans l'UI (`/data/packs`), sauvegardes (`/data/backups`) |
| **Volume `qdrant_storage`** | `/qdrant/storage` | Index vectoriels Qdrant (reconstructibles par réindexation) |
| **Variable `TRIMTAB_PORT`** | `7420` | Changer si le port 7420 est déjà pris |
| **Variable `TRIMTAB_LLM_MODE`** | `off` | `off`, `lmstudio`, `ollama`, `openai` |
| **Variable `TRIMTAB_DISABLE_UPDATE_CHECK`** | vide | Mettre à `1` pour un usage 100 % hors ligne (*air-gapped*) |

---

## Besoin d'aide ensuite ?

👉 **[FAQ, Dépannage, Mise à jour, Sauvegarde/Restauration & Suppression complète](exploitation-faq-depannage.md)**
