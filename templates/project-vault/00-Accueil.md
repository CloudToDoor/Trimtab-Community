---
type: accueil
status: active
updated: "2027-01-02"
projet: "{{PROJECT_NAME}}"
project_id: "{{PROJECT_ID}}"
---
# {{PROJECT_NAME}} — Vault Projet Trimtab

> [!abstract] Pont Obsidian ↔ Trimtab
> Ce vault Obsidian sert de **base de connaissance humaine durable** et de **Step 0** pour le projet **{{PROJECT_NAME}}** (`{{PROJECT_ID}}`).
> Les agents IA connectés via Trimtab (MCP HTTP `vault_list` / `vault_read` et recherche sémantique `memory_search`) consultent ces notes sans jamais mélanger leur mémoire de travail avec votre documentation.

## Carte du vault

| Dossier | Rôle | Entrée |
|---|---|---|
| `01-Plan-et-Securite/` | Protocole à portes, profils de rigueur et règles sécurité | [[01-Plan-et-Securite/00-Gouvernance-et-Regles\|Gouvernance & Règles]] |
| `02-Depots/` | Cartographie des dépôts Git, branches et miroirs | [[02-Depots/00-Depots\|Dépôts Git]] |
| `03-Vaults/` | Déclaration des vaults Obsidian connectés au projet | [[03-Vaults/00-Vaults\|Vaults Obsidian]] |
| `04-Ressources/` | État de l'art approuvé (bibliothèques, outils, standards) | [[04-Ressources/00-Catalogue\|Catalogue de Ressources]] |
| `05-Radar-Veille/` | Fiches de veille technologique exportées depuis Trimtab | [[05-Radar-Veille/00-Veille-Tech\|Radar & Veille Tech]] |
| `pack/` | Configuration déclarative Trimtab (`pack.yaml`, règles, protocole, ressources) | — |

## Démarrage rapide (Step 0)

1. Ouvrez ce dossier dans **Obsidian** (*Ouvrir un dossier comme coffre*).
2. Démarrez Trimtab avec Docker (`docker compose up -d`) et ouvrez l'interface Web sur `http://127.0.0.1:7420/`.
3. Depuis l'onglet **Projets & Setup**, ajustez vos règles, dépôts, vaults (locaux ou Git natifs), ressources ou modèles d'inférence **sans éditer de YAML à la main**.
4. Copiez le fichier `AGENTS.md` / `CLAUDE.md` et le snippet MCP en 1 clic dans votre IDE ou agent IA.
