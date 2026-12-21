# Cas 1 : essayer Trimtab en local

Seul prérequis : Docker (Desktop, ou Engine avec le plugin Compose).

```bash
git clone https://github.com/CloudToDoor/Trimtab-Community.git && cd Trimtab-Community
docker compose -f deploy/compose/compose.yaml up -d --wait
```

- Interface : <http://127.0.0.1:7420/> (l'accueil du premier lancement s'affiche une fois)
- MCP pour vos agents : `http://127.0.0.1:7420/mcp`
- Santé : <http://127.0.0.1:7420/healthz> · métriques Prometheus : `/metrics`

L'image publiée `ghcr.io/cloudtodoor/trimtab-community` est téléchargée ; si elle est introuvable (hors
ligne, version pas encore publiée), Compose la construit depuis le dépôt, ce qui prend quelques
minutes la première fois.

## Vérifier, sauvegarder, arrêter

```bash
docker compose -f deploy/compose/compose.yaml exec trimtab trimtab doctor
docker compose -f deploy/compose/compose.yaml exec trimtab trimtab backup -o /data/backups/manuelle
docker compose -f deploy/compose/compose.yaml down          # garde les données
docker compose -f deploy/compose/compose.yaml down -v       # efface aussi les volumes
```

## Réglages

Les valeurs se changent dans `deploy/compose/.env` (Compose le lit tout seul, le `.env` de la racine
n'est pas lu) ou dans l'environnement :

| Variable | Défaut | Rôle |
|---|---|---|
| `TRIMTAB_IMAGE` | `ghcr.io/cloudtodoor/trimtab-community:v1.18.1` | image à lancer (ex. `trimtab:local`) |
| `TRIMTAB_PORT` | `7420` | port publié sur le poste |
| `TRIMTAB_BIND_ADDRESS` | `127.0.0.1` | adresse d'écoute sur le poste |
| `TRIMTAB_LLM_MODE` | `off` | inférence locale (`lmstudio`, `ollama`, `openai`) |
| `TRIMTAB_EDITION` | `personal` | `personal` ou `commercial` |
| `TRIMTAB_OIDC_ISSUER`, `_CLIENT_ID`, `_AUDIENCE` | vide | OIDC, à renseigner avant toute exposition |

Ne changez `TRIMTAB_BIND_ADDRESS` qu'avec OIDC : sans lui, quiconque joint le port peut se
déclarer humain et valider ce que seul un humain doit valider.

## Ce qui est durci

Trimtab et Qdrant tournent sans root, avec un système de fichiers en lecture seule (écritures dans
leurs volumes et des tmpfs), sans aucune capacité Linux et sans gain de privilège possible. Qdrant
n'est publié nulle part : seul Trimtab le joint, sur le réseau interne de la pile. Sa télémétrie est
coupée. Mémoire bornée, journaux bornés.

Pour développer Trimtab lui-même (build depuis les sources, profils `dev` et `external-qdrant`),
utilisez le `compose.yaml` de la racine.
