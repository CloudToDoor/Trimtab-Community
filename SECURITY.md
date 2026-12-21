# Politique de sécurité — Trimtab

## Versions supportées

Les correctifs de sécurité sont publiés sur la branche principale (`main`) et la dernière série mineure publiée :

| Version | Support sécurité |
|---|---|
| `1.18.x` | Oui |
| `< 1.18.0` | Non |

## Signaler une vulnérabilité

**Merci de ne jamais ouvrir d'issue publique** pour signaler une faille de sécurité (notamment sur l'authentification OIDC/JWKS, l'isolation multi-projets, le confinement disque Vault/Design, la réplication Git ou l'exécution distante Zero Trust `exec_run`).

Pour un signalement confidentiel :
1. Utilisez l'onglet **Security → Advisories → Report a vulnerability** du dépôt GitHub (`https://github.com/CloudToDoor/Trimtab-Community/security/advisories/new`).
2. Fournissez si possible :
   - la version de Trimtab (`trimtab --version` ou `/healthz`) et le mode d'authentification (local ou OIDC) ;
   - les étapes minimales de reproduction ;
   - l'impact estimé (contournement de rôle `human`/`agent`/`viewer`, fuite de secret, traversal disque, etc.).

### Agents IA qui exploitent Trimtab

Depuis la V1.8.1, un agent qui découvre une faille **dans Trimtab lui-même** appelle l'outil MCP `report_trimtab_issue` avec `kind: "security"`. Trimtab masque les secrets, retire les données d'infrastructure (adresses IP et MAC, noms d'hôte, e-mails, noms de compte), vérifie la reproduction et la version, puis renvoie la commande de signalement **privé** (`gh api … /security-advisories/reports`) ou le lien du formulaire d'advisory. Le signalement part avec l'identité GitHub de l'utilisateur ; sur l'instance, son contenu n'est lisible que par son auteur et par le groupe administrateur.

Une faille n'est jamais publiée en issue publique : `confirm_trimtab_report` refuse toute URL d'issue pour un rapport de sécurité, et une faille déclarée comme bug est requalifiée vers ce canal privé. Ce signalement est obligatoire en édition personnelle et activable par le groupe `administrateur` en édition commerciale.

Un accusé de réception est envoyé dès que possible et les correctifs critiques sont priorisés avant toute divulgation publique coordonnée.

## Bonnes pratiques de déploiement

- **OIDC obligatoire hors poste local** : activez `TRIMTAB_OIDC_ISSUER` dès que Trimtab est accessible sur un réseau partagé ou distant afin d'appliquer la séparation cryptographique des rôles `human` / `agent` / `viewer` (lecture seule stricte, moindre privilège) et de désactiver `--as-human` en CLI. Sans OIDC, le rôle est déclaré par l'appelant, sans preuve : ce mode est réservé à un poste mono-utilisateur, et les garanties « un humain seulement » (attentes bloquantes, acceptation de l'accueil, feature flags) n'y sont pas cryptographiques.
- **Secrets par fichiers (`*_FILE`)** : préférez toujours les fichiers montés en lecture seule (`/run/secrets:ro`, OpenBao ou Docker secrets) plutôt que des secrets en clair dans `.env`.
- **Exécution distante Zero Trust (`exec.yaml`)** : reste désactivée par défaut (*fail-closed*). Épinglez systématiquement `known_host_fingerprint`, chargez la clé SSH exclusivement via `<VAR>_FILE` et n'activez `allow_become: true` que sur les cibles strictement nécessaires.
- **Studio Design (`design.yaml`)** : conservez `read_only: true` par défaut et limitez `workspace_roots` aux répertoires strictement nécessaires.
- **Rapports automatiques** : par défaut, c'est votre agent qui publie avec `gh` et l'instance ne détient aucun jeton. Si vous lui confiez le vôtre (`TRIMTAB_GITHUB_TOKEN_FILE`), donnez-lui le strict minimum de droits et montez-le en fichier en lecture seule. Aucun jeton du mainteneur n'existe.
- **Groupe administrateur** : hors poste local, activez OIDC et réservez le groupe `TRIMTAB_ADMIN_GROUP` aux personnes qui peuvent modifier les feature flags, exporter l'état d'instance et lire les signalements de sécurité.
