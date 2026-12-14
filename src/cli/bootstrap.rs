//! Générateur de fichiers bootstrap minimalistes (`AGENTS.md`, `CLAUDE.md`) et du kit complet
//! d'onboarding projet (pré-prompt IA, scripts Bash/PowerShell de synchro local ↔ distant,
//! extrait Docker `git-sync` et prompt de Check Total / Preflight — v1.11.1, zéro couplage métier).

use std::path::{Path, PathBuf};

/// Cible du générateur bootstrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootstrapTarget {
    Agents,
    Claude,
    All,
}

impl BootstrapTarget {
    pub fn from_str_slug(value: &str) -> Option<Self> {
        match value {
            "agents" => Some(Self::Agents),
            "claude" => Some(Self::Claude),
            "all" => Some(Self::All),
            _ => None,
        }
    }
}

/// Rappel compact de la boucle protocole Trimtab injecté dans la poignée de main MCP `initialize`.
pub const MCP_PROTOCOL_LOOP_INSTRUCTIONS: &str = "\
Protocole Trimtab obligatoire (Tour 0 avant toute lecture de code ou édition) : \
1) Appelle list_tasks, list_inbox et list_open_waits pour le project_id cible ; \
2) Récupère ou crée la tâche (create_task) puis revendique-la (claim_task avec un session_id stable, ou takeover: true + takeover_reason si session morte) ; \
3) Charge get_task_context à chaque changement d'étape et respecte strictement rules et gates_next ; \
4) Enregistre des preuves factuelles vérifiées (record_evidence) avant chaque transition_task ; \
5) Ouvre une attente bloquante (open_wait) avant toute décision structurante, secret ou action irréversible (seul un humain peut la résoudre ou la refuser) ; utilise cancel_task pour un doublon ou une carte obsolète.";

/// Produit le contenu `AGENTS.md` / `CLAUDE.md` (Bootstrap v2) pour un projet piloté par Trimtab.
pub fn render_bootstrap_markdown(project_id: &str, api_url: &str) -> String {
    format!(
        r#"# Protocole d'exécution — Projet `{project_id}` (gouverné par Trimtab)

Ce projet est gouverné par le moteur déterministe **Trimtab**. Ne duplique pas les règles métier ici : elles sont servies *Just-In-Time* par Trimtab.

## Canal d'accès (par ordre de priorité)

1. **Outils MCP du serveur `trimtab`** déjà connectés à ta session (canal prioritaire : `list_tasks`, `list_inbox`, `list_open_waits`, `create_task`, `claim_task`, `get_task_context`, `record_evidence`, `transition_task`, `open_wait`, `cancel_task`, `capture_inbox`, `vault_list`, `vault_read`, `memory_search`, `resources_list`, `graph_search`, `graph_semantic_search`, `graph_impact`).
2. Repli API HTTP : `{api_url}/v1/projects/{project_id}/...` (OpenAPI : `{api_url}/openapi.json`).
3. Repli CLI : `.\trimtab.cmd task context --project {project_id} <TASK_ID> --json`.

## Rituel obligatoire — Tour 0 (AVANT toute lecture de code ou proposition)

1. Appelle en lecture seule : `list_tasks(project_id="{project_id}")`, `list_inbox(project_id="{project_id}")` et `list_open_waits(project_id="{project_id}")`.
2. Vérifie l'état Git réel (`git status`, `git fetch origin`, branches/tags/PRs) pour éviter toute divergence ou travail sur une branche déjà fusionnée.
3. Récupère la tâche concernée ou crée-la (`create_task`), puis revendique-la (`claim_task` avec un `session_id` stable pour toute la conversation, ou `takeover: true` + `takeover_reason` pour reprendre une session morte).
4. Charge `get_task_context(project_id="{project_id}", task_id=...)` et respecte strictement `rules` et `gates_next`.

## Boucle de travail obligatoire

- Recharge `get_task_context` à **chaque changement d'étape** (`triage → plan → execution → verification → clos`).
- Enregistre des preuves **factuelles et vérifiées** (`record_evidence`) avant chaque `transition_task`.
- En cas de blocage nécessitant une décision, un secret ou une action irréversible, ouvre une attente bloquante (`open_wait`) — seul un humain peut résoudre ou refuser une attente bloquante.
- Capture toute demande hors périmètre dans l'Inbox (`capture_inbox`), utilise `push_urgent_task` en cas d'urgence réelle, et `cancel_task` pour clore proprement un doublon ou une carte obsolète sans preuve fictive.
- Avant clôture ou release : vérifie toutes les portes (tests, lint, documentation publique du dépôt dont `README.md`/`CHANGELOG.md`, et synchronisation du vault Obsidian si déclaré).
"#
    )
}

/// Pré-prompt IA prêt à coller pour initialiser un nouveau projet de zéro (dépôt code + Vault
/// Obsidian structuré + `pack/*.yaml` adapté + token minimal `*_FILE` + import 1-clic dans Trimtab).
pub fn render_onboarding_agent_prompt(
    project_id: &str,
    project_name: &str,
    api_url: &str,
) -> String {
    format!(
        r#"Bonjour ! Aide-moi à préparer proprement l'initialisation complète du projet **{project_name}** (`project_id: "{project_id}"`) pour qu'il soit gouverné par mon instance **Trimtab** (`{api_url}`).

### Ce que je veux que tu prépares (sans écrire aucun secret en clair — D010)
1. **Squelette du dépôt code local** :
   - Crée/vérifie `AGENTS.md` et `CLAUDE.md` (copie du kit Trimtab pour `{project_id}`), `.gitignore` et `README.md` minimal.
   - Propose les commandes `git init -b main` + raccordement au dépôt distant (GitHub / Forgejo / GitLab) sans jamais commiter de secret.
2. **Squelette du Vault Obsidian du projet** :
   - Structure propre : `00-Commencer-ici.md`, `01-Plan-et-Securite/00-Gouvernance-et-Regles.md`, `02-Depots/00-Depots.md`, `03-Architecture/00-Architecture.md`, `04-Decisions/Registre.md`, `05-Journal/Journal.md`, et `AGENTS.md` (simple pointeur vers Trimtab).
   - **Important si le vault est dans Google Drive / OneDrive / iCloud** : utilise un `--git-dir` **hors** du dossier synchronisé cloud afin d'éviter toute corruption de `.git/`.
3. **Pack déclaratif Trimtab (`pack/`) adapté à mon projet** :
   - Génère `pack/pack.yaml`, `pack/protocols.yaml` (incluant profils `doc`, `pilotage`, `leger`, `standard`, `critique`), `pack/rules.yaml` (règles `must` adaptées à ma stack et ma sécurité), `pack/repos.yaml` (`token_env` uniquement, jamais de jeton en clair), `pack/resources.yaml` et `pack/inference.yaml`.
   - Je pourrai ensuite importer ce dossier `pack/` en 1 glisser-déposer dans **Trimtab → Projets & Setup → Importer YAML / dossier `pack/`** (validation live + contrôle zéro-secret D010).
4. **Jeton Git à moindre privilège** :
   - Indique-moi les droits minimaux exacts pour le PAT (lecture `Contents: read-only` pour CodeGraph, ou écriture uniquement si réplication miroir activée) et le nom de variable `*_FILE` / `*_env` à poser côté serveur Trimtab.

### Mon projet (à compléter avant d'envoyer)
- **Objectif & stack** : <décris ton projet, ta stack et ton hébergement cible>
- **Dossier code local** : <ex. ~/projets/{project_id} ou D:\Projet\{project_id}>
- **Dossier Vault Obsidian** : <ex. ~/Obsidian/{project_id} ou C:\Users\...\Mon Drive\{project_id} Obsidian>
- **Dépôt code distant** : <ex. https://github.com/<org>/{project_id}.git>
- **Trimtab local ou standalone distant ?** : <local sur ce poste / standalone distant sur {api_url}>

Commence par vérifier mes paramètres et prépare le squelette + le dossier `pack/` prêt à importer dans Trimtab.
"#
    )
}

/// Script Bash autonome (Linux/macOS) pour initialiser le dépôt code, le Vault Obsidian avec
/// `--git-dir` hors dossier cloud, la synchro périodique local → distant et le kit `AGENTS.md`.
pub fn render_sync_setup_script_bash(project_id: &str, api_url: &str) -> String {
    let env_slug = project_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>();
    format!(
        r##"#!/usr/bin/env bash
# Bootstrap & synchronisation locale <-> distante pour le projet Trimtab `{project_id}`.
# 100 % open-source, agnostique et zéro secret en dur (D010).
set -euo pipefail

PROJECT_ID="{project_id}"
TRIMTAB_URL="{api_url}"

# === 1. Adaptez ces chemins / URLs avant exécution ===
CODE_DIR="${{CODE_DIR:-$HOME/projets/$PROJECT_ID}}"
VAULT_DIR="${{VAULT_DIR:-$HOME/Obsidian/$PROJECT_ID}}"
# Si VAULT_DIR est dans Google Drive / iCloud / Syncthing, gardez VAULT_GIT_DIR EN DEHORS !
VAULT_GIT_DIR="${{VAULT_GIT_DIR:-$HOME/.trimtab-vault-git/$PROJECT_ID.git}}"
CODE_REMOTE_URL="${{CODE_REMOTE_URL:-}}"   # ex. https://github.com/org/$PROJECT_ID.git
VAULT_REMOTE_URL="${{VAULT_REMOTE_URL:-}}" # ex. https://forge.example/org/$PROJECT_ID-vault.git

echo "[1/4] Préparation du dépôt code : $CODE_DIR"
mkdir -p "$CODE_DIR"
if [ ! -d "$CODE_DIR/.git" ]; then
  git -C "$CODE_DIR" init -b main
fi
if [ ! -f "$CODE_DIR/.gitignore" ]; then
  printf ".env\n.env.*\n!.env.example\n*.key\n*.pem\nnode_modules/\ntarget/\ndist/\n" > "$CODE_DIR/.gitignore"
fi
if [ -n "$CODE_REMOTE_URL" ]; then
  git -C "$CODE_DIR" remote get-url origin >/dev/null 2>&1 \
    && git -C "$CODE_DIR" remote set-url origin "$CODE_REMOTE_URL" \
    || git -C "$CODE_DIR" remote add origin "$CODE_REMOTE_URL"
fi

echo "[2/4] Préparation du Vault Obsidian : $VAULT_DIR"
mkdir -p "$VAULT_DIR"/{{01-Plan-et-Securite,02-Depots,03-Architecture,04-Decisions,05-Journal,pack}}
[ -f "$VAULT_DIR/00-Commencer-ici.md" ] || printf "# %s\n\nProjet gouverné par Trimtab (\`%s\`).\n" "$PROJECT_ID" "$TRIMTAB_URL" > "$VAULT_DIR/00-Commencer-ici.md"
[ -f "$VAULT_DIR/04-Decisions/Registre.md" ] || printf "# Registre des décisions — %s\n" "$PROJECT_ID" > "$VAULT_DIR/04-Decisions/Registre.md"
[ -f "$VAULT_DIR/05-Journal/Journal.md" ] || printf "# Journal — %s\n" "$PROJECT_ID" > "$VAULT_DIR/05-Journal/Journal.md"

echo "[3/4] Initialisation Git du Vault hors dossier cloud : $VAULT_GIT_DIR"
mkdir -p "$(dirname "$VAULT_GIT_DIR")"
if [ ! -d "$VAULT_GIT_DIR" ]; then
  git --git-dir="$VAULT_GIT_DIR" --work-tree="$VAULT_DIR" init -b main
fi
if [ -n "$VAULT_REMOTE_URL" ]; then
  git --git-dir="$VAULT_GIT_DIR" remote get-url origin >/dev/null 2>&1 \
    && git --git-dir="$VAULT_GIT_DIR" remote set-url origin "$VAULT_REMOTE_URL" \
    || git --git-dir="$VAULT_GIT_DIR" remote add origin "$VAULT_REMOTE_URL"
fi

SYNC_SCRIPT="$HOME/.trimtab-vault-git/sync-$PROJECT_ID.sh"
cat > "$SYNC_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
git --git-dir="$VAULT_GIT_DIR" --work-tree="$VAULT_DIR" add -A
if ! git --git-dir="$VAULT_GIT_DIR" --work-tree="$VAULT_DIR" diff --cached --quiet; then
  git --git-dir="$VAULT_GIT_DIR" --work-tree="$VAULT_DIR" commit -m "sync(vault): mise à jour automatique \$(date -Iseconds)"
fi
if git --git-dir="$VAULT_GIT_DIR" remote get-url origin >/dev/null 2>&1; then
  git --git-dir="$VAULT_GIT_DIR" --work-tree="$VAULT_DIR" push -u origin main
fi
EOF
chmod +x "$SYNC_SCRIPT"

echo "[4/4] Terminé !"
echo "  - Synchroniser le vault maintenant : $SYNC_SCRIPT"
echo "  - Cron (toutes les 10 min)        : (crontab -l 2>/dev/null; echo '*/10 * * * * $SYNC_SCRIPT') | crontab -"
echo "  - Token Git côté serveur Trimtab  : poser TRIMTAB_GITHUB_TOKEN_{env_slug} (via *_FILE) avec droits Contents: read-only."
echo "  - Importer $VAULT_DIR/pack/       : $TRIMTAB_URL → Projets & Setup → Importer dossier pack/."
"##
    )
}

/// Script PowerShell autonome (Windows) pour initialiser le dépôt code, le Vault Obsidian avec
/// `--git-dir` hors Google Drive/OneDrive et créer la Tâche planifiée Windows de synchronisation.
pub fn render_sync_setup_script_ps1(project_id: &str, api_url: &str) -> String {
    let env_slug = project_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>();
    format!(
        r##"# Bootstrap & synchronisation locale <-> distante (Windows PowerShell) pour Trimtab `{project_id}`.
# 100 % open-source, agnostique et zéro secret en dur (D010).
param(
  [string]$CodeDir        = "D:\Projet\{project_id}",
  [string]$VaultDir       = "$env:USERPROFILE\Obsidian\{project_id}",
  # Gardez VaultGitDir HORS de Google Drive / OneDrive pour éviter toute corruption de .git !
  [string]$VaultGitDir    = "$env:USERPROFILE\.trimtab-vault-git\{project_id}.git",
  [string]$CodeRemoteUrl  = "",
  [string]$VaultRemoteUrl = "",
  [switch]$InstallScheduledTask
)
$ErrorActionPreference = "Stop"
$ProjectId  = "{project_id}"
$TrimtabUrl = "{api_url}"

Write-Host "[1/4] Dépôt code : $CodeDir" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $CodeDir | Out-Null
if (-not (Test-Path (Join-Path $CodeDir ".git"))) {{
  git -C $CodeDir init -b main
}}
$gitignore = Join-Path $CodeDir ".gitignore"
if (-not (Test-Path $gitignore)) {{
  Set-Content -Path $gitignore -Encoding UTF8 -Value ".env`n.env.*`n!.env.example`n*.key`n*.pem`nnode_modules/`ntarget/`ndist/`n"
}}
if ($CodeRemoteUrl) {{
  git -C $CodeDir remote get-url origin 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) {{ git -C $CodeDir remote set-url origin $CodeRemoteUrl }}
  else {{ git -C $CodeDir remote add origin $CodeRemoteUrl }}
}}

Write-Host "[2/4] Vault Obsidian : $VaultDir" -ForegroundColor Cyan
foreach ($sub in @("01-Plan-et-Securite","02-Depots","03-Architecture","04-Decisions","05-Journal","pack")) {{
  New-Item -ItemType Directory -Force -Path (Join-Path $VaultDir $sub) | Out-Null
}}
$accueil = Join-Path $VaultDir "00-Commencer-ici.md"
if (-not (Test-Path $accueil)) {{
  Set-Content -Path $accueil -Encoding UTF8 -Value "# $ProjectId`n`nProjet gouverné par Trimtab (``$TrimtabUrl``).`n"
}}

Write-Host "[3/4] Git du Vault hors dossier cloud : $VaultGitDir" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $VaultGitDir) | Out-Null
if (-not (Test-Path $VaultGitDir)) {{
  git --git-dir="$VaultGitDir" --work-tree="$VaultDir" init -b main
}}
if ($VaultRemoteUrl) {{
  git --git-dir="$VaultGitDir" remote get-url origin 2>$null | Out-Null
  if ($LASTEXITCODE -eq 0) {{ git --git-dir="$VaultGitDir" remote set-url origin $VaultRemoteUrl }}
  else {{ git --git-dir="$VaultGitDir" remote add origin $VaultRemoteUrl }}
}}

$SyncScript = Join-Path (Split-Path -Parent $VaultGitDir) "sync-$ProjectId.ps1"
@"
`$ErrorActionPreference = 'Stop'
git --git-dir='$VaultGitDir' --work-tree='$VaultDir' add -A
git --git-dir='$VaultGitDir' --work-tree='$VaultDir' diff --cached --quiet
if (`$LASTEXITCODE -ne 0) {{
  `$ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
  git --git-dir='$VaultGitDir' --work-tree='$VaultDir' commit -m "sync(vault): `$ts"
}}
git --git-dir='$VaultGitDir' remote get-url origin 2>`$null | Out-Null
if (`$LASTEXITCODE -eq 0) {{
  git --git-dir='$VaultGitDir' --work-tree='$VaultDir' push -u origin main
}}
"@ | Set-Content -Path $SyncScript -Encoding UTF8

if ($InstallScheduledTask) {{
  $TaskName = "TrimtabVaultSync-$ProjectId"
  $Action   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -File `"$SyncScript`""
  $Trigger  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 10)
  Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Force | Out-Null
  Write-Host "Tâche planifiée Windows '$TaskName' active (toutes les 10 min)." -ForegroundColor Green
}}

Write-Host "[4/4] Prêt !" -ForegroundColor Green
Write-Host "  - Recommandé (v1.13.0)     : utilisez le compagnon graphique 'trimtab-sync' (System Tray + UI locale, remplace les tâches planifiées par projet)"
Write-Host "  - Synchro manuelle         : powershell -File `"$SyncScript`""
Write-Host "  - Secret serveur Trimtab   : TRIMTAB_GITHUB_TOKEN_{env_slug} (via *_FILE, droits Contents: read-only)"
Write-Host "  - Importer le dossier pack : $TrimtabUrl -> Projets & Setup -> Importer dossier pack/"
"##
    )
}

/// Extrait Docker Compose `git-sync` durci et agnostique pour synchroniser un vault distant
/// en lecture seule sur une instance Trimtab standalone distante.
pub fn render_remote_vault_sync_compose(project_id: &str) -> String {
    let env_slug = project_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect::<String>();
    format!(
        r#"# Recommandé depuis Trimtab v1.12.0 : Vault Git natif dans `pack.yaml` (zéro sidecar git-sync !)
# Déclarez directement dans Projets & Setup → Vaults (ou pack.yaml) :
#   vaults:
#     - id: principal
#       name: "Vault {project_id}"
#       git_url: "https://git.exemple.tld/org/{project_id}-vault.git"
#       branch: "main"
#       token_env: "TRIMTAB_GITHUB_TOKEN_{env_slug}"   # résolu via *_FILE en priorité (D010)
#       role: docs
#
# Repli optionnel (sidecar Docker Compose `git-sync` durci) si vous préférez un volume local monté :
services:
  vault-sync-{project_id}:
    image: registry.k8s.io/git-sync/git-sync:v4.4.0
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    environment:
      GITSYNC_REPO: "${{{env_slug}_VAULT_REPO_URL}}"
      GITSYNC_REF: "main"
      GITSYNC_ROOT: "/vault"
      GITSYNC_LINK: "current"
      GITSYNC_PERIOD: "60s"
      GITSYNC_USERNAME: "${{{env_slug}_VAULT_GIT_USER:-x-access-token}}"
      GITSYNC_PASSWORD_FILE: "/run/secrets/{project_id}_vault_token"
    volumes:
      - trimtab_vault_{project_id}:/vault
      - ./secrets/{project_id}_vault_token:/run/secrets/{project_id}_vault_token:ro
    tmpfs:
      - /tmp

  # Dans votre service `trimtab`, montez ensuite ce volume en lecture seule :
  #   volumes:
  #     - trimtab_vault_{project_id}:/vaults/{project_id}:ro
  # Puis déclarez le vault dans Projets & Setup : path = "/vaults/{project_id}/current"

volumes:
  trimtab_vault_{project_id}:
"#
    )
}

/// Prompt de « Check Total / Preflight » à envoyer à l'agent dédié au nouveau projet AVANT le
/// vrai prompt de développement afin de vérifier 100 % du câblage Trimtab/Git/Vault/CodeGraph.
pub fn render_preflight_check_prompt(project_id: &str, api_url: &str) -> String {
    format!(
        r#"Avant de coder quoi que ce soit, exécute un **Check Total (Preflight)** en lecture seule sur le projet `{project_id}` gouverné par **Trimtab** (`{api_url}`) et renvoie-moi un tableau de synthèse `OK / KO` avec les actions correctives précises pour tout point en `KO`.

### Contrôles obligatoires (exécute chaque vérification via tes outils réels)
1. **Connexion MCP Trimtab & projet actif** :
   - Appelle `list_projects()` et vérifie que `project_id: "{project_id}"` apparaît bien dans la liste.
2. **État du pilotage (Tour 0)** :
   - Appelle `list_tasks(project_id="{project_id}")`, `list_inbox(project_id="{project_id}")` et `list_open_waits(project_id="{project_id}")`.
   - Vérifie qu'aucune attente bloquante orpheline ne bloque le démarrage.
3. **Règles & portes actives (`get_task_context`)** :
   - Crée une tâche de cadrage initial (ou vérifie une tâche existante), appelle `get_task_context(project_id="{project_id}", task_id=...)` et confirme que **nos règles métier custom** (`rules`) et nos portes (`gates_next`) remontent bien (pas seulement le pack par défaut).
   - *(Si tu as créé une tâche uniquement pour le test, laisse-la prête en `triage`/`plan` pour le vrai démarrage ou annule-la proprement avec `cancel_task`.)*
4. **Vault Obsidian & mémoire vectorielle** :
   - Appelle `vault_list(project_id="{project_id}")` : vérifie le nombre de notes visibles et l'accès à `00-Commencer-ici.md` (`vault_read`).
   - Appelle `memory_search(project_id="{project_id}", query="objectif architecture règles")` : vérifie que Qdrant renvoie des extraits pertinents (et non une liste vide).
5. **Dépôt Git local & graphe de code (`CodeGraph`)** :
   - Vérifie en local `git status`, `git remote -v` et `git branch -vv` (branche `main` propre et reliée à `origin`).
   - Appelle `graph_search(project_id="{project_id}", query="")` (ou `graph_reindex` si 0 symbole alors que du code est poussé sur `origin/main`) pour confirmer que Trimtab accède au dépôt distant (jeton `*_env` / `*_FILE` valide).
6. **Sécurité & hygiène (D010)** :
   - Vérifie que `AGENTS.md` (et `CLAUDE.md`) sont présents à la racine du dépôt et qu'aucun fichier `.env` ou secret en clair n'est suivi par Git (`git ls-files`).

### Format de sortie attendu
- Un tableau Markdown : `Contrôle | Statut (OK / WARN / KO) | Preuve factuelle | Action corrective si KO`.
- Un verdict final explicite : **`PRÊT POUR CODER`** ou **`BLOQUÉ (points à corriger d'abord)`**.
- **N'écris encore aucun code applicatif** tant que je n'ai pas donné le GO suite à ce rapport.
"#
    )
}

/// Écrit les fichiers demandés dans `dir` et renvoie leurs chemins créés.
pub fn write_bootstrap_files(
    dir: &Path,
    project_id: &str,
    api_url: &str,
    target: BootstrapTarget,
) -> std::io::Result<Vec<PathBuf>> {
    let content = render_bootstrap_markdown(project_id, api_url);
    let filenames: &[&str] = match target {
        BootstrapTarget::Agents => &["AGENTS.md"],
        BootstrapTarget::Claude => &["CLAUDE.md"],
        BootstrapTarget::All => &["AGENTS.md", "CLAUDE.md"],
    };
    let mut written = Vec::with_capacity(filenames.len());
    for name in filenames {
        let path = dir.join(name);
        std::fs::write(&path, &content)?;
        written.push(path);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::{
        render_bootstrap_markdown, render_onboarding_agent_prompt, render_preflight_check_prompt,
        render_remote_vault_sync_compose, render_sync_setup_script_bash,
        render_sync_setup_script_ps1, write_bootstrap_files, BootstrapTarget,
        MCP_PROTOCOL_LOOP_INSTRUCTIONS,
    };
    use tempfile::tempdir;

    #[test]
    fn renders_and_writes_minimal_bootstrap_files() {
        let md = render_bootstrap_markdown("trimtab", "http://127.0.0.1:7420");
        assert!(md.contains("Tour 0"));
        assert!(md.contains("get_task_context"));
        assert!(md.contains("takeover: true"));
        assert!(md.contains("http://127.0.0.1:7420/v1/projects/trimtab"));
        assert!(md.contains("--project trimtab"));

        let dir = tempdir().expect("tempdir");
        let files = write_bootstrap_files(
            dir.path(),
            "trimtab",
            "http://127.0.0.1:7420",
            BootstrapTarget::All,
        )
        .expect("write");
        assert_eq!(files.len(), 2);
        assert!(dir.path().join("AGENTS.md").is_file());
        assert!(dir.path().join("CLAUDE.md").is_file());
    }

    #[test]
    fn renders_onboarding_sync_scripts_compose_and_preflight_prompt() {
        let prompt = render_onboarding_agent_prompt("mon-site", "Mon Site", "http://10.0.0.5:7420");
        assert!(prompt.contains("mon-site"));
        assert!(prompt.contains("Mon Site"));
        assert!(prompt.contains("--git-dir"));
        assert!(prompt.contains("Importer YAML"));

        let sh = render_sync_setup_script_bash("mon-site", "http://10.0.0.5:7420");
        assert!(sh.contains("VAULT_GIT_DIR"));
        assert!(sh.contains("TRIMTAB_GITHUB_TOKEN_MON_SITE"));

        let ps1 = render_sync_setup_script_ps1("mon-site", "http://10.0.0.5:7420");
        assert!(ps1.contains("Register-ScheduledTask"));
        assert!(ps1.contains("TRIMTAB_GITHUB_TOKEN_MON_SITE"));

        let compose = render_remote_vault_sync_compose("mon-site");
        assert!(compose.contains("git-sync"));
        assert!(compose.contains("MON_SITE_VAULT_REPO_URL"));
        assert!(compose.contains("cap_drop: [ALL]"));

        let preflight = render_preflight_check_prompt("mon-site", "http://10.0.0.5:7420");
        assert!(preflight.contains("vault_list"));
        assert!(preflight.contains("memory_search"));
        assert!(preflight.contains("graph_search"));
        assert!(preflight.contains("PRÊT POUR CODER"));

        assert!(MCP_PROTOCOL_LOOP_INSTRUCTIONS.contains("get_task_context"));
    }
}
