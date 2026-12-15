//! Commande `trimtab init` : génère `.env`, un squelette `packs/<projet>/` prêt à l'emploi
//! et un guide Zitadel / OpenBao / Qdrant / Prometheus prêt à copier (zéro couplage métier, D001).

use std::path::{Path, PathBuf};

use clap::Args;
use serde::Serialize;

const DEFAULT_PROTOCOLS_YAML: &str = include_str!("../../packs/default/protocols.yaml");
const DEFAULT_RULES_YAML: &str = include_str!("../../packs/default/rules.yaml");
const DEFAULT_INFERENCE_YAML: &str = include_str!("../../packs/default/inference.example.yaml");
const DEFAULT_REPOS_YAML: &str = include_str!("../../packs/default/repos.example.yaml");

const TPL_VAULT_ACCUEIL: &str = include_str!("../../templates/project-vault/00-Accueil.md");
const TPL_VAULT_GOUVERNANCE: &str =
    include_str!("../../templates/project-vault/01-Plan-et-Securite/00-Gouvernance-et-Regles.md");
const TPL_VAULT_DEPOTS: &str = include_str!("../../templates/project-vault/02-Depots/00-Depots.md");
const TPL_VAULT_VAULTS: &str = include_str!("../../templates/project-vault/03-Vaults/00-Vaults.md");
const TPL_VAULT_CATALOGUE: &str =
    include_str!("../../templates/project-vault/04-Ressources/00-Catalogue.md");
const TPL_VAULT_RADAR: &str =
    include_str!("../../templates/project-vault/05-Radar-Veille/00-Veille-Tech.md");
const TPL_VAULT_PACK_YAML: &str = include_str!("../../templates/project-vault/pack/pack.yaml");
const TPL_VAULT_PROTOCOLS_YAML: &str =
    include_str!("../../templates/project-vault/pack/protocols.yaml");
const TPL_VAULT_RULES_YAML: &str = include_str!("../../templates/project-vault/pack/rules.yaml");
const TPL_VAULT_REPOS_YAML: &str = include_str!("../../templates/project-vault/pack/repos.yaml");
const TPL_VAULT_RESOURCES_YAML: &str =
    include_str!("../../templates/project-vault/pack/resources.yaml");
const TPL_VAULT_INFERENCE_YAML: &str =
    include_str!("../../templates/project-vault/pack/inference.yaml");

#[derive(Debug, Default, Args)]
pub struct InitArgs {
    /// Identifiant du projet à initialiser (ex. `mon-projet`, lettres/chiffres/`-`/`_`).
    #[arg(long, default_value = "mon-projet")]
    pub project: String,

    /// Nom lisible du projet dans l'interface Trimtab.
    #[arg(long)]
    pub name: Option<String>,

    /// Répertoire cible où créer `.env` et `packs/<projet>/` (ou dépôt code avec `--remote`).
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,

    /// Instancie un Vault Obsidian Projet complet (template open-source Step 0) dans ce dossier.
    #[arg(long)]
    pub vault: Option<PathBuf>,

    /// URL d'une instance Trimtab distante (ex. `https://trimtab.exemple.fr`) : initialise le dépôt
    /// code (`AGENTS.md`, `CLAUDE.md`, `.mcp.json`), le vault (`--git-dir` hors dossier cloud) et
    /// les scripts de synchronisation en une seule commande depuis le poste développeur (V1.12.0).
    #[arg(long)]
    pub remote: Option<String>,

    /// URL Git du vault Obsidian (écrite en `vaults[].git_url` dans `pack.yaml` et configurée comme `origin`).
    #[arg(long)]
    pub vault_git_url: Option<String>,

    /// Emplacement explicite du `--git-dir` du vault (hors dossier Google Drive / OneDrive / iCloud).
    #[arg(long)]
    pub vault_git_dir: Option<PathBuf>,

    /// Branche Git du vault Obsidian (défaut : `main`).
    #[arg(long)]
    pub vault_branch: Option<String>,

    /// Nom de variable d'environnement du jeton Git du vault (résolu via `<VAR>_FILE` en priorité, D010).
    #[arg(long)]
    pub vault_token_env: Option<String>,

    /// Nom de variable d'environnement du jeton Bearer pour interroger `--remote` (`/v1/admin/bootstrap`, D010).
    #[arg(long)]
    pub token_env: Option<String>,

    /// Pré-remplit la section OIDC / Zitadel dans `.env`.
    #[arg(long)]
    pub with_oidc: bool,

    /// Pré-remplit la section secrets `*_FILE` (OpenBao / Docker secrets) et Qdrant externe dans `.env`.
    #[arg(long)]
    pub with_openbao: bool,

    /// Autorise l'écrasement des fichiers existants.
    #[arg(long)]
    pub force: bool,

    /// Affiche le résultat au format JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Serialize)]
pub struct InitReport {
    pub project_id: String,
    pub target_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_url: Option<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub remote_bootstrap_fetched: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault_git_dir: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sync_scripts: Vec<String>,
    pub created: Vec<String>,
    pub skipped: Vec<String>,
}

const fn is_false(v: &bool) -> bool {
    !*v
}

pub async fn handle_init_cmd(args: InitArgs) -> Result<(), Box<dyn std::error::Error>> {
    let report = run_init_async(&args).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Initialisation Trimtab terminée pour le projet '{}' dans {} :",
            report.project_id, report.target_dir
        );
        for f in &report.created {
            println!("  [+] {f}");
        }
        for f in &report.skipped {
            println!("  [=] {f} (déjà présent, conservé — utilisez --force pour remplacer)");
        }
        println!();
        if let Some(ref remote) = report.remote_url {
            println!("Mode instance distante : {remote}");
            if let Some(ref git_dir) = report.vault_git_dir {
                println!("  • Vault Git isolé hors dossier cloud (--git-dir) : {git_dir}");
            }
            println!("Prochaines étapes :");
            println!("  1. Vérifiez .mcp.json et AGENTS.md dans votre dépôt code.");
            println!(
                "  2. Importez packs/{}/pack.yaml dans {remote} (Projets & Setup → Importer YAML) si le projet n'existe pas encore.",
                report.project_id
            );
            if !report.sync_scripts.is_empty() {
                println!(
                    "  3. Lancez le script de synchronisation généré : {}",
                    report.sync_scripts.join(" ou ")
                );
            }
        } else {
            println!("Prochaines étapes :");
            println!("  1. Vérifiez .env puis démarrez : docker compose up -d --build");
            println!("  2. Lancez le diagnostic : trimtab doctor");
            println!(
                "  3. Consultez packs/{}/GUIDE-BOOTSTRAP.md pour Zitadel & OpenBao (*_FILE).",
                report.project_id
            );
        }
    }
    Ok(())
}

/// Exécute `trimtab init` en mode local ou distant (`--remote <url>`).
pub async fn run_init_async(args: &InitArgs) -> Result<InitReport, Box<dyn std::error::Error>> {
    if let Some(ref remote_raw) = args.remote {
        return run_init_remote(args, remote_raw).await;
    }
    run_init(args)
}

pub fn run_init(args: &InitArgs) -> Result<InitReport, Box<dyn std::error::Error>> {
    let project_id = args.project.trim();
    if project_id.is_empty()
        || !project_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "identifiant de projet invalide '{project_id}' : utilisez uniquement [a-zA-Z0-9_-]"
        )
        .into());
    }

    let project_name = sanitize_project_name(
        args.name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(project_id),
    );
    let ValidatedVaultGitArgs {
        git_url: vault_git_url,
        branch: vault_branch,
        token_env: vault_token_env,
    } = validate_vault_git_cli_args(args)?;

    let pack_dir = args.dir.join("packs").join(project_id);
    std::fs::create_dir_all(&pack_dir)?;

    let mut created = Vec::new();
    let mut skipped = Vec::new();

    let env_content = render_env_template(
        project_id,
        args.with_oidc,
        args.with_openbao,
        args.vault.as_deref(),
    );
    write_managed(
        &args.dir.join(".env"),
        &env_content,
        args.force,
        &mut created,
        &mut skipped,
    )?;

    let pack_yaml = render_pack_yaml(
        project_id,
        &project_name,
        args.vault.is_some() && vault_git_url.is_none(),
        vault_git_url.as_deref(),
        vault_branch.as_deref(),
        vault_token_env.as_deref(),
    );
    write_managed(
        &pack_dir.join("pack.yaml"),
        &pack_yaml,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("protocols.yaml"),
        DEFAULT_PROTOCOLS_YAML,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("rules.yaml"),
        DEFAULT_RULES_YAML,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("inference.yaml"),
        DEFAULT_INFERENCE_YAML,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("repos.yaml"),
        DEFAULT_REPOS_YAML,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("resources.yaml"),
        &render_tpl(TPL_VAULT_RESOURCES_YAML, project_id, &project_name),
        args.force,
        &mut created,
        &mut skipped,
    )?;

    let guide = render_bootstrap_guide(project_id);
    write_managed(
        &pack_dir.join("GUIDE-BOOTSTRAP.md"),
        &guide,
        args.force,
        &mut created,
        &mut skipped,
    )?;

    let vault_dir_str = if let Some(ref vault_root) = args.vault {
        instantiate_project_vault(
            vault_root,
            project_id,
            &project_name,
            args.force,
            &mut created,
            &mut skipped,
        )?;
        Some(vault_root.display().to_string())
    } else {
        None
    };

    Ok(InitReport {
        project_id: project_id.to_string(),
        target_dir: args.dir.display().to_string(),
        vault_dir: vault_dir_str,
        remote_url: None,
        remote_bootstrap_fetched: false,
        vault_git_dir: None,
        sync_scripts: Vec::new(),
        created,
        skipped,
    })
}

async fn run_init_remote(
    args: &InitArgs,
    remote_raw: &str,
) -> Result<InitReport, Box<dyn std::error::Error>> {
    let project_id = args.project.trim();
    if project_id.is_empty()
        || !project_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "identifiant de projet invalide '{project_id}' : utilisez uniquement [a-zA-Z0-9_-]"
        )
        .into());
    }

    let remote_url = validate_remote_api_url(remote_raw)?;
    let ValidatedVaultGitArgs {
        git_url: vault_git_url,
        branch: vault_branch_opt,
        token_env: vault_token_env,
    } = validate_vault_git_cli_args(args)?;
    let vault_branch = vault_branch_opt.as_deref().unwrap_or("main");

    let mut project_name = sanitize_project_name(
        args.name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(project_id),
    );

    // 1. Interrogation optionnelle de GET <remote>/v1/admin/bootstrap (D010 : jeton *_FILE prioritaire)
    let auth_token = match args
        .token_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(var) => {
            validate_cli_env_name(var)?;
            crate::security::resolve_secret(var)?
        }
        None => crate::security::resolve_secret("TRIMTAB_AUTH_TOKEN")
            .ok()
            .flatten(),
    };

    let fetched = fetch_remote_bootstrap(&remote_url, project_id, auth_token.as_deref()).await;
    let remote_bootstrap_fetched = fetched.is_some();
    if let Some(ref boot) = fetched {
        if let Some(n) = boot
            .get("project_name")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if args.name.is_none() {
                project_name = sanitize_project_name(n);
            }
        }
    }

    let agents_md = fetched
        .as_ref()
        .and_then(|v| v.get("agents_md").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| {
            crate::cli::bootstrap::render_bootstrap_markdown(project_id, &remote_url)
        });
    let mcp_config_json = fetched
        .as_ref()
        .and_then(|v| v.get("mcp_config_json").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| {
            serde_json::to_string_pretty(&serde_json::json!({
                "mcpServers": {
                    "trimtab": {
                        "url": format!("{remote_url}/mcp")
                    }
                }
            }))
            .unwrap_or_else(|_| "{}".to_string())
        });
    let sync_sh = fetched
        .as_ref()
        .and_then(|v| {
            v.get("sync_script_bash")
                .and_then(serde_json::Value::as_str)
        })
        .map(str::to_string)
        .unwrap_or_else(|| {
            crate::cli::bootstrap::render_sync_setup_script_bash(project_id, &remote_url)
        });
    let sync_ps1 = fetched
        .as_ref()
        .and_then(|v| v.get("sync_script_ps1").and_then(serde_json::Value::as_str))
        .map(str::to_string)
        .unwrap_or_else(|| {
            crate::cli::bootstrap::render_sync_setup_script_ps1(project_id, &remote_url)
        });

    std::fs::create_dir_all(&args.dir)?;
    let mut created = Vec::new();
    let mut skipped = Vec::new();

    // 2. Initialisation du dépôt code (git init si absent + AGENTS.md + CLAUDE.md + .mcp.json)
    init_git_repo_if_needed(&args.dir, "main")?;
    write_managed(
        &args.dir.join("AGENTS.md"),
        &agents_md,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &args.dir.join("CLAUDE.md"),
        &agents_md,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &args.dir.join(".mcp.json"),
        &mcp_config_json,
        args.force,
        &mut created,
        &mut skipped,
    )?;

    // 3. Squelette packs/<project_id>/ prêt à importer dans le serveur distant (Vault Git natif si fourni)
    let pack_dir = args.dir.join("packs").join(project_id);
    std::fs::create_dir_all(&pack_dir)?;
    let pack_yaml = render_pack_yaml(
        project_id,
        &project_name,
        args.vault.is_some() && vault_git_url.is_none(),
        vault_git_url.as_deref(),
        Some(vault_branch),
        vault_token_env.as_deref(),
    );
    write_managed(
        &pack_dir.join("pack.yaml"),
        &pack_yaml,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("protocols.yaml"),
        DEFAULT_PROTOCOLS_YAML,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("rules.yaml"),
        DEFAULT_RULES_YAML,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("inference.yaml"),
        DEFAULT_INFERENCE_YAML,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("repos.yaml"),
        DEFAULT_REPOS_YAML,
        args.force,
        &mut created,
        &mut skipped,
    )?;
    write_managed(
        &pack_dir.join("resources.yaml"),
        &render_tpl(TPL_VAULT_RESOURCES_YAML, project_id, &project_name),
        args.force,
        &mut created,
        &mut skipped,
    )?;

    // 4. Vault Obsidian local + dépôt Git avec --git-dir isolé hors dossier cloud (D004/D012)
    let mut vault_dir_str = None;
    let mut vault_git_dir_str = None;
    if let Some(ref vault_root) = args.vault {
        instantiate_project_vault(
            vault_root,
            project_id,
            &project_name,
            args.force,
            &mut created,
            &mut skipped,
        )?;
        write_managed(
            &vault_root.join(".gitignore"),
            ".obsidian/workspace*.json\n.trash/\n*.tmp\n",
            args.force,
            &mut created,
            &mut skipped,
        )?;
        let git_dir = args.vault_git_dir.clone().unwrap_or_else(|| {
            args.dir
                .join(".trimtab")
                .join("vault-git")
                .join(format!("{project_id}.git"))
        });
        init_separated_vault_git(vault_root, &git_dir, vault_branch, vault_git_url.as_deref())?;
        vault_dir_str = Some(vault_root.display().to_string());
        vault_git_dir_str = Some(git_dir.display().to_string());
    }

    // 5. Scripts de synchronisation autonomes (.sh & .ps1)
    let scripts_dir = args.dir.join(".trimtab");
    std::fs::create_dir_all(&scripts_dir)?;
    let sh_path = scripts_dir.join(format!("sync-{project_id}.sh"));
    let ps1_path = scripts_dir.join(format!("sync-{project_id}.ps1"));
    write_managed(&sh_path, &sync_sh, args.force, &mut created, &mut skipped)?;
    write_managed(&ps1_path, &sync_ps1, args.force, &mut created, &mut skipped)?;

    Ok(InitReport {
        project_id: project_id.to_string(),
        target_dir: args.dir.display().to_string(),
        vault_dir: vault_dir_str,
        remote_url: Some(remote_url),
        remote_bootstrap_fetched,
        vault_git_dir: vault_git_dir_str,
        sync_scripts: vec![
            sh_path.display().to_string(),
            ps1_path.display().to_string(),
        ],
        created,
        skipped,
    })
}

fn validate_remote_api_url(raw: &str) -> Result<String, Box<dyn std::error::Error>> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("URL --remote vide".into());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("URL --remote invalide : caractère de contrôle interdit".into());
    }
    let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
        return Err("URL --remote invalide : utilisez http:// ou https://".into());
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err(
            "URL --remote invalide : seuls les schémas http:// et https:// sont autorisés".into(),
        );
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("URL --remote invalide : hôte manquant".into());
    }
    if authority.contains('@') {
        return Err(
            "URL --remote refusée (D010) : aucun identifiant en clair dans l'URL — utilisez --token-env"
                .into(),
        );
    }
    Ok(trimmed.to_string())
}

fn validate_cli_env_name(raw: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut chars = raw.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !first_ok || !rest_ok {
        return Err(format!(
            "nom de variable d'environnement invalide '{raw}' : utilisez [A-Za-z_][A-Za-z0-9_]* (jamais un secret brut, D010)"
        )
        .into());
    }
    Ok(())
}

async fn fetch_remote_bootstrap(
    remote_url: &str,
    project_id: &str,
    token: Option<&str>,
) -> Option<serde_json::Value> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .ok()?;
    let mut req = client
        .get(format!("{remote_url}/v1/admin/bootstrap"))
        .query(&[("project_id", project_id), ("api_url", remote_url)]);
    if let Some(tok) = token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<serde_json::Value>().await.ok()
}

fn sanitize_project_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

struct ValidatedVaultGitArgs {
    git_url: Option<String>,
    branch: Option<String>,
    token_env: Option<String>,
}

fn validate_vault_git_cli_args(
    args: &InitArgs,
) -> Result<ValidatedVaultGitArgs, Box<dyn std::error::Error>> {
    let vault_git_url = match args
        .vault_git_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(crate::forge::validate_git_clone_url(raw)?),
        None => None,
    };
    let vault_branch = match args
        .vault_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(br) => {
            if br.starts_with('-') || br.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(format!("branche Git de vault invalide : '{br}'").into());
            }
            Some(br.to_string())
        }
        None => None,
    };
    let vault_token_env = match args
        .vault_token_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(v) => {
            validate_cli_env_name(v)?;
            Some(v.to_string())
        }
        None => None,
    };
    Ok(ValidatedVaultGitArgs {
        git_url: vault_git_url,
        branch: vault_branch,
        token_env: vault_token_env,
    })
}

fn init_git_repo_if_needed(
    repo_dir: &Path,
    default_branch: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if repo_dir.join(".git").exists() {
        return Ok(());
    }
    let canon_repo = std::fs::canonicalize(repo_dir)?;
    let out = std::process::Command::new("git")
        .arg("init")
        .arg("-b")
        .arg(default_branch)
        .arg("--")
        .arg(&canon_repo)
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "échec git init dans {} : {}",
            canon_repo.display(),
            stderr.trim()
        )
        .into());
    }
    Ok(())
}

fn normalize_logical_path(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                let _ = normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn resolve_nonexistent_against_existing_ancestor(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut suffix = Vec::new();
    let mut cur = path.to_path_buf();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            return normalize_logical_path(path);
        };
        suffix.push(name.to_os_string());
        if !cur.pop() {
            return normalize_logical_path(path);
        }
    }
    let mut base = std::fs::canonicalize(&cur).unwrap_or_else(|_| normalize_logical_path(&cur));
    for seg in suffix.into_iter().rev() {
        base.push(seg);
    }
    base
}

fn init_separated_vault_git(
    vault_root: &Path,
    git_dir: &Path,
    branch: &str,
    remote_origin_url: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let canon_vault = std::fs::canonicalize(vault_root)?;
    let planned_git = resolve_nonexistent_against_existing_ancestor(git_dir);
    if planned_git.starts_with(&canon_vault) || canon_vault.starts_with(&planned_git) {
        return Err(format!(
            "le répertoire --vault-git-dir ({}) doit être strictement disjoint du dossier du vault ({}) afin d'éviter toute corruption par synchronisation cloud",
            planned_git.display(),
            canon_vault.display()
        )
        .into());
    }
    if let Some(parent) = git_dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::create_dir_all(git_dir)?;
    let canon_git = std::fs::canonicalize(git_dir)?;
    if canon_git.starts_with(&canon_vault) || canon_vault.starts_with(&canon_git) {
        return Err(format!(
            "le répertoire --vault-git-dir ({}) doit être strictement disjoint du dossier du vault ({})",
            canon_git.display(),
            canon_vault.display()
        )
        .into());
    }

    let git_dir_arg = strip_windows_verbatim(&canon_git);
    let work_tree_arg = strip_windows_verbatim(&canon_vault);

    if !canon_git.join("HEAD").exists() {
        let out = std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&git_dir_arg)
            .arg("--work-tree")
            .arg(&work_tree_arg)
            .arg("init")
            .arg("-b")
            .arg(branch)
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "échec initialisation Git du vault (--git-dir {}) : {}",
                canon_git.display(),
                stderr.trim()
            )
            .into());
        }
    }

    if let Some(url) = remote_origin_url {
        let has_origin = std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&git_dir_arg)
            .arg("remote")
            .arg("get-url")
            .arg("origin")
            .output()
            .is_ok_and(|o| o.status.success());
        let mut cmd = std::process::Command::new("git");
        cmd.arg("--git-dir").arg(&git_dir_arg).arg("remote");
        if has_origin {
            cmd.arg("set-url").arg("--").arg("origin").arg(url);
        } else {
            cmd.arg("add").arg("--").arg("origin").arg(url);
        }
        let out = cmd.output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "échec configuration remote origin du vault : {}",
                stderr.trim()
            )
            .into());
        }
    }
    Ok(())
}

fn strip_windows_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    path.to_path_buf()
}

fn render_tpl(tpl: &str, project_id: &str, project_name: &str) -> String {
    tpl.replace("{{PROJECT_ID}}", project_id)
        .replace("{{PROJECT_NAME}}", project_name)
}

/// Instancie le template open-source complet de « Vault Projet Trimtab » dans `vault_root`.
pub fn instantiate_project_vault(
    vault_root: &Path,
    project_id: &str,
    project_name: &str,
    force: bool,
    created: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<(), std::io::Error> {
    let files: &[(&str, &str)] = &[
        ("00-Accueil.md", TPL_VAULT_ACCUEIL),
        (
            "01-Plan-et-Securite/00-Gouvernance-et-Regles.md",
            TPL_VAULT_GOUVERNANCE,
        ),
        ("02-Depots/00-Depots.md", TPL_VAULT_DEPOTS),
        ("03-Vaults/00-Vaults.md", TPL_VAULT_VAULTS),
        ("04-Ressources/00-Catalogue.md", TPL_VAULT_CATALOGUE),
        ("05-Radar-Veille/00-Veille-Tech.md", TPL_VAULT_RADAR),
        ("pack/pack.yaml", TPL_VAULT_PACK_YAML),
        ("pack/protocols.yaml", TPL_VAULT_PROTOCOLS_YAML),
        ("pack/rules.yaml", TPL_VAULT_RULES_YAML),
        ("pack/repos.yaml", TPL_VAULT_REPOS_YAML),
        ("pack/resources.yaml", TPL_VAULT_RESOURCES_YAML),
        ("pack/inference.yaml", TPL_VAULT_INFERENCE_YAML),
    ];

    for (rel, tpl) in files {
        let dest = vault_root.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let rendered = render_tpl(tpl, project_id, project_name);
        write_managed(&dest, &rendered, force, created, skipped)?;
    }
    Ok(())
}

fn write_managed(
    path: &Path,
    content: &str,
    force: bool,
    created: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<(), std::io::Error> {
    if path.exists() && !force {
        skipped.push(path.display().to_string());
        return Ok(());
    }
    std::fs::write(path, content)?;
    created.push(path.display().to_string());
    Ok(())
}

fn yaml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn render_pack_yaml(
    project_id: &str,
    project_name: &str,
    with_local_vault: bool,
    vault_git_url: Option<&str>,
    vault_branch: Option<&str>,
    vault_token_env: Option<&str>,
) -> String {
    let q_project_name = yaml_quote(project_name);
    let q_vault_name = yaml_quote(&format!("Vault {project_name}"));
    let q_desc = yaml_quote(&format!(
        "Pack déclaratif Trimtab du projet {project_name}."
    ));
    let vault_block = if let Some(git_url) = vault_git_url {
        let q_git_url = yaml_quote(git_url);
        let branch_line = vault_branch
            .map(str::trim)
            .filter(|b| !b.is_empty())
            .map(|b| format!("\n    branch: {}", yaml_quote(b)))
            .unwrap_or_default();
        let token_line = vault_token_env
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| format!("\n    token_env: {}", yaml_quote(t)))
            .unwrap_or_default();
        format!(
            r#"vaults:
  - id: principal
    name: {q_vault_name}
    git_url: {q_git_url}{branch_line}{token_line}
    role: docs"#
        )
    } else if with_local_vault {
        format!(
            r#"vaults:
  - id: principal
    name: {q_vault_name}
    path: "/vault"
    role: docs"#
        )
    } else {
        r#"# Multi-vaults Obsidian : chemin local (path) OU dépôt Git natif (git_url, D012, sans sidecar git-sync).
# vaults:
#   - id: principal
#     name: "Vault principal"
#     git_url: "https://git.exemple.tld/org/mon-vault.git"
#     branch: "main"
#     token_env: "TRIMTAB_VAULT_TOKEN"
#     role: docs"#
            .to_string()
    };
    format!(
        r#"version: 1
id: {project_id}-v1
project_id: {project_id}
name: {q_project_name}
description: {q_desc}
{vault_block}
files:
  protocols: protocols.yaml
  rules: rules.yaml
  inference: inference.yaml
  repos: repos.yaml
  resources: resources.yaml
"#
    )
}

fn render_env_template(
    project_id: &str,
    with_oidc: bool,
    with_openbao: bool,
    vault_dir: Option<&Path>,
) -> String {
    let oidc_block = if with_oidc {
        r#"TRIMTAB_OIDC_ISSUER=https://auth.exemple.local
TRIMTAB_OIDC_CLIENT_ID=A_RENSEIGNER_CLIENT_ID_PKCE
TRIMTAB_OIDC_AUDIENCE=
TRIMTAB_OIDC_SCOPES="openid profile email urn:zitadel:iam:org:project:roles"
TRIMTAB_OIDC_ROLE_CLAIM=urn:zitadel:iam:org:project:roles
TRIMTAB_OIDC_HUMAN_ROLE=human
TRIMTAB_OIDC_AGENT_ROLE=agent"#
    } else {
        r#"# TRIMTAB_OIDC_ISSUER=https://auth.exemple.local
# TRIMTAB_OIDC_CLIENT_ID=A_RENSEIGNER_CLIENT_ID_PKCE
# TRIMTAB_OIDC_AUDIENCE=
# TRIMTAB_OIDC_SCOPES="openid profile email urn:zitadel:iam:org:project:roles"
# TRIMTAB_OIDC_ROLE_CLAIM=urn:zitadel:iam:org:project:roles
# TRIMTAB_OIDC_HUMAN_ROLE=human
# TRIMTAB_OIDC_AGENT_ROLE=agent"#
    };

    let vault_line = match vault_dir {
        Some(v) => format!("TRIMTAB_VAULT_DIR={}", yaml_quote(&v.display().to_string())),
        None if with_openbao => "TRIMTAB_VAULT_DIR=./vault".to_string(),
        None => "# TRIMTAB_VAULT_DIR=./vault".to_string(),
    };
    let openbao_block = if with_openbao {
        format!(
            r#"TRIMTAB_SECRETS_DIR=/run/secrets
{vault_line}
# Pour utiliser un Qdrant déjà déployé, renseignez son URL et lancez :
#   docker compose --profile external-qdrant up -d trimtab-external-qdrant
TRIMTAB_QDRANT_URL=http://qdrant-externe:6333"#
        )
    } else {
        format!(
            r#"# TRIMTAB_SECRETS_DIR=/run/secrets
{vault_line}
TRIMTAB_QDRANT_URL=http://qdrant:6333"#
        )
    };

    format!(
        r#"# Configuration Trimtab — Projet `{project_id}`
# Ne commitez jamais ce fichier s'il contient des secrets réels.
# Tous les secrets supportent en priorité la variante `<VAR>_FILE` (OpenBao / Docker secrets).

TRIMTAB_PORT=7420
TRIMTAB_PACKS_DIR=./packs
TRIMTAB_LLM_MODE=off
TRIMTAB_REPLICATION_POLL_SECS=30
TRIMTAB_CARGO_FEATURES=
RUST_LOG=trimtab=info

# --- Qdrant, Secrets (*_FILE) et Vault optionnel ---
{openbao_block}

# --- Authentification OIDC / Zitadel (laisser commenté pour le mode solo local) ---
{oidc_block}

# --- Ports Qdrant embarqué (mode par défaut) ---
QDRANT_HTTP_PORT=6333
QDRANT_GRPC_PORT=6334
"#
    )
}

fn render_bootstrap_guide(project_id: &str) -> String {
    format!(
        r#"# Guide de bootstrap — Projet `{project_id}`

## 1. Démarrage solo local (2 minutes)

```bash
docker compose up -d --build
docker compose exec -T trimtab trimtab doctor
```

Ouvrez ensuite `http://127.0.0.1:7420/`.

## 2. Configurer Zitadel (OIDC PKCE + rôles `human` / `agent`)

1. Créez un projet dans Zitadel avec deux rôles : `human` et `agent`.
2. Créez une application **User Agent** (méthode **PKCE**, sans client secret) :
   - **Redirect URI** : `https://<votre-domaine-trimtab>/auth/callback` (ou `http://127.0.0.1:7420/auth/callback` en local)
   - **Post Logout URI** : `https://<votre-domaine-trimtab>/`
   - Activez **Access Token JWT** et **Assert Roles on Authentication** (claim `urn:zitadel:iam:org:project:roles`).
3. Pour vos agents automatisés (API/MCP), créez un **Machine User** ou service account portant uniquement le rôle `agent` (jamais `human`).
4. Renseignez dans `.env` :

```env
TRIMTAB_OIDC_ISSUER=https://auth.votre-domaine.tld
TRIMTAB_OIDC_CLIENT_ID=<client_id_application_pkce>
TRIMTAB_OIDC_ROLE_CLAIM=urn:zitadel:iam:org:project:roles
TRIMTAB_OIDC_HUMAN_ROLE=human
TRIMTAB_OIDC_AGENT_ROLE=agent
```

## 3. Configurer OpenBao / Docker secrets (`*_FILE`)

Montez vos fichiers secrets en lecture seule dans `/run/secrets` (`TRIMTAB_SECRETS_DIR`) et référencez-les via la variante `*_FILE` :

```env
TRIMTAB_SECRETS_DIR=/srv/openbao/rendered-secrets
FORGE_TOKEN_FILE=/run/secrets/forge_token
GITHUB_TOKEN_FILE=/run/secrets/github_token
WEBHOOK_SECRET_FILE=/run/secrets/webhook_secret
```

Dans `repos.yaml`, référencez simplement le nom de base (`token_env: FORGE_TOKEN`) : Trimtab lit automatiquement `FORGE_TOKEN_FILE` en priorité.

## 4. Raccorder un Qdrant externe déjà déployé

```bash
TRIMTAB_QDRANT_URL=http://qdrant-externe:6333 \
  docker compose --profile external-qdrant up -d trimtab-external-qdrant
```

## 5. Scraping Prometheus / VictoriaMetrics

Exposition native sans authentification sur `GET /metrics` (`text/plain; version=0.0.4`) :

```yaml
scrape_configs:
  - job_name: trimtab
    static_configs:
      - targets: ["trimtab:7420"]
```

## 6. Ré-indexation multi-dépôts & Vault

```bash
# Ré-indexer tous les dépôts `codegraph.enabled: true` de `repos.yaml`
curl -X POST http://127.0.0.1:7420/v1/projects/{project_id}/graph/reindex \
  -H "Content-Type: application/json" -d '{{"all": true}}'

# Indexer le vault configuré dans `pack.yaml:vault_dir`
curl -X POST http://127.0.0.1:7420/v1/projects/{project_id}/memory/index-vault \
  -H "Content-Type: application/json" -d '{{}}'
```
"#
    )
}
