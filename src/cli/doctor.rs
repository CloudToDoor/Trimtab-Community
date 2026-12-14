//! Commande `trimtab doctor` : auto-diagnostic complet en 1 commande
//! (SQLite WAL, packs, Qdrant, inférence, OIDC/JWKS, secrets `*_FILE`, Git/SSH).

use std::collections::BTreeSet;
use std::process::Command;
use std::time::Duration;

use clap::Args;
use serde::Serialize;

use crate::config::AppConfig;
use crate::design::adapter::{DesignAdapter, DesignBackendState};
use crate::design::openpencil::OpenPencilAdapter;
use crate::forge::{apply_git_http_auth, sanitize_git_stderr, GitProviderKind};
use crate::inference::lifecycle::model_matches;
use crate::inference::{
    detect_local_server, discover_server_models, LocalServerKind, ServerModelsDiscovery,
};
use crate::pack::PackRegistry;
use crate::security::resolve_secret;
use crate::storage::Database;

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Affiche le rapport complet au format JSON.
    #[arg(long)]
    pub json: bool,

    /// Teste `git ls-remote` sur un dépôt déclaré dans `repos.yaml` (format `repo_id` ou `projet/repo_id`).
    #[arg(long)]
    pub check_git: Option<String>,

    /// Teste `git ls-remote` sur une URL Git explicite (avec authentification Basic HTTPS si `--git-token-env` est défini).
    #[arg(long)]
    pub git_url: Option<String>,

    /// Variable d'environnement (ou `*_FILE`) portant le jeton Git pour `--git-url`.
    #[arg(long)]
    pub git_token_env: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    const fn tag(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub details: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

pub async fn handle_doctor_cmd(
    config: &AppConfig,
    args: DoctorArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = run_doctor(config, &args).await;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Trimtab Doctor — Diagnostic système");
        for chk in &report.checks {
            println!("  [{}] {:<16} {}", chk.status.tag(), chk.name, chk.details);
        }
        println!();
        if report.healthy {
            println!("Résultat global : PRÊT (aucune erreur bloquante).");
        } else {
            println!("Résultat global : ÉCHEC (corrigez les éléments [FAIL] ci-dessus).");
        }
    }
    if !report.healthy {
        return Err("trimtab doctor a détecté au moins une erreur bloquante".into());
    }
    Ok(())
}

pub async fn run_doctor(config: &AppConfig, args: &DoctorArgs) -> DoctorReport {
    let mut checks = Vec::with_capacity(8);

    // 1. SQLite WAL
    checks.push(check_sqlite(config));

    // 2. Packs YAML & multi-vaults (`/config/packs:ro` + `/data/packs`)
    let data_packs_dir = config.data_packs_dir();
    let loaded_packs = match PackRegistry::load_merged(&config.packs_dir, Some(&data_packs_dir)) {
        Ok(reg) => {
            let mut missing_vaults = Vec::new();
            for p in reg.projects.values() {
                for v in &p.vaults {
                    if !v.is_git() && !v.path.is_dir() {
                        missing_vaults.push(format!(
                            "{}/{}:{}",
                            p.project_id,
                            v.id,
                            v.path.display()
                        ));
                    }
                }
            }
            let ids: Vec<&str> = reg.projects.keys().map(String::as_str).collect();
            if missing_vaults.is_empty() {
                checks.push(DoctorCheck {
                    name: "packs".to_string(),
                    status: CheckStatus::Ok,
                    details: format!("{} pack(s) valide(s) : {}", reg.len(), ids.join(", ")),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "packs".to_string(),
                    status: CheckStatus::Warn,
                    details: format!(
                        "{} pack(s) valide(s) ({}), mais vault_dir absent(s) : {}",
                        reg.len(),
                        ids.join(", "),
                        missing_vaults.join(", ")
                    ),
                });
            }
            Some(reg)
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "packs".to_string(),
                status: CheckStatus::Fail,
                details: format!(
                    "échec chargement packs ({}) : {err}",
                    config.packs_dir.display()
                ),
            });
            None
        }
    };

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .ok();

    let any_embeddings_enabled = loaded_packs.as_ref().is_some_and(|reg| {
        reg.projects.values().any(|p| {
            p.inference.code_embeddings.is_enabled() || p.inference.docs_embeddings.is_enabled()
        })
    });

    // 3. Qdrant
    checks.push(check_qdrant(http.as_ref(), &config.qdrant_url, any_embeddings_enabled).await);

    // 4. Inférence
    checks.push(check_inference(http.as_ref(), loaded_packs.as_ref()).await);

    // 5. OIDC / JWKS
    checks.push(check_oidc(http.as_ref(), config).await);

    // 6. Secrets `*_FILE` / env référencés dans les packs (jamais loggués)
    checks.push(check_secrets(loaded_packs.as_ref()));

    // 7. Git & SSH (+ test distant optionnel)
    checks.push(check_git_tooling(loaded_packs.as_ref(), args));

    // 8. Studio Design (OpenPencil — non bloquant si désactivé ou en repli headless)
    checks.push(check_design(loaded_packs.as_ref()).await);

    let healthy = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport { healthy, checks }
}

fn check_sqlite(config: &AppConfig) -> DoctorCheck {
    // Un diagnostic ne crée rien : base absente (ex. lancé hors du dossier de travail avec le
    // défaut relatif `./data/trimtab.db`) => avertissement explicite, aucun fichier créé.
    if !config.db_path.is_file() {
        let shown = std::path::absolute(&config.db_path).unwrap_or_else(|_| config.db_path.clone());
        return DoctorCheck {
            name: "sqlite_wal".to_string(),
            status: CheckStatus::Warn,
            details: format!(
                "base absente : {} (non créée par doctor) — lancez depuis le dossier de travail ou définissez TRIMTAB_DB_PATH / --db-path",
                shown.display()
            ),
        };
    }
    match Database::open(&config.db_path) {
        Ok(db) => {
            let mode = db.journal_mode().unwrap_or_else(|_| "unknown".to_string());
            let fk = db.foreign_keys_enabled().unwrap_or(false);
            let stats = db.storage_stats(&config.db_path).ok();
            let (db_b, wal_b, migs) = stats
                .map(|s| (s.db_size_bytes, s.wal_size_bytes, s.migrations.len()))
                .unwrap_or((0, 0, 0));
            let is_wal = mode.eq_ignore_ascii_case("wal");
            DoctorCheck {
                name: "sqlite_wal".to_string(),
                status: if is_wal && fk {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                },
                details: format!(
                    "{} (journal={}, fk={}, migrations={}, db={} o, wal={} o)",
                    config.db_path.display(),
                    mode,
                    fk,
                    migs,
                    db_b,
                    wal_b
                ),
            }
        }
        Err(err) => DoctorCheck {
            name: "sqlite_wal".to_string(),
            status: CheckStatus::Fail,
            details: format!("impossible d'ouvrir {} : {err}", config.db_path.display()),
        },
    }
}

async fn check_qdrant(
    http: Option<&reqwest::Client>,
    qdrant_url: &str,
    required_by_embeddings: bool,
) -> DoctorCheck {
    let url = format!("{}/collections", qdrant_url.trim_end_matches('/'));
    let reachable = match http {
        Some(client) => client
            .get(&url)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success()),
        None => false,
    };
    if reachable {
        DoctorCheck {
            name: "qdrant".to_string(),
            status: CheckStatus::Ok,
            details: format!("joignable sur {qdrant_url}"),
        }
    } else {
        DoctorCheck {
            name: "qdrant".to_string(),
            status: if required_by_embeddings {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            },
            details: format!(
                "injoignable sur {qdrant_url} ({})",
                if required_by_embeddings {
                    "requis par un profil d'embeddings actif"
                } else {
                    "non bloquant tant que les embeddings sont en mode off"
                }
            ),
        }
    }
}

async fn check_inference(
    http: Option<&reqwest::Client>,
    packs: Option<&PackRegistry>,
) -> DoctorCheck {
    let Some(reg) = packs else {
        return DoctorCheck {
            name: "inference".to_string(),
            status: CheckStatus::Warn,
            details: "packs non chargés, profils d'inférence non vérifiés".to_string(),
        };
    };

    let mut active_profiles = Vec::new();
    let mut active_urls: BTreeSet<String> = BTreeSet::new();
    for pack in reg.projects.values() {
        for prof in [
            &pack.inference.code_embeddings,
            &pack.inference.docs_embeddings,
            &pack.inference.code_summarizer,
            &pack.inference.advisor,
        ] {
            if prof.is_enabled() {
                active_profiles.push((pack.project_id.as_str(), prof));
                if let Some(u) = prof
                    .base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    active_urls.insert(u.to_string());
                }
            }
        }
    }

    if active_profiles.is_empty() {
        return DoctorCheck {
            name: "inference".to_string(),
            status: CheckStatus::Ok,
            details:
                "mode off (noyau protocole déterministe + graphe AST SQLite opérationnels sans LLM)"
                    .to_string(),
        };
    }

    let mut discovered_cache: std::collections::BTreeMap<
        String,
        (LocalServerKind, ServerModelsDiscovery),
    > = std::collections::BTreeMap::new();
    let mut unreachable = BTreeSet::new();
    let mut missing_models = Vec::new();
    let mut vram_conflicts = Vec::new();

    for (proj_id, prof) in &active_profiles {
        let local_kind = detect_local_server(prof).or_else(|| {
            if prof.preset.eq_ignore_ascii_case("lmstudio") {
                Some(LocalServerKind::LmStudio)
            } else if prof.protocol == crate::inference::InferenceProtocol::Ollama {
                Some(LocalServerKind::Ollama)
            } else {
                None
            }
        });
        let Some(url) = prof
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        if let Some(kind) = local_kind {
            let key = format!("{}:{url}", kind.as_str());
            if !discovered_cache.contains_key(&key) {
                let api_key = prof
                    .api_key_env
                    .as_deref()
                    .and_then(|v| resolve_secret(v).ok().flatten());
                let disc = discover_server_models(kind, url, api_key.as_deref()).await;
                discovered_cache.insert(key.clone(), (kind, disc));
            }
            if let Some((srv_kind, disc)) = discovered_cache.get(&key) {
                if !disc.reachable {
                    unreachable.insert(url.to_string());
                    continue;
                }
                if let Some(declared) = prof
                    .model
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let matched = disc
                        .models
                        .iter()
                        .find(|m| model_matches(*srv_kind, m, declared));
                    if matched.is_none() {
                        missing_models.push(format!(
                            "{proj_id}/{}: '{}' absent sur {}",
                            prof.role.as_str(),
                            declared,
                            url
                        ));
                    } else {
                        let others: Vec<&str> = disc
                            .models
                            .iter()
                            .filter(|m| m.loaded && !model_matches(*srv_kind, m, declared))
                            .map(|m| m.id.as_str())
                            .collect();
                        if !others.is_empty() && !prof.exclusive_vram {
                            vram_conflicts.push(format!(
                                "{proj_id}/{}: autre(s) modèle(s) en VRAM ({}) sans exclusive_vram",
                                prof.role.as_str(),
                                others.join(", ")
                            ));
                        }
                    }
                }
            }
        } else {
            let ok = match http {
                Some(client) => client.get(url).send().await.is_ok(),
                None => false,
            };
            if !ok {
                unreachable.insert(url.to_string());
            }
        }
    }

    if !missing_models.is_empty() {
        DoctorCheck {
            name: "inference".to_string(),
            status: CheckStatus::Fail,
            details: format!(
                "modèle(s) déclaré(s) introuvable(s) sur le serveur : {}",
                missing_models.join(" ; ")
            ),
        }
    } else if !unreachable.is_empty() || !vram_conflicts.is_empty() {
        let mut parts = Vec::new();
        if !unreachable.is_empty() {
            let urls: Vec<&str> = unreachable.iter().map(String::as_str).collect();
            parts.push(format!("endpoint(s) injoignable(s) : {}", urls.join(", ")));
        }
        if !vram_conflicts.is_empty() {
            parts.push(format!("conflit(s) VRAM : {}", vram_conflicts.join(" ; ")));
        }
        DoctorCheck {
            name: "inference".to_string(),
            status: CheckStatus::Warn,
            details: parts.join(" | "),
        }
    } else {
        DoctorCheck {
            name: "inference".to_string(),
            status: CheckStatus::Ok,
            details: format!(
                "{} endpoint(s) d'inférence joignable(s) et {} profil(s) vérifié(s)",
                active_urls.len(),
                active_profiles.len()
            ),
        }
    }
}

async fn check_oidc(http: Option<&reqwest::Client>, config: &AppConfig) -> DoctorCheck {
    if !config.oidc.enabled {
        return DoctorCheck {
            name: "oidc_jwks".to_string(),
            status: CheckStatus::Ok,
            details: "désactivé (mode solo local)".to_string(),
        };
    }

    let Some(client) = http else {
        return DoctorCheck {
            name: "oidc_jwks".to_string(),
            status: CheckStatus::Fail,
            details: "client HTTP indisponible pour tester OIDC/JWKS".to_string(),
        };
    };

    let jwks_url = if let Some(explicit) = config
        .oidc
        .jwks_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        explicit.to_string()
    } else if let Some(issuer) = config
        .oidc
        .issuer_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let disc = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        match client.get(&disc).send().await {
            Ok(resp) if resp.status().is_success() => {
                match resp.json::<serde_json::Value>().await {
                    Ok(doc) => match doc.get("jwks_uri").and_then(|v| v.as_str()) {
                        Some(u) if !u.trim().is_empty() => u.trim().to_string(),
                        _ => {
                            return DoctorCheck {
                                name: "oidc_jwks".to_string(),
                                status: CheckStatus::Fail,
                                details: format!("champ jwks_uri absent de {disc}"),
                            };
                        }
                    },
                    Err(e) => {
                        return DoctorCheck {
                            name: "oidc_jwks".to_string(),
                            status: CheckStatus::Fail,
                            details: format!("JSON openid-configuration invalide : {e}"),
                        };
                    }
                }
            }
            Ok(resp) => {
                return DoctorCheck {
                    name: "oidc_jwks".to_string(),
                    status: CheckStatus::Fail,
                    details: format!(
                        "openid-configuration a répondu HTTP {}",
                        resp.status().as_u16()
                    ),
                };
            }
            Err(e) => {
                return DoctorCheck {
                    name: "oidc_jwks".to_string(),
                    status: CheckStatus::Fail,
                    details: format!("impossible de joindre {disc} : {e}"),
                };
            }
        }
    } else {
        return DoctorCheck {
            name: "oidc_jwks".to_string(),
            status: CheckStatus::Fail,
            details: "TRIMTAB_OIDC_ISSUER ou TRIMTAB_OIDC_JWKS_URL requis".to_string(),
        };
    };

    match client.get(&jwks_url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let has_client_id = config
                .oidc
                .client_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if has_client_id {
                DoctorCheck {
                    name: "oidc_jwks".to_string(),
                    status: CheckStatus::Ok,
                    details: format!("JWKS joignable ({jwks_url}) + PKCE client_id configuré"),
                }
            } else {
                DoctorCheck {
                    name: "oidc_jwks".to_string(),
                    status: CheckStatus::Warn,
                    details: format!(
                        "JWKS joignable ({jwks_url}), mais TRIMTAB_OIDC_CLIENT_ID manquant pour le bouton PKCE de l'UI Web"
                    ),
                }
            }
        }
        Ok(resp) => DoctorCheck {
            name: "oidc_jwks".to_string(),
            status: CheckStatus::Fail,
            details: format!("JWKS {jwks_url} a répondu HTTP {}", resp.status().as_u16()),
        },
        Err(e) => DoctorCheck {
            name: "oidc_jwks".to_string(),
            status: CheckStatus::Fail,
            details: format!("impossible de joindre JWKS {jwks_url} : {e}"),
        },
    }
}

fn check_secrets(packs: Option<&PackRegistry>) -> DoctorCheck {
    let Some(reg) = packs else {
        return DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Warn,
            details: "packs non chargés".to_string(),
        };
    };

    let mut vars = BTreeSet::new();
    for pack in reg.projects.values() {
        for prof in [
            &pack.inference.code_embeddings,
            &pack.inference.docs_embeddings,
            &pack.inference.code_summarizer,
            &pack.inference.advisor,
        ] {
            if let Some(v) = prof
                .api_key_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vars.insert(v.to_string());
            }
        }
        if let Some(v) = pack
            .design
            .token_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if pack.design.enabled {
                vars.insert(v.to_string());
            }
        }
        for v in &pack.vaults {
            if let Some(env_name) = v
                .token_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vars.insert(env_name.to_string());
            }
        }
        for repo in &pack.repos.repositories {
            if let Some(v) = repo
                .source
                .token_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vars.insert(v.to_string());
            }
            if let Some(v) = repo
                .source
                .webhook_secret_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vars.insert(v.to_string());
            }
            for mir in &repo.mirrors {
                if let Some(v) = mir
                    .token_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    vars.insert(v.to_string());
                }
            }
        }
    }

    if vars.is_empty() {
        return DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Ok,
            details: "aucun secret référencé dans les packs actifs".to_string(),
        };
    }

    let mut present = 0usize;
    let mut missing = Vec::new();
    let mut file_errors = Vec::new();
    for var in &vars {
        match resolve_secret(var) {
            Ok(Some(_)) => present += 1,
            Ok(None) => missing.push(var.clone()),
            Err(err) => file_errors.push(format!("{var}: {err}")),
        }
    }

    if !file_errors.is_empty() {
        DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Fail,
            details: format!("erreur lecture *_FILE : {}", file_errors.join(" ; ")),
        }
    } else if !missing.is_empty() {
        DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Warn,
            details: format!(
                "{}/{} résolu(s) ; non définis (env ou *_FILE) : {}",
                present,
                vars.len(),
                missing.join(", ")
            ),
        }
    } else {
        DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Ok,
            details: format!(
                "{present}/{} secret(s) résolu(s) (valeurs masquées)",
                vars.len()
            ),
        }
    }
}

fn check_git_tooling(packs: Option<&PackRegistry>, args: &DoctorArgs) -> DoctorCheck {
    let git_ver = Command::new("git")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

    let Some(git_v) = git_ver else {
        return DoctorCheck {
            name: "git_ssh".to_string(),
            status: CheckStatus::Fail,
            details: "binaire `git` introuvable dans le PATH".to_string(),
        };
    };

    let ssh_ok = Command::new("ssh")
        .arg("-V")
        .output()
        .is_ok_and(|o| o.status.success() || !o.stderr.is_empty());

    // Test distant optionnel (`--git-url` ou `--check-git <repo_id>`)
    if let Some((url, provider, token_env)) = resolve_git_probe_target(packs, args) {
        let token = match token_env.as_deref() {
            Some(v) if !v.trim().is_empty() => match resolve_secret(v) {
                Ok(tok) => tok,
                Err(err) => {
                    return DoctorCheck {
                        name: "git_ssh".to_string(),
                        status: CheckStatus::Fail,
                        details: format!("secret Git '{v}' illisible : {err}"),
                    };
                }
            },
            _ => None,
        };
        let mut cmd = Command::new("git");
        apply_git_http_auth(&mut cmd, &url, provider, token.as_deref());
        let out = cmd.arg("ls-remote").arg("--heads").arg(&url).output();
        return match out {
            Ok(o) if o.status.success() => DoctorCheck {
                name: "git_ssh".to_string(),
                status: CheckStatus::Ok,
                details: format!(
                    "{git_v} | ssh={} | ls-remote OK sur {url}",
                    if ssh_ok { "ok" } else { "absent" }
                ),
            },
            Ok(o) => DoctorCheck {
                name: "git_ssh".to_string(),
                status: CheckStatus::Fail,
                details: format!(
                    "git ls-remote échoué sur {url} : {}",
                    sanitize_git_stderr(&o.stderr, &[token.as_deref()], 2)
                ),
            },
            Err(e) => DoctorCheck {
                name: "git_ssh".to_string(),
                status: CheckStatus::Fail,
                details: format!("erreur exécution git ls-remote : {e}"),
            },
        };
    } else if args.check_git.is_some() {
        return DoctorCheck {
            name: "git_ssh".to_string(),
            status: CheckStatus::Fail,
            details: format!(
                "dépôt '{}' introuvable dans les packs chargés",
                args.check_git.as_deref().unwrap_or("")
            ),
        };
    }

    DoctorCheck {
        name: "git_ssh".to_string(),
        status: if ssh_ok {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        details: format!(
            "{git_v} | openssh-client={}",
            if ssh_ok {
                "disponible"
            } else {
                "absent (requis pour les URL Git SSH)"
            }
        ),
    }
}

fn resolve_git_probe_target(
    packs: Option<&PackRegistry>,
    args: &DoctorArgs,
) -> Option<(String, Option<GitProviderKind>, Option<String>)> {
    if let Some(url) = args
        .git_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some((url.to_string(), None, args.git_token_env.clone()));
    }
    let selector = args
        .check_git
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let reg = packs?;
    if let Some((proj, repo_id)) = selector.split_once('/') {
        let repo = reg.get(proj)?.repos.find_by_id(repo_id)?;
        return Some((
            repo.source.clone_url.clone(),
            Some(repo.source.provider),
            repo.source.token_env.clone(),
        ));
    }
    for pack in reg.projects.values() {
        if let Some(repo) = pack.repos.find_by_id(selector) {
            return Some((
                repo.source.clone_url.clone(),
                Some(repo.source.provider),
                repo.source.token_env.clone(),
            ));
        }
    }
    None
}

async fn check_design(packs: Option<&PackRegistry>) -> DoctorCheck {
    let Some(reg) = packs else {
        return DoctorCheck {
            name: "design".to_string(),
            status: CheckStatus::Warn,
            details: "packs non chargés".to_string(),
        };
    };

    let enabled: Vec<_> = reg.projects.values().filter(|p| p.design.enabled).collect();
    if enabled.is_empty() {
        return DoctorCheck {
            name: "design".to_string(),
            status: CheckStatus::Ok,
            details: "désactivé sur les packs actifs (mode off)".to_string(),
        };
    }

    let Ok(adapter) = OpenPencilAdapter::new() else {
        return DoctorCheck {
            name: "design".to_string(),
            status: CheckStatus::Warn,
            details: "client HTTP OpenPencil indisponible".to_string(),
        };
    };

    let mut summary = Vec::with_capacity(enabled.len());
    let mut any_unreachable = false;
    for pack in enabled {
        let probe = adapter.probe(&pack.design).await;
        if probe.state == DesignBackendState::Unreachable {
            any_unreachable = true;
        }
        let version = probe
            .version
            .as_deref()
            .map(|v| format!(", openpencil {v}"))
            .unwrap_or_default();
        summary.push(format!(
            "{}:{}({}{version})",
            pack.project_id,
            probe.state.as_str(),
            if pack.design.read_only { "ro" } else { "rw" }
        ));
    }

    DoctorCheck {
        name: "design".to_string(),
        status: if any_unreachable {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        details: summary.join(", "),
    }
}
