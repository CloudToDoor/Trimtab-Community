//! Commandes CLI Trimtab Bridge (RFC-0002, Lot M1) :
//! - `trimtab enroll --bridge <url> --token <one-time>`
//! - `trimtab fleet status`
//! - `trimtab fleet keygen`
//! - `trimtab fleet sign-bundle`
//! - `trimtab fleet verify-bundle`

use std::path::PathBuf;

use clap::{Args, Subcommand};
use trimtab_fleet_proto::{KeyPair, PolicyBundleV1, SignedEnvelope, DOMAIN_POLICY_BUNDLE};

use crate::config::AppConfig;
use crate::fleet::client::enroll_instance;
use crate::fleet::{
    default_instance_key_path, load_trusted_keyring_file, read_private_key_file,
    write_private_key_file, FleetEngine,
};
use crate::storage::Database;

#[derive(Debug, Args)]
pub struct EnrollArgs {
    /// URL HTTPS du serveur Trimtab Bridge (ex. https://bridge.example.com).
    #[arg(long)]
    pub bridge: String,
    /// Jeton d'enrôlement à usage unique émis par Trimtab Bridge.
    #[arg(long, env = "TRIMTAB_ENROLL_TOKEN")]
    pub token: String,
    /// Chemin du fichier clé privée Ed25519 locale (défaut : à côté de trimtab.db, mode 0600).
    #[arg(long)]
    pub key_file: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum FleetSubcommand {
    /// Affiche l'état d'enrôlement Trimtab Bridge, la politique signée active et ses restrictions.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Génère une paire de clés Ed25519 (clé privée 0600 + clé publique TrustedKey JSON).
    Keygen {
        #[arg(long)]
        out_private: PathBuf,
        #[arg(long)]
        out_public: PathBuf,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Signe un fichier JSON PolicyBundleV1 avec une clé privée Ed25519 (usage MDM / administration).
    SignBundle {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        key_id: Option<String>,
    },
    /// Vérifie cryptographiquement un Policy Bundle signé contre un trousseau de clés publiques.
    VerifyBundle {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        pubkey: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

pub async fn handle_enroll_cmd(
    config: &AppConfig,
    args: EnrollArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let db = Database::open(&config.db_path)?;
    let key_file = args
        .key_file
        .unwrap_or_else(|| default_instance_key_path(&config.db_path));
    let (_engine, status) = enroll_instance(db, &args.bridge, &args.token, &key_file).await?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        println!(
            "Enrôlement Trimtab Bridge réussi | instance={} | flotte={} | révision={} | expire={} | clé={}",
            status.instance_id.as_deref().unwrap_or("-"),
            status.fleet_id.as_deref().unwrap_or("-"),
            status.policy_revision.unwrap_or(0),
            status.expires_at.as_deref().unwrap_or("-"),
            key_file.display()
        );
    }
    Ok(())
}

pub fn handle_fleet_cmd(
    config: &AppConfig,
    sub: FleetSubcommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match sub {
        FleetSubcommand::Status { json } => {
            let db = Database::open(&config.db_path)?;
            let fleet = FleetEngine::load_from_env_and_db(db, &config.db_path)?;
            let status = fleet.status();
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else if !status.managed {
                println!("Trimtab Bridge : non géré (instance standalone autonome).");
            } else {
                println!(
                    "Trimtab Bridge : {:?} | source={:?} | flotte={} | instance={} | révision={} | expire={}",
                    status.compliance_state,
                    status.source,
                    status.fleet_id.as_deref().unwrap_or("-"),
                    status.instance_id.as_deref().unwrap_or("-"),
                    status.policy_revision.unwrap_or(0),
                    status.expires_at.as_deref().unwrap_or("-"),
                );
            }
            Ok(())
        }
        FleetSubcommand::Keygen {
            out_private,
            out_public,
            key_id,
            json,
        } => {
            let kp = KeyPair::generate()?;
            let kid = key_id
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty())
                .unwrap_or_else(|| kp.default_key_id());
            write_private_key_file(&out_private, &kp.seed_b64())?;
            let trusted = kp.trusted_key(&kid);
            if let Some(parent) = out_public.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out_public, serde_json::to_string_pretty(&trusted)?)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "key_id": trusted.key_id,
                        "public_key_b64": trusted.public_key_b64,
                        "private_key_path": out_private,
                        "public_key_path": out_public,
                    }))?
                );
            } else {
                println!(
                    "Paire Ed25519 générée | key_id={} | privée={} (0600) | publique={}",
                    trusted.key_id,
                    out_private.display(),
                    out_public.display()
                );
            }
            Ok(())
        }
        FleetSubcommand::SignBundle {
            input,
            key,
            out,
            key_id,
        } => {
            let kp = read_private_key_file(&key)?;
            let kid = key_id
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty())
                .unwrap_or_else(|| kp.default_key_id());
            let raw = std::fs::read_to_string(&input)?;
            let bundle: PolicyBundleV1 = serde_json::from_str(&raw)?;
            bundle.validate()?;
            let env = SignedEnvelope::sign(DOMAIN_POLICY_BUNDLE, &kid, &kp, &bundle)?;
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out, serde_json::to_string_pretty(&env)?)?;
            println!(
                "Policy Bundle signé | flotte={} | révision={} | key_id={} | sortie={}",
                bundle.fleet_id,
                bundle.policy_revision,
                kid,
                out.display()
            );
            Ok(())
        }
        FleetSubcommand::VerifyBundle {
            bundle,
            pubkey,
            json,
        } => {
            let ring = load_trusted_keyring_file(&pubkey)?;
            let raw = std::fs::read_to_string(&bundle)?;
            let env: SignedEnvelope<PolicyBundleV1> = serde_json::from_str(&raw)?;
            let (decoded, sha256) = env.verify_and_decode(DOMAIN_POLICY_BUNDLE, &ring)?;
            decoded.validate()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": true,
                        "key_id": env.key_id,
                        "policy_sha256": sha256,
                        "bundle": decoded,
                    }))?
                );
            } else {
                println!(
                    "Signature Ed25519 VALIDE | key_id={} | flotte={} | révision={} | expire={} | sha256={}",
                    env.key_id,
                    decoded.fleet_id,
                    decoded.policy_revision,
                    decoded.expires_at,
                    sha256
                );
            }
            Ok(())
        }
    }
}
