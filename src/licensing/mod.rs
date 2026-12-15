//! Édition de licence, feature flags et onboarding d'instance (V1.8.1).
//!
//! - **Édition** : `personal` (usage personnel gratuit, PolyForm Noncommercial) ou
//!   `commercial` (licence payante, voir `COMMERCIAL-LICENSE.md`).
//! - **Licence** : fournie par un [`LicenseProvider`]. La V1.8.1 lit une licence *déclarée*
//!   (`TRIMTAB_EDITION`, `TRIMTAB_LICENSEE`, `TRIMTAB_LICENSE_ID`, `TRIMTAB_LICENSE_EXPIRES_AT`,
//!   `TRIMTAB_LICENSE_ENTITLEMENTS`), lue une seule fois au démarrage : une valeur inconnue arrête
//!   le serveur au lieu de retomber en silence sur une autre édition. Un fournisseur à licence
//!   signée pourra la remplacer sans toucher aux appelants (`verification: signed`).
//! - **Feature flags** : catalogue statique ([`FLAGS`]) évalué selon l'édition, les droits de la
//!   licence (`entitlements`, retirés à l'échéance) et les surcharges du groupe administrateur
//!   (table `feature_flag_overrides`). Un flag obligatoire dans l'édition ne peut jamais être
//!   coupé, et son état ne dépend pas de la base.
//! - **Onboarding** : conditions d'usage acceptées une fois par un humain (`instance_settings`).

pub mod flags;

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::ActorContext;
use crate::security::ActorRole;
use crate::storage::{Database, StorageError};

pub use flags::{FlagCategory, FlagDef, FlagPolicy, FlagSource, FlagState, FLAGS};

/// Version des conditions présentées à l'onboarding. Toute évolution des conditions
/// (ex. contenu du rapport automatique) incrémente cette valeur et redemande l'accord.
pub const ONBOARDING_TERMS_VERSION: &str = "1.8.1";

/// Dépôt public qui reçoit les rapports automatiques.
pub const REPORT_REPOSITORY: &str = "CloudToDoor/Trimtab-Community";

const SETTING_ONBOARDING: &str = "onboarding";
/// Droit de licence universel, et mot-clé qui n'en accorde aucun.
const ALL_ENTITLEMENTS: &str = "*";
const NO_ENTITLEMENT: &str = "none";
const SECONDS_PER_DAY: u64 = 86_400;
/// Longueur maximale d'une valeur de configuration citée dans un message d'erreur.
const MAX_ECHOED_VALUE: usize = 32;

#[derive(Debug, Error)]
pub enum LicensingError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("feature flag inconnu : '{0}'")]
    UnknownFlag(String),
    #[error("action réservée au groupe administrateur '{0}'")]
    Forbidden(String),
    #[error(
        "le flag '{flag}' est obligatoire dans l'édition {edition} et ne peut pas être modifié"
    )]
    Locked { flag: String, edition: &'static str },
    #[error("le flag '{0}' n'est pas modifiable par un administrateur")]
    NotToggleable(String),
    #[error(
        "'{flag}' exige le droit de licence '{entitlement}', absent de la licence de cette instance ou expiré"
    )]
    NotEntitled { flag: String, entitlement: String },
    #[error("requête invalide : {0}")]
    Invalid(String),
}

impl From<rusqlite::Error> for LicensingError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(StorageError::Sqlite(err))
    }
}

/// Édition sous laquelle l'instance fonctionne.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Edition {
    /// Usage personnel gratuit (PolyForm Noncommercial 1.0.0).
    Personal,
    /// Usage en entreprise sous licence commerciale payante.
    Commercial,
}

impl Edition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Commercial => "commercial",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Personal => "Personnelle (gratuite)",
            Self::Commercial => "Commerciale",
        }
    }

    pub fn from_str_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "personal" | "personnel" | "personnelle" | "free" | "gratuit" => Some(Self::Personal),
            "commercial" | "commerciale" | "enterprise" | "entreprise" => Some(Self::Commercial),
            _ => None,
        }
    }
}

/// Niveau de preuve de la licence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseVerification {
    /// Licence déclarée par configuration, non vérifiée cryptographiquement (V1.8.1).
    Declared,
    /// Licence signée et vérifiée (réservé au futur fournisseur de licences).
    Signed,
}

/// Validité de la licence à un instant donné.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseStatus {
    Active,
    /// Échéance dépassée : les droits de licence ne sont plus accordés.
    Expired,
}

/// Licence effective de l'instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseInfo {
    pub edition: Edition,
    pub verification: LicenseVerification,
    pub licensee: Option<String>,
    pub license_id: Option<String>,
    /// Échéance `AAAA-MM-JJ`, incluse et en UTC (`None` = sans échéance).
    pub expires_at: Option<String>,
    /// Droits accordés (`*` = tous). Utilisés par les flags dotés d'un `entitlement`.
    pub entitlements: Vec<String>,
}

impl LicenseInfo {
    pub fn personal() -> Self {
        Self {
            edition: Edition::Personal,
            verification: LicenseVerification::Declared,
            licensee: None,
            license_id: None,
            expires_at: None,
            entitlements: vec![ALL_ENTITLEMENTS.to_string()],
        }
    }

    pub fn commercial(licensee: impl Into<String>) -> Self {
        Self {
            edition: Edition::Commercial,
            licensee: Some(licensee.into()),
            ..Self::personal()
        }
    }

    /// Statut au jour `today` (jours écoulés depuis l'époque Unix, UTC). Une échéance illisible
    /// vaut échéance dépassée.
    pub fn status_on(&self, today: i64) -> LicenseStatus {
        match self.expires_at.as_deref().map(parse_expiry_day) {
            None => LicenseStatus::Active,
            Some(Some(last_day)) if today <= last_day => LicenseStatus::Active,
            Some(_) => LicenseStatus::Expired,
        }
    }

    pub fn status(&self) -> LicenseStatus {
        self.status_on(today_utc_day())
    }

    /// Vérifie qu'un module soumis à un droit de licence est couvert par cette licence.
    pub fn require_module(&self, key: &str) -> Result<(), LicensingError> {
        let def = flags::find(key).ok_or_else(|| LicensingError::UnknownFlag(key.to_string()))?;
        module_access(&flags::evaluate(def, self, None))
    }

    /// Un droit n'est accordé que par une licence en cours de validité.
    pub fn has_entitlement(&self, entitlement: &str) -> bool {
        self.status() == LicenseStatus::Active
            && self
                .entitlements
                .iter()
                .any(|e| e == ALL_ENTITLEMENTS || e.eq_ignore_ascii_case(entitlement))
    }
}

fn today_utc_day() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs() / SECONDS_PER_DAY).ok())
        // Horloge illisible : aucune licence à échéance n'est tenue pour valide.
        .unwrap_or(i64::MAX)
}

/// Jour depuis l'époque Unix d'une échéance `AAAA-MM-JJ`. Une heure ISO-8601 à la suite est
/// admise et ignorée : la licence vaut jusqu'à la fin de ce jour.
fn parse_expiry_day(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    if raw.len() > 10 && raw.get(10..11) != Some("T") {
        return None;
    }
    let number = |part: Option<&str>, len: usize| {
        part.filter(|p| p.len() == len && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<i64>().ok())
    };
    let mut parts = raw.get(..10)?.split('-');
    let year = number(parts.next(), 4)?;
    let month = number(parts.next(), 2)?;
    let day = number(parts.next(), 2)?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (1..=days_in_month)
        .contains(&day)
        .then(|| days_from_civil(year, month, day))
}

/// Date civile grégorienne vers jours depuis l'époque Unix (algorithme de Howard Hinnant).
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Source de licence interchangeable (déclarée aujourd'hui, signée demain).
pub trait LicenseProvider: Send + Sync {
    /// Charge la licence, ou explique pourquoi elle est inutilisable.
    fn load(&self) -> Result<LicenseInfo, LicensingError>;
}

/// Licence déclarée par variables d'environnement (V1.8.1).
pub struct DeclaredLicenseProvider<F>
where
    F: Fn(&str) -> Option<String> + Send + Sync,
{
    lookup: F,
}

impl<F> DeclaredLicenseProvider<F>
where
    F: Fn(&str) -> Option<String> + Send + Sync,
{
    pub fn new(lookup: F) -> Self {
        Self { lookup }
    }
}

impl<F> LicenseProvider for DeclaredLicenseProvider<F>
where
    F: Fn(&str) -> Option<String> + Send + Sync,
{
    fn load(&self) -> Result<LicenseInfo, LicensingError> {
        let get = |key: &str| {
            (self.lookup)(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        // Édition absente : édition personnelle. Édition inconnue : erreur, car une faute de
        // frappe ne doit pas faire changer d'édition (donc d'obligations) en silence.
        let edition = match get("TRIMTAB_EDITION") {
            None => Edition::Personal,
            Some(raw) => Edition::from_str_slug(&raw).ok_or_else(|| {
                LicensingError::Invalid(format!(
                    "TRIMTAB_EDITION='{}' inconnue : personal ou commercial",
                    echoed(&raw)
                ))
            })?,
        };
        let entitlements = match get("TRIMTAB_LICENSE_ENTITLEMENTS") {
            None => vec![ALL_ENTITLEMENTS.to_string()],
            Some(raw) => parse_entitlements(&raw)?,
        };
        let expires_at = get("TRIMTAB_LICENSE_EXPIRES_AT");
        if expires_at
            .as_deref()
            .is_some_and(|raw| parse_expiry_day(raw).is_none())
        {
            return Err(LicensingError::Invalid(
                "TRIMTAB_LICENSE_EXPIRES_AT invalide : date attendue au format AAAA-MM-JJ"
                    .to_string(),
            ));
        }
        Ok(LicenseInfo {
            edition,
            verification: LicenseVerification::Declared,
            licensee: get("TRIMTAB_LICENSEE"),
            license_id: get("TRIMTAB_LICENSE_ID"),
            expires_at,
            entitlements,
        })
    }
}

/// Convertit une revendication de licence signée Ed25519 (Trimtab Bridge, RFC-0002) en
/// [`LicenseInfo`] vérifié (`verification: LicenseVerification::Signed`).
pub fn license_info_from_signed_claim(
    claim: &trimtab_fleet_proto::SignedLicenseClaim,
) -> Result<LicenseInfo, LicensingError> {
    let edition = Edition::from_str_slug(&claim.edition).ok_or_else(|| {
        LicensingError::Invalid(format!(
            "license.edition='{}' inconnue : personal ou commercial",
            echoed(&claim.edition)
        ))
    })?;
    let entitlements = if claim.entitlements.is_empty() {
        vec![ALL_ENTITLEMENTS.to_string()]
    } else {
        parse_entitlements(&claim.entitlements.join(","))?
    };
    let expires_at = claim
        .expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    if expires_at
        .as_deref()
        .is_some_and(|raw| parse_expiry_day(raw).is_none())
    {
        return Err(LicensingError::Invalid(
            "license.expires_at invalide : date attendue au format AAAA-MM-JJ".to_string(),
        ));
    }
    Ok(LicenseInfo {
        edition,
        verification: LicenseVerification::Signed,
        licensee: (!claim.licensee.trim().is_empty()).then(|| claim.licensee.trim().to_string()),
        license_id: (!claim.license_id.trim().is_empty())
            .then(|| claim.license_id.trim().to_string()),
        expires_at,
        entitlements,
    })
}

/// Fournisseur de licence vérifiée cryptographiquement par signature Ed25519 (Trimtab Bridge).
pub struct SignedBundleLicenseProvider {
    info: LicenseInfo,
}

impl SignedBundleLicenseProvider {
    pub fn from_claim(
        claim: &trimtab_fleet_proto::SignedLicenseClaim,
    ) -> Result<Self, LicensingError> {
        Ok(Self {
            info: license_info_from_signed_claim(claim)?,
        })
    }
}

impl LicenseProvider for SignedBundleLicenseProvider {
    fn load(&self) -> Result<LicenseInfo, LicensingError> {
        Ok(self.info.clone())
    }
}

/// Valeur de configuration citée dans une erreur : bornée, sans caractère de contrôle.
fn echoed(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(MAX_ECHOED_VALUE)
        .collect()
}

/// Droits déclarés, séparés par des virgules : `*`, `none`, ou des droits du catalogue de flags.
/// Un droit inconnu est une erreur : sinon une faute de frappe couperait un module en silence.
fn parse_entitlements(raw: &str) -> Result<Vec<String>, LicensingError> {
    let mut entitlements = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let item = item.to_ascii_lowercase();
        if item == NO_ENTITLEMENT {
            continue;
        }
        let known =
            item == ALL_ENTITLEMENTS || FLAGS.iter().any(|f| f.entitlement == Some(item.as_str()));
        if !known {
            let catalogue: Vec<&str> = FLAGS.iter().filter_map(|f| f.entitlement).collect();
            return Err(LicensingError::Invalid(format!(
                "TRIMTAB_LICENSE_ENTITLEMENTS : droit '{}' inconnu (droits connus : {ALL_ENTITLEMENTS}, {NO_ENTITLEMENT}, {})",
                echoed(&item),
                catalogue.join(", ")
            )));
        }
        if !entitlements.contains(&item) {
            entitlements.push(item);
        }
    }
    Ok(entitlements)
}

fn module_access(state: &FlagState) -> Result<(), LicensingError> {
    if state.enabled {
        return Ok(());
    }
    Err(LicensingError::NotEntitled {
        flag: state.key.to_string(),
        entitlement: state.entitlement.unwrap_or(ALL_ENTITLEMENTS).to_string(),
    })
}

/// Charge la licence déclarée depuis l'environnement du processus.
pub fn license_from_env() -> Result<LicenseInfo, LicensingError> {
    DeclaredLicenseProvider::new(|k| std::env::var(k).ok()).load()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingStatus {
    pub completed: bool,
    pub terms_version: &'static str,
    pub accepted_version: Option<String>,
    pub accepted_by: Option<String>,
    pub accepted_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ViewerInfo {
    pub actor: String,
    pub role: ActorRole,
    pub is_admin: bool,
    pub admin_group: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportingLinks {
    pub repository: &'static str,
    pub issues_url: String,
    pub advisory_url: String,
    pub security_policy_url: String,
}

/// Vue d'ensemble servie à l'UI (`GET /v1/system/licence`).
#[derive(Debug, Clone, Serialize)]
pub struct LicensingOverview {
    pub version: &'static str,
    pub edition: Edition,
    pub edition_label: &'static str,
    /// Licence effective ; son identifiant n'est montré qu'aux administrateurs.
    pub license: LicenseInfo,
    pub license_status: LicenseStatus,
    /// `oidc` (identités vérifiées par jeton) ou `local` (poste mono-utilisateur : le rôle est
    /// déclaré par l'appelant, sans preuve).
    pub auth_mode: &'static str,
    pub flags: Vec<FlagState>,
    pub onboarding: OnboardingStatus,
    pub viewer: ViewerInfo,
    pub reporting: ReportingLinks,
}

#[derive(Debug, Clone, Serialize)]
pub struct LicensingHealth {
    pub edition: Edition,
    pub verification: LicenseVerification,
    pub license_status: LicenseStatus,
    pub onboarding_completed: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct OnboardingRecord {
    version: String,
    accepted_by: String,
    accepted_at: String,
}

/// Moteur de licence et de feature flags partagé par l'API, le MCP et l'UI.
#[derive(Clone)]
pub struct LicensingEngine {
    db: Database,
    license: LicenseInfo,
    oidc_enabled: bool,
    admin_group: String,
}

impl LicensingEngine {
    pub fn new(
        db: Database,
        license: LicenseInfo,
        oidc_enabled: bool,
        admin_group: impl Into<String>,
    ) -> Self {
        let admin_group = admin_group.into();
        let admin_group = if admin_group.trim().is_empty() {
            "administrateur".to_string()
        } else {
            admin_group.trim().to_string()
        };
        Self {
            db,
            license,
            oidc_enabled,
            admin_group,
        }
    }

    pub fn license(&self) -> &LicenseInfo {
        &self.license
    }

    pub fn edition(&self) -> Edition {
        self.license.edition
    }

    pub fn admin_group(&self) -> &str {
        &self.admin_group
    }

    /// Un administrateur d'instance est un humain membre du groupe `admin_group` (OIDC).
    /// Sans OIDC (poste local mono-utilisateur), tout humain est administrateur.
    pub fn is_admin(&self, actor: &ActorContext) -> bool {
        if actor.role != ActorRole::Human {
            return false;
        }
        if !self.oidc_enabled {
            return true;
        }
        actor
            .groups
            .iter()
            .any(|g| g.eq_ignore_ascii_case(&self.admin_group))
    }

    fn load_overrides(&self) -> Result<Vec<(String, bool)>, LicensingError> {
        self.db.with_conn(|conn| {
            // Une surcharge au plus par flag du catalogue : la lecture est bornée.
            let mut stmt = conn
                .prepare_cached("SELECT flag_key, enabled FROM feature_flag_overrides LIMIT 64")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? == 1))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    fn load_override(&self, key: &str) -> Result<Option<bool>, LicensingError> {
        self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT enabled FROM feature_flag_overrides WHERE flag_key = ?1",
                [key],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map(|v| v.map(|enabled| enabled == 1))
            .map_err(LicensingError::from)
        })
    }

    /// État effectif de tous les flags du catalogue.
    pub fn flag_states(&self) -> Result<Vec<FlagState>, LicensingError> {
        let overrides = self.load_overrides()?;
        Ok(FLAGS
            .iter()
            .map(|def| {
                let ov = overrides
                    .iter()
                    .find(|(k, _)| k == def.key)
                    .map(|(_, v)| *v);
                flags::evaluate(def, &self.license, ov)
            })
            .collect())
    }

    /// État effectif d'un flag. Un flag que l'édition ou la licence fige (obligatoire, cœur, ou
    /// sans droit) est évalué sans lire la base : l'obligation de l'édition personnelle tient
    /// même si la base est illisible, et aucune ligne écrite en base ne peut la lever.
    pub fn flag_state(&self, key: &str) -> Result<FlagState, LicensingError> {
        let def = flags::find(key).ok_or_else(|| LicensingError::UnknownFlag(key.to_string()))?;
        let fixed = flags::evaluate(def, &self.license, None);
        if !fixed.admin_toggleable {
            return Ok(fixed);
        }
        Ok(flags::evaluate(
            def,
            &self.license,
            self.load_override(key)?,
        ))
    }

    pub fn is_enabled(&self, key: &str) -> Result<bool, LicensingError> {
        Ok(self.flag_state(key)?.enabled)
    }

    /// Vérifie qu'un module soumis à un droit de licence est utilisable sur cette instance.
    pub fn require_module(&self, key: &str) -> Result<(), LicensingError> {
        module_access(&self.flag_state(key)?)
    }

    /// Active ou coupe un flag (groupe administrateur uniquement, jamais un flag verrouillé).
    pub fn set_flag(
        &self,
        actor: &ActorContext,
        key: &str,
        enabled: bool,
        reason: &str,
    ) -> Result<FlagState, LicensingError> {
        let def = flags::find(key).ok_or_else(|| LicensingError::UnknownFlag(key.to_string()))?;
        if !self.is_admin(actor) {
            return Err(LicensingError::Forbidden(self.admin_group.clone()));
        }
        let current = self.flag_state(key)?;
        if current.locked {
            return Err(LicensingError::Locked {
                flag: key.to_string(),
                edition: self.license.edition.as_str(),
            });
        }
        if !current.admin_toggleable {
            return Err(LicensingError::NotToggleable(key.to_string()));
        }
        if let Some(ent) = def.entitlement {
            if enabled && !self.license.has_entitlement(ent) {
                return Err(LicensingError::NotEntitled {
                    flag: key.to_string(),
                    entitlement: ent.to_string(),
                });
            }
        }
        let reason = crate::exec::redact::redact_and_truncate(reason.trim(), 512);
        self.db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO feature_flag_overrides (flag_key, enabled, updated_by, updated_by_role, reason, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                 ON CONFLICT(flag_key) DO UPDATE SET
                    enabled = excluded.enabled,
                    updated_by = excluded.updated_by,
                    updated_by_role = excluded.updated_by_role,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at",
                params![key, i64::from(enabled), actor.actor, actor.role.as_str(), reason],
            )?;
            Ok::<(), LicensingError>(())
        })?;
        tracing::info!(
            flag = key,
            enabled,
            previous = current.enabled,
            actor = %actor.actor,
            role = actor.role.as_str(),
            "feature flag modifié par un administrateur"
        );
        self.flag_state(key)
    }

    pub fn onboarding_status(&self) -> Result<OnboardingStatus, LicensingError> {
        let raw: Option<String> = self.db.with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM instance_settings WHERE key = ?1",
                [SETTING_ONBOARDING],
                |r| r.get(0),
            )
            .optional()
            .map_err(LicensingError::from)
        })?;
        let record = raw.and_then(|s| serde_json::from_str::<OnboardingRecord>(&s).ok());
        let completed = record
            .as_ref()
            .is_some_and(|r| r.version == ONBOARDING_TERMS_VERSION);
        Ok(OnboardingStatus {
            completed,
            terms_version: ONBOARDING_TERMS_VERSION,
            accepted_version: record.as_ref().map(|r| r.version.clone()),
            accepted_by: record.as_ref().map(|r| r.accepted_by.clone()),
            accepted_at: record.map(|r| r.accepted_at),
        })
    }

    /// Enregistre l'acceptation des conditions (humain uniquement, version exacte exigée).
    /// La première acceptation d'une version fait foi : la rejouer ne la réécrit pas.
    pub fn accept_onboarding(
        &self,
        actor: &ActorContext,
        terms_version: &str,
    ) -> Result<OnboardingStatus, LicensingError> {
        if actor.role != ActorRole::Human {
            return Err(LicensingError::Forbidden(
                "humain (un agent ne peut pas accepter les conditions)".to_string(),
            ));
        }
        if terms_version.trim() != ONBOARDING_TERMS_VERSION {
            return Err(LicensingError::Invalid(format!(
                "version des conditions attendue : {ONBOARDING_TERMS_VERSION}"
            )));
        }
        let newly_accepted = self.db.with_conn(|conn| {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT value FROM instance_settings WHERE key = ?1",
                    [SETTING_ONBOARDING],
                    |r| r.get(0),
                )
                .optional()?;
            let already_accepted = existing
                .and_then(|raw| serde_json::from_str::<OnboardingRecord>(&raw).ok())
                .is_some_and(|r| r.version == ONBOARDING_TERMS_VERSION);
            if already_accepted {
                return Ok::<bool, LicensingError>(false);
            }
            let now: String =
                conn.query_row("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')", [], |r| {
                    r.get(0)
                })?;
            let record = OnboardingRecord {
                version: ONBOARDING_TERMS_VERSION.to_string(),
                accepted_by: actor.actor.clone(),
                accepted_at: now,
            };
            let value = serde_json::to_string(&record)
                .map_err(|e| LicensingError::Invalid(e.to_string()))?;
            conn.execute(
                "INSERT INTO instance_settings (key, value, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value,
                    updated_by = excluded.updated_by, updated_at = excluded.updated_at",
                params![SETTING_ONBOARDING, value, actor.actor],
            )?;
            Ok(true)
        })?;
        if newly_accepted {
            tracing::info!(
                actor = %actor.actor,
                terms_version = ONBOARDING_TERMS_VERSION,
                "conditions d'usage acceptées par un humain"
            );
        }
        self.onboarding_status()
    }

    pub fn reporting_links() -> ReportingLinks {
        ReportingLinks {
            repository: REPORT_REPOSITORY,
            issues_url: format!("https://github.com/{REPORT_REPOSITORY}/issues"),
            advisory_url: format!("https://github.com/{REPORT_REPOSITORY}/security/advisories/new"),
            security_policy_url: format!(
                "https://github.com/{REPORT_REPOSITORY}/blob/main/SECURITY.md"
            ),
        }
    }

    pub fn overview(&self, actor: &ActorContext) -> Result<LicensingOverview, LicensingError> {
        let is_admin = self.is_admin(actor);
        let mut license = self.license.clone();
        if !is_admin {
            license.license_id = None;
        }
        Ok(LicensingOverview {
            version: env!("CARGO_PKG_VERSION"),
            edition: self.license.edition,
            edition_label: self.license.edition.label(),
            license,
            license_status: self.license.status(),
            auth_mode: if self.oidc_enabled { "oidc" } else { "local" },
            flags: self.flag_states()?,
            onboarding: self.onboarding_status()?,
            viewer: ViewerInfo {
                actor: actor.actor.clone(),
                role: actor.role,
                is_admin,
                admin_group: self.admin_group.clone(),
            },
            reporting: Self::reporting_links(),
        })
    }

    pub fn health(&self) -> LicensingHealth {
        LicensingHealth {
            edition: self.license.edition,
            verification: self.license.verification,
            license_status: self.license.status(),
            // Lecture sans attente du verrou d'écriture : `/healthz` reste rapide pendant une
            // réindexation (V1.9.0).
            onboarding_completed: self
                .db
                .read_without_waiting(|conn| {
                    conn.query_row(
                        "SELECT value FROM instance_settings WHERE key = ?1",
                        [SETTING_ONBOARDING],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                })
                .ok()
                .flatten()
                .and_then(|s| serde_json::from_str::<OnboardingRecord>(&s).ok())
                .is_some_and(|r| r.version == ONBOARDING_TERMS_VERSION),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn engine(license: LicenseInfo, oidc: bool) -> LicensingEngine {
        let db = Database::open_in_memory().expect("db");
        LicensingEngine::new(db, license, oidc, "administrateur")
    }

    fn admin() -> ActorContext {
        let mut a = ActorContext::human("alice");
        a.groups = vec!["Administrateur".to_string()];
        a
    }

    fn declared(vars: &[(&str, &str)]) -> Result<LicenseInfo, LicensingError> {
        let env: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        DeclaredLicenseProvider::new(|k| env.get(k).cloned()).load()
    }

    #[test]
    fn declared_provider_defaults_to_personal() {
        let lic = declared(&[]).expect("licence par défaut");
        assert_eq!(lic.edition, Edition::Personal);
        assert!(lic.has_entitlement("anything"));
        // Variables vides (compose.yaml) : traitées comme absentes.
        let blank = declared(&[
            ("TRIMTAB_EDITION", "  "),
            ("TRIMTAB_LICENSE_ENTITLEMENTS", ""),
            ("TRIMTAB_LICENSE_EXPIRES_AT", ""),
        ])
        .expect("vides");
        assert_eq!(blank, lic);

        let lic2 = declared(&[
            ("TRIMTAB_EDITION", "Entreprise"),
            ("TRIMTAB_LICENSEE", "ACME"),
            ("TRIMTAB_LICENSE_ENTITLEMENTS", "Exec, design ,exec"),
        ])
        .expect("licence commerciale");
        assert_eq!(lic2.edition, Edition::Commercial);
        assert_eq!(lic2.licensee.as_deref(), Some("ACME"));
        assert_eq!(lic2.entitlements, ["exec", "design"]);
        assert!(lic2.has_entitlement("exec"));
        assert!(!lic2.has_entitlement("radar"));

        let none = declared(&[("TRIMTAB_LICENSE_ENTITLEMENTS", "none")]).expect("aucun droit");
        assert!(none.entitlements.is_empty() && !none.has_entitlement("exec"));
    }

    #[test]
    fn declared_provider_refuses_unknown_values_instead_of_guessing() {
        for (key, value) in [
            ("TRIMTAB_EDITION", "comercial"),
            ("TRIMTAB_EDITION", "pro"),
            ("TRIMTAB_LICENSE_ENTITLEMENTS", "exec,desing"),
            ("TRIMTAB_LICENSE_EXPIRES_AT", "demain"),
            ("TRIMTAB_LICENSE_EXPIRES_AT", "2027-02-30"),
            ("TRIMTAB_LICENSE_EXPIRES_AT", "2027-13-01"),
            ("TRIMTAB_LICENSE_EXPIRES_AT", "31/12/2027"),
            ("TRIMTAB_LICENSE_EXPIRES_AT", "2027-12-31 23:59"),
        ] {
            let err = declared(&[(key, value)]).expect_err("valeur inconnue");
            assert!(
                matches!(err, LicensingError::Invalid(_)),
                "{key}={value} : {err}"
            );
        }
        // Une valeur hostile n'est reprise ni en entier ni avec ses caractères de contrôle.
        let hostile = format!("x\n{}", "y".repeat(500));
        let err = declared(&[("TRIMTAB_EDITION", hostile.as_str())]).expect_err("hostile");
        let message = err.to_string();
        assert!(message.len() < 160 && !message.contains('\n'), "{message}");
    }

    #[test]
    fn expiry_is_inclusive_and_withdraws_entitlements() {
        assert_eq!(parse_expiry_day("1970-01-01"), Some(0));
        assert_eq!(parse_expiry_day("1970-01-02T10:00:00Z"), Some(1));
        assert_eq!(parse_expiry_day("2000-03-01"), Some(11_017));
        assert_eq!(parse_expiry_day("2024-02-29"), Some(19_782));
        assert_eq!(parse_expiry_day("2023-02-29"), None);
        assert_eq!(parse_expiry_day("+999-01-01"), None);

        let mut lic = LicenseInfo::commercial("ACME");
        assert_eq!(lic.status_on(i64::MAX), LicenseStatus::Active);
        lic.expires_at = Some("2027-01-31".to_string());
        let last_day = parse_expiry_day("2027-01-31").expect("date");
        assert_eq!(lic.status_on(last_day), LicenseStatus::Active);
        assert_eq!(lic.status_on(last_day + 1), LicenseStatus::Expired);
        lic.expires_at = Some("illisible".to_string());
        assert_eq!(lic.status_on(0), LicenseStatus::Expired);

        // Échéance passée : les modules sous licence sont coupés, l'obligation de rapport reste.
        let mut expired = LicenseInfo::personal();
        expired.expires_at = Some("2000-01-01".to_string());
        assert!(!expired.has_entitlement("exec"));
        let eng = engine(expired, false);
        assert!(matches!(
            eng.require_module("module.exec"),
            Err(LicensingError::NotEntitled { .. })
        ));
        assert!(eng.is_enabled(flags::SELF_REPORT_BUGS).expect("flag"));
        let overview = eng
            .overview(&ActorContext::human("local"))
            .expect("overview");
        assert_eq!(overview.license_status, LicenseStatus::Expired);
        assert_eq!(eng.health().license_status, LicenseStatus::Expired);

        let mut valid = LicenseInfo::commercial("ACME");
        valid.expires_at = Some("2999-12-31".to_string());
        assert!(valid.has_entitlement("exec"));
        assert!(engine(valid, false).require_module("module.exec").is_ok());
    }

    #[test]
    fn mandatory_flags_do_not_depend_on_storage() {
        // Une surcharge écrite directement en base ne lève pas l'obligation de l'édition.
        let db = Database::open_in_memory().expect("db");
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO feature_flag_overrides (flag_key, enabled, updated_by, updated_by_role)
                 VALUES (?1, 0, 'intrus', 'agent'), ('module.exec', 0, 'intrus', 'agent')",
                [flags::SELF_REPORT_BUGS],
            )?;
            Ok::<(), LicensingError>(())
        })
        .expect("écriture directe");
        let eng = LicensingEngine::new(db.clone(), LicenseInfo::personal(), true, "administrateur");
        let st = eng.flag_state(flags::SELF_REPORT_BUGS).expect("flag");
        assert!(st.enabled && st.locked);
        assert_eq!(st.source, FlagSource::EditionMandatory);
        assert!(eng.require_module("module.exec").is_ok());
        assert!(eng.flag_states().expect("flags").iter().all(|f| f.enabled));

        // Base inutilisable : les flags figés restent évaluables, l'obligation tient.
        db.with_conn(|conn| {
            conn.execute_batch("DROP TABLE feature_flag_overrides")?;
            Ok::<(), LicensingError>(())
        })
        .expect("table supprimée");
        assert!(eng.is_enabled(flags::SELF_REPORT_BUGS).expect("sans base"));
        assert!(eng
            .is_enabled(flags::SELF_REPORT_SECURITY)
            .expect("sans base"));
        // En édition commerciale, le même défaut ne peut rien activer.
        let commercial =
            LicensingEngine::new(db, LicenseInfo::commercial("ACME"), true, "administrateur");
        assert!(commercial.is_enabled(flags::SELF_REPORT_BUGS).is_err());
    }

    #[test]
    fn license_id_is_shown_to_administrators_only() {
        let mut lic = LicenseInfo::commercial("ACME");
        lic.license_id = Some("LIC-2026-0042".to_string());
        let eng = engine(lic, true);
        let for_admin = eng.overview(&admin()).expect("admin");
        assert_eq!(
            for_admin.license.license_id.as_deref(),
            Some("LIC-2026-0042")
        );
        assert_eq!(for_admin.auth_mode, "oidc");
        for viewer in [ActorContext::human("bob"), ActorContext::agent("bot", "s")] {
            let overview = eng.overview(&viewer).expect("lecteur");
            assert!(overview.license.license_id.is_none());
            assert_eq!(overview.license.licensee.as_deref(), Some("ACME"));
            assert!(!overview.viewer.is_admin);
        }
        let local = engine(LicenseInfo::personal(), false)
            .overview(&ActorContext::human("local"))
            .expect("local");
        assert_eq!(local.auth_mode, "local");
    }

    #[test]
    fn personal_self_report_is_mandatory_and_locked() {
        let eng = engine(LicenseInfo::personal(), true);
        let st = eng.flag_state(flags::SELF_REPORT_BUGS).expect("flag");
        assert!(st.enabled && st.locked);
        let err = eng
            .set_flag(&admin(), flags::SELF_REPORT_BUGS, false, "test")
            .expect_err("locked");
        assert!(matches!(err, LicensingError::Locked { .. }));
    }

    #[test]
    fn commercial_self_report_off_by_default_and_admin_toggleable() {
        let eng = engine(LicenseInfo::commercial("ACME"), true);
        assert!(!eng.is_enabled(flags::SELF_REPORT_BUGS).expect("flag"));

        // Un humain hors groupe administrateur est refusé, un agent aussi.
        let bob = ActorContext::human("bob");
        assert!(matches!(
            eng.set_flag(&bob, flags::SELF_REPORT_BUGS, true, ""),
            Err(LicensingError::Forbidden(_))
        ));
        let agent = ActorContext::agent("bot", "s1");
        assert!(matches!(
            eng.set_flag(&agent, flags::SELF_REPORT_BUGS, true, ""),
            Err(LicensingError::Forbidden(_))
        ));

        let st = eng
            .set_flag(&admin(), flags::SELF_REPORT_BUGS, true, "politique interne")
            .expect("admin toggle");
        assert!(st.enabled);
        assert_eq!(st.source, FlagSource::AdminOverride);
    }

    #[test]
    fn local_mode_human_is_admin_agent_never() {
        let eng = engine(LicenseInfo::commercial("ACME"), false);
        assert!(eng.is_admin(&ActorContext::human("local")));
        assert!(!eng.is_admin(&ActorContext::agent("bot", "s")));
    }

    #[test]
    fn onboarding_requires_human_and_exact_version() {
        let eng = engine(LicenseInfo::personal(), false);
        assert!(!eng.onboarding_status().expect("st").completed);
        assert!(eng
            .accept_onboarding(&ActorContext::agent("bot", "s"), ONBOARDING_TERMS_VERSION)
            .is_err());
        assert!(eng
            .accept_onboarding(&ActorContext::human("t"), "0.0.1")
            .is_err());
        let st = eng
            .accept_onboarding(&ActorContext::human("t"), ONBOARDING_TERMS_VERSION)
            .expect("accept");
        assert!(st.completed);
        assert_eq!(st.accepted_by.as_deref(), Some("t"));

        // Rejouer l'acceptation ne réécrit ni son auteur ni sa date.
        let replay = eng
            .accept_onboarding(&ActorContext::human("autre"), ONBOARDING_TERMS_VERSION)
            .expect("rejeu");
        assert_eq!(replay, st);
        assert!(eng.health().onboarding_completed);
    }
}
