//! Rapports automatiques sur Trimtab lui-même (V1.8.1).
//!
//! Chaîne **auditée → vérifiée → documentée** avant toute publication :
//! 1. *Audit* : chaque champ est débarrassé des caractères de contrôle, passe par le filtre
//!    anti-fuite de secrets ([`crate::exec::redact`]) puis par le filtre de confidentialité
//!    ([`privacy`] : IP, hôtes, e-mails, comptes), et est borné en taille.
//! 2. *Vérification* : étapes de reproduction et comportement observé exigés, version identique à
//!    celle en service, empreinte SHA-256 anti-doublon, quota anti-rafale. Un bug dont le texte
//!    évoque une faille est requalifié vers le canal privé.
//! 3. *Documentation* : corps Markdown inerte (chaque champ fourni par l'agent est cité dans un
//!    bloc de code), prêt à publier.
//!
//! La publication se fait avec **l'identité GitHub de l'utilisateur** : par son agent (`gh`, ou
//! formulaire pré-rempli), ou par l'instance s'il lui a confié son propre jeton ([`github`]).
//! Aucun jeton du mainteneur n'existe nulle part. Une faille ne part **jamais** en issue
//! publique : elle passe par un GitHub Security Advisory privé.

pub mod github;
pub mod privacy;

use std::fmt::Write as _;

use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::domain::{ActorContext, JitRule, TaskContextPacket};
use crate::exec::redact::{redact_secrets, truncate_utf8_bytes, REDACTED_MARKER};
use crate::licensing::flags::{SELF_REPORT_BUGS, SELF_REPORT_SECURITY};
use crate::licensing::{Edition, LicensingEngine, LicensingError, REPORT_REPOSITORY};
use crate::pack::RuleLevel;
use crate::storage::{Database, StorageError};

use github::GithubPublisher;
use privacy::{mask_known_accounts, remember_account, scrub_private_details};

const MAX_TITLE_BYTES: usize = 120;
const MIN_TITLE_CHARS: usize = 8;
const MIN_STEPS_CHARS: usize = 10;
const MAX_COMPONENT_BYTES: usize = 32;
const MAX_SUMMARY_BYTES: usize = 2 * 1024;
const MAX_STEPS_BYTES: usize = 4 * 1024;
const MAX_EXPECTED_BYTES: usize = 2 * 1024;
const MAX_ACTUAL_BYTES: usize = 4 * 1024;
const MAX_EVIDENCE_BYTES: usize = 8 * 1024;
const MAX_ENVIRONMENT_BYTES: usize = 1024;
const MAX_REFERENCE_BYTES: usize = 96;
const MAX_RESOLUTION_NOTE_BYTES: usize = 512;
/// Un champ brut est d'abord coupé à ce multiple de sa limite : le travail des filtres reste
/// borné, sans qu'un secret coupé au ras de la limite finale échappe au masquage.
const RAW_INPUT_FACTOR: usize = 4;
/// Longueur maximale d'un lien `issues/new` pré-rempli (limite pratique des navigateurs).
const MAX_PREFILLED_URL: usize = 7_500;
/// Quota anti-rafale : rapports enregistrés par heure, tous statuts confondus.
const MAX_REPORTS_PER_HOUR: i64 = 12;
/// Quota de rapports publiables par jour : protège le dépôt public d'un agent en boucle.
const MAX_PUBLISHABLE_PER_DAY: i64 = 20;
/// Rapports refusés ou en doublon conservés pour l'historique ; les plus anciens sont purgés.
const MAX_UNPUBLISHABLE_KEPT: i64 = 200;
const MAX_LISTED: usize = 200;

const ID_PREFIX: &str = "trimtab-R-";
const AUTO_TITLE_PREFIX: &str = "[auto] ";
const UNKNOWN_COMPONENT: &str = "inconnu";
const RESTRICTED_TITLE: &str = "Signalement de sécurité (contenu réservé aux administrateurs)";
/// Formulaire d'issue qui reçoit les rapports (`.github/ISSUE_TEMPLATE/`), et son champ de corps.
const ISSUE_FORM_TEMPLATE: &str = "rapport-automatique.yml";
const ISSUE_FORM_BODY_FIELD: &str = "rapport";
const BUG_LABELS: &[&str] = &["bug", "auto-report"];

/// Vocabulaire qui signale une faille plutôt qu'un bug : `(terme, mot entier exigé)`. Comparé en
/// minuscules, en début de mot. Volontairement court : un faux positif ne coûte qu'un renvoi
/// avec `confirmed_not_security`, un faux négatif publierait une faille.
const VULNERABILITY_TERMS: &[(&str, bool)] = &[
    ("vulnérab", false),
    ("vulnerab", false),
    ("faille", false),
    ("exploit", true),
    ("exploits", true),
    ("exploitable", true),
    ("injection", false),
    ("xss", true),
    ("csrf", true),
    ("ssrf", true),
    ("rce", true),
    ("cve-", false),
    ("path traversal", false),
    ("directory traversal", false),
    ("traversée de répertoire", false),
    ("bypass", false),
    ("contournement d'auth", false),
    ("contourner l'auth", false),
    ("élévation de privil", false),
    ("escalade de privil", false),
    ("privilege escalation", false),
    ("fuite de secret", false),
    ("fuite de jeton", false),
    ("secret leak", false),
    ("token leak", false),
    ("usurpation", false),
    ("sans authentification", false),
    ("unauthenticated", false),
    ("déni de service", false),
    ("denial of service", false),
];

const REPORT_COLUMNS: &str = "id, kind, status, fingerprint, title, component, severity, \
    trimtab_version, edition, body_markdown, redactions, audit_json, project_id, task_id, \
    duplicate_of, created_by, created_at, published_url, published_by, published_at, \
    resolved_by, resolved_at, resolution_note";
/// Mêmes colonnes sans le corps ni l'audit : une liste n'a pas à transporter 20 Ko par ligne.
const SUMMARY_COLUMNS: &str = "id, kind, status, fingerprint, title, component, severity, \
    trimtab_version, edition, '' AS body_markdown, redactions, 'null' AS audit_json, project_id, \
    task_id, duplicate_of, created_by, created_at, published_url, published_by, published_at, \
    resolved_by, resolved_at, resolution_note";

/// Les deux requêtes de quota passent par l'index `(status, created_at)`.
const COUNT_LAST_HOUR_SQL: &str = "SELECT COUNT(1) FROM trimtab_reports
     WHERE status IN ('verified', 'published', 'rejected', 'duplicate', 'resolved', 'archived')
       AND created_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 hour')";
const COUNT_PUBLISHABLE_LAST_DAY_SQL: &str = "SELECT COUNT(1) FROM trimtab_reports
     WHERE status IN ('verified', 'published')
       AND created_at >= strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-1 day')";

#[derive(Debug, Error)]
pub enum ReportError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Licensing(#[from] LicensingError),
    #[error("{0}")]
    Disabled(String),
    #[error("rapport invalide : {0}")]
    Invalid(String),
    #[error("rapport introuvable : '{0}'")]
    NotFound(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    RateLimited(String),
}

impl From<rusqlite::Error> for ReportError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(StorageError::Sqlite(err))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    Bug,
    Security,
}

impl ReportKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::Security => "security",
        }
    }

    pub fn from_str_slug(raw: &str) -> Option<Self> {
        match raw.trim() {
            "bug" => Some(Self::Bug),
            "security" | "securite" | "sécurité" => Some(Self::Security),
            _ => None,
        }
    }

    /// Type relu en base : toute valeur inattendue retombe sur le canal privé.
    fn from_db(raw: &str) -> Self {
        match raw {
            "bug" => Self::Bug,
            _ => Self::Security,
        }
    }

    const fn flag(self) -> &'static str {
        match self {
            Self::Bug => SELF_REPORT_BUGS,
            Self::Security => SELF_REPORT_SECURITY,
        }
    }

    const fn channel(self) -> &'static str {
        match self {
            Self::Bug => "github_issue",
            Self::Security => "github_security_advisory",
        }
    }

    /// Chemin de l'API REST GitHub, sous `repos/<dépôt>/`.
    pub(crate) const fn api_path(self) -> &'static str {
        match self {
            Self::Bug => "issues",
            Self::Security => "security-advisories/reports",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ReportSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn from_str_slug(raw: &str) -> Option<Self> {
        match raw.trim() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportStatus {
    Verified,
    Rejected,
    Duplicate,
    Published,
    Resolved,
    Archived,
}

impl ReportStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Rejected => "rejected",
            Self::Duplicate => "duplicate",
            Self::Published => "published",
            Self::Resolved => "resolved",
            Self::Archived => "archived",
        }
    }

    /// Parse un statut de clôture administrateur (`resolved` ou `archived`).
    pub fn from_resolution_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "resolved" | "resolu" | "clos" => Some(Self::Resolved),
            "archived" | "archive" => Some(Self::Archived),
            _ => None,
        }
    }

    /// Statut relu en base : toute valeur inattendue rend le rapport non publiable.
    fn from_db(raw: &str) -> Self {
        match raw {
            "verified" => Self::Verified,
            "duplicate" => Self::Duplicate,
            "published" => Self::Published,
            "resolved" => Self::Resolved,
            "archived" => Self::Archived,
            _ => Self::Rejected,
        }
    }
}

/// Brouillon soumis par un agent (`report_trimtab_issue`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReportDraft {
    pub kind: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub component: String,
    pub severity: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub steps_to_reproduce: String,
    #[serde(default)]
    pub expected: String,
    #[serde(default)]
    pub actual: String,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub environment: String,
    /// Version de Trimtab observée par l'agent (`/healthz`) ; doit être la version en service.
    pub trimtab_version: Option<String>,
    pub project_id: Option<String>,
    pub task_id: Option<String>,
    /// À `true`, l'auteur certifie qu'un bug dont le texte évoque une faille n'en est pas une.
    #[serde(default)]
    pub confirmed_not_security: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportAudit {
    /// Total des masquages appliqués (secrets et détails d'installation).
    pub redactions: u32,
    pub secrets_masked: u32,
    pub private_details_masked: u32,
    pub truncated_fields: Vec<&'static str>,
    pub checks: Vec<ReportCheck>,
    /// Terme qui a fait requalifier un bug en signalement privé, le cas échéant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rerouted_by: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportCheck {
    pub id: &'static str,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrimtabReport {
    pub id: String,
    pub kind: ReportKind,
    pub status: ReportStatus,
    pub fingerprint: String,
    pub title: String,
    pub component: String,
    pub severity: String,
    pub trimtab_version: String,
    pub edition: String,
    /// Corps prêt à publier ; absent des listes et des signalements réservés.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub body_markdown: String,
    pub redactions: i64,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub audit: Value,
    pub project_id: Option<String>,
    pub task_id: Option<String>,
    pub duplicate_of: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub published_url: Option<String>,
    pub published_by: Option<String>,
    pub published_at: Option<String>,
    pub resolved_by: Option<String>,
    pub resolved_at: Option<String>,
    pub resolution_note: Option<String>,
    /// `true` quand le lecteur n'a pas le droit de lire le contenu d'un signalement de sécurité.
    pub restricted: bool,
}

/// Instructions de publication renvoyées à l'agent de l'utilisateur.
#[derive(Debug, Clone, Serialize)]
pub struct PublishInstructions {
    pub channel: &'static str,
    pub repository: &'static str,
    /// Formulaire GitHub à ouvrir dans un navigateur (issue, ou advisory privé pour une faille).
    pub web_url: String,
    /// `true` si `web_url` contient déjà le corps ; sinon coller `report.body_markdown`.
    pub web_url_prefilled: bool,
    /// Commande constante : aucune donnée du rapport n'y figure, tout est dans `input_json`.
    pub gh_command: String,
    /// Fichier lu par `gh_command`.
    pub input_file: String,
    /// Encodage attendu de `input_file` : le contenu est en ASCII pur, donc valide tel quel en
    /// UTF-8 ; un fichier UTF-16 (redirection PowerShell par défaut) serait refusé par `gh`.
    pub input_encoding: &'static str,
    /// Contenu exact à écrire dans `input_file`.
    pub input_json: String,
    /// Champ de la réponse GitHub qui porte l'URL à confirmer (`gh_command` l'affiche).
    pub result_url_field: &'static str,
    pub labels: Vec<&'static str>,
    pub must_publish: bool,
    pub then: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportOutcome {
    pub report: TrimtabReport,
    pub audit: ReportAudit,
    pub publish: Option<PublishInstructions>,
    /// `true` quand l'instance a publié elle-même, avec le jeton GitHub de l'utilisateur.
    pub auto_published: bool,
    /// Raison pour laquelle la publication par l'instance a échoué, le cas échéant.
    pub publish_error: Option<String>,
    pub message: String,
}

/// Rapport et, s'il reste à publier, ses instructions (`GET /v1/system/reports/{id}`).
#[derive(Debug, Clone, Serialize)]
pub struct ReportDetail {
    #[serde(flatten)]
    pub report: TrimtabReport,
    pub publish: Option<PublishInstructions>,
}

#[derive(Clone)]
pub struct ReportingEngine {
    db: Database,
    licensing: LicensingEngine,
    publisher: Option<GithubPublisher>,
}

impl ReportingEngine {
    /// Moteur sans publication par l'instance : c'est l'agent de l'utilisateur qui publie.
    pub fn new(db: Database, licensing: LicensingEngine) -> Self {
        Self {
            db,
            licensing,
            publisher: None,
        }
    }

    /// Autorise l'instance à publier elle-même quand l'utilisateur lui a confié son jeton.
    pub fn with_publisher(mut self, publisher: GithubPublisher) -> Self {
        self.publisher = Some(publisher);
        self
    }

    /// Remplace la licence en conservant le reste de la configuration.
    pub fn with_licensing(mut self, licensing: LicensingEngine) -> Self {
        self.licensing = licensing;
        self
    }

    /// Indique si le rapport d'un type est actif (édition + flags). En cas de doute sur un flag
    /// facultatif (base illisible), rien ne part ; l'obligation de l'édition personnelle, elle,
    /// ne dépend pas de la base.
    pub fn is_active(&self, kind: ReportKind) -> bool {
        self.licensing.is_enabled(kind.flag()).unwrap_or(false)
    }

    /// `instance_api` si l'instance publie avec le jeton de l'utilisateur, `agent` sinon.
    pub fn publication_mode(&self) -> &'static str {
        if self
            .publisher
            .as_ref()
            .is_some_and(GithubPublisher::is_configured)
        {
            "instance_api"
        } else {
            "agent"
        }
    }

    fn ensure_active(&self, kind: ReportKind) -> Result<(), ReportError> {
        if self.is_active(kind) {
            return Ok(());
        }
        Err(ReportError::Disabled(format!(
            "le rapport automatique '{}' est désactivé sur cette instance (édition commerciale : activable par le groupe '{}')",
            kind.as_str(),
            self.licensing.admin_group()
        )))
    }

    /// Un bug dont le texte évoque une faille part vers le canal privé, sauf si son auteur
    /// certifie le contraire.
    fn route(
        &self,
        requested: ReportKind,
        fields: &AuditedFields,
        confirmed_not_security: bool,
    ) -> Result<(ReportKind, Option<&'static str>), ReportError> {
        if requested == ReportKind::Security || confirmed_not_security {
            return Ok((requested, None));
        }
        let Some(term) = find_vulnerability_term(&[
            &fields.title,
            &fields.summary,
            &fields.steps,
            &fields.expected,
            &fields.actual,
        ]) else {
            return Ok((requested, None));
        };
        if self.is_active(ReportKind::Security) {
            return Ok((ReportKind::Security, Some(term)));
        }
        Err(ReportError::Invalid(format!(
            "le texte évoque une faille (« {term} ») et le signalement privé des failles est désactivé sur cette instance : suis SECURITY.md, ou renvoie le rapport avec confirmed_not_security=true s'il s'agit d'un simple bug"
        )))
    }

    /// Audite, vérifie et documente un rapport, puis l'enregistre.
    pub fn submit(
        &self,
        actor: &ActorContext,
        draft: ReportDraft,
    ) -> Result<ReportOutcome, ReportError> {
        let requested = draft
            .kind
            .as_deref()
            .and_then(ReportKind::from_str_slug)
            .ok_or_else(|| {
                ReportError::Invalid("champ 'kind' requis : bug ou security".to_string())
            })?;
        self.ensure_active(requested)?;
        let severity = draft
            .severity
            .as_deref()
            .map(|raw| {
                ReportSeverity::from_str_slug(raw).ok_or_else(|| {
                    ReportError::Invalid(
                        "sévérité inconnue : low, medium, high ou critical".to_string(),
                    )
                })
            })
            .transpose()?;
        let project_id = clean_reference("project_id", draft.project_id.as_deref())?;
        let task_id = clean_reference("task_id", draft.task_id.as_deref())?;

        // 1. Audit : caractères de contrôle, secrets, détails d'installation, bornes.
        let mut auditor = Auditor::default();
        let fields = AuditedFields::from_draft(&mut auditor, &draft);
        let (kind, rerouted_by) = self.route(requested, &fields, draft.confirmed_not_security)?;
        let severity = severity.unwrap_or(match kind {
            ReportKind::Security => ReportSeverity::High,
            ReportKind::Bug => ReportSeverity::Medium,
        });

        // 2. Vérification.
        let current_version = env!("CARGO_PKG_VERSION");
        let observed = draft
            .trimtab_version
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(current_version)
            .trim_start_matches('v');
        let checks = vec![
            ReportCheck {
                id: "title",
                passed: fields.title.chars().count() >= MIN_TITLE_CHARS,
                detail: format!("titre explicite d'au moins {MIN_TITLE_CHARS} caractères"),
            },
            ReportCheck {
                id: "reproduction",
                passed: fields.steps.chars().count() >= MIN_STEPS_CHARS,
                detail: "étapes de reproduction fournies".to_string(),
            },
            ReportCheck {
                id: "observed_behaviour",
                passed: !fields.actual.is_empty(),
                detail: "comportement observé décrit".to_string(),
            },
            ReportCheck {
                id: "version",
                passed: observed == current_version,
                detail: format!(
                    "version observée identique à la version en service ({current_version})"
                ),
            },
        ];
        let verified = checks.iter().all(|c| c.passed);
        let audit = ReportAudit {
            redactions: auditor.secrets.saturating_add(auditor.private),
            secrets_masked: auditor.secrets,
            private_details_masked: auditor.private,
            truncated_fields: auditor.truncated,
            checks,
            rerouted_by,
        };

        // 3. Documentation.
        let edition = self.licensing.edition();
        let fingerprint = fingerprint(kind, &fields.component, &fields.title);
        let body = render_body(
            &fields,
            &BodyMeta {
                kind,
                severity,
                version: current_version,
                edition,
                fingerprint: &fingerprint,
                secrets_masked: audit.secrets_masked,
                private_details_masked: audit.private_details_masked,
            },
        );
        let audit_json = serde_json::to_string(&audit).unwrap_or_else(|_| "{}".to_string());
        let new = NewReport {
            kind,
            severity,
            verified,
            fingerprint: &fingerprint,
            title: &fields.title,
            component: &fields.component,
            body: &body,
            redactions: audit.redactions,
            audit_json: &audit_json,
            project_id: project_id.as_deref(),
            task_id: task_id.as_deref(),
            edition,
        };
        let stored = self.db.with_conn(|conn| store_report(conn, actor, &new))?;
        let report = self.load(&stored.id)?;
        tracing::info!(
            report = %report.id,
            kind = kind.as_str(),
            status = stored.status.as_str(),
            rerouted = rerouted_by.is_some(),
            "rapport Trimtab enregistré"
        );

        let must_publish = edition == Edition::Personal;
        let (publish, message) = match stored.status {
            ReportStatus::Verified => (
                Some(publish_instructions(&report, must_publish)),
                verified_message(kind, rerouted_by),
            ),
            ReportStatus::Duplicate => {
                self.duplicate_outcome(actor, stored.duplicate_of.as_deref(), must_publish)?
            }
            _ => (
                None,
                "Rapport refusé par la vérification : corrige les contrôles en échec (audit.checks) et soumets-le de nouveau.".to_string(),
            ),
        };
        Ok(ReportOutcome {
            report,
            audit,
            publish,
            auto_published: false,
            publish_error: None,
            message,
        })
    }

    /// Variante de [`Self::submit`] qui publie aussitôt le rapport vérifié quand l'utilisateur a
    /// confié son jeton GitHub à l'instance. En cas d'échec, les instructions manuelles restent.
    pub async fn submit_and_publish(
        &self,
        actor: &ActorContext,
        draft: ReportDraft,
    ) -> Result<ReportOutcome, ReportError> {
        let mut outcome = self.submit(actor, draft)?;
        let Some(publisher) = self
            .publisher
            .as_ref()
            .filter(|_| outcome.report.status == ReportStatus::Verified)
        else {
            return Ok(outcome);
        };
        let payload = publication_payload(&outcome.report);
        match publisher.publish(outcome.report.kind, &payload).await {
            Ok(Some(url)) => {
                self.mark_published(&outcome.report.id, &url, &actor.actor)?;
                outcome.report = self.load(&outcome.report.id)?;
                outcome.publish = None;
                outcome.auto_published = true;
                outcome.message = format!(
                    "Rapport publié par l'instance avec le jeton GitHub de l'utilisateur : {url}. Il ne reste rien à faire."
                );
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    report = %outcome.report.id,
                    error = %err,
                    "publication GitHub par l'instance en échec"
                );
                outcome.message = format!(
                    "L'instance n'a pas pu publier elle-même ({err}). {}",
                    outcome.message
                );
                outcome.publish_error = Some(err.to_string());
            }
        }
        Ok(outcome)
    }

    /// Un doublon renvoie vers le rapport d'origine : son URL s'il est publié, ses instructions
    /// s'il reste à publier et que l'appelant a le droit de le lire.
    fn duplicate_outcome(
        &self,
        actor: &ActorContext,
        original_id: Option<&str>,
        must_publish: bool,
    ) -> Result<(Option<PublishInstructions>, String), ReportError> {
        let Some(original_id) = original_id else {
            return Ok((None, "Doublon d'un rapport existant.".to_string()));
        };
        let original = self.load(original_id)?;
        let readable = self.can_read_content(actor, &original);
        if let Some(url) = original.published_url.as_deref().filter(|_| readable) {
            return Ok((
                None,
                format!(
                    "Doublon de {original_id}, déjà publié : {url}. Si tu as un élément nouveau, ajoute-le sur cette publication plutôt que d'en ouvrir une autre."
                ),
            ));
        }
        if original.status == ReportStatus::Verified && readable {
            return Ok((
                Some(publish_instructions(&original, must_publish)),
                format!(
                    "Doublon de {original_id}, qui reste à publier : publie {original_id} avec les instructions jointes, puis confirme avec confirm_trimtab_report(report_id=\"{original_id}\", url)."
                ),
            ));
        }
        Ok((
            None,
            format!("Doublon de {original_id}, déjà pris en charge : il n'y a rien à publier."),
        ))
    }

    fn can_read_content(&self, actor: &ActorContext, report: &TrimtabReport) -> bool {
        report.kind == ReportKind::Bug
            || report.created_by == actor.principal_id()
            || report.created_by == actor.actor
            || self.licensing.is_admin(actor)
    }

    /// Le contenu d'un signalement de sécurité n'est lisible que par son auteur et par les
    /// administrateurs ; les autres lecteurs n'en voient que l'existence et le statut.
    fn view(&self, actor: &ActorContext, mut report: TrimtabReport) -> TrimtabReport {
        if !self.can_read_content(actor, &report) {
            report.restricted = true;
            report.title = RESTRICTED_TITLE.to_string();
            report.component.clear();
            report.severity.clear();
            report.body_markdown.clear();
            report.fingerprint.clear();
            report.audit = Value::Null;
            report.redactions = 0;
            report.project_id = None;
            report.task_id = None;
            report.published_url = None;
            report.resolution_note = None;
        }
        report
    }

    /// Clôt (`resolved`) ou archive (`archived`) un rapport automatique résolu ou obsolète.
    /// Strictement réservé aux administrateurs de l'instance (D010).
    pub fn resolve_or_archive(
        &self,
        actor: &ActorContext,
        report_id: &str,
        target: ReportStatus,
        note: Option<&str>,
    ) -> Result<TrimtabReport, ReportError> {
        if !self.licensing.is_admin(actor) {
            return Err(ReportError::Forbidden(
                "seul un administrateur peut clore ou archiver un rapport automatique".to_string(),
            ));
        }
        if !matches!(target, ReportStatus::Resolved | ReportStatus::Archived) {
            return Err(ReportError::Invalid(format!(
                "statut de clôture invalide : '{}' (attendu : resolved ou archived)",
                target.as_str()
            )));
        }
        let existing = self.load(report_id)?;
        let clean_note = note
            .map(|raw| {
                let stripped: String = raw
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control() || *c == '\n')
                    .collect();
                let redacted = redact_secrets(&stripped);
                let scrubbed = scrub_private_details(&redacted);
                let (bounded, _) = truncate_utf8_bytes(&scrubbed.text, MAX_RESOLUTION_NOTE_BYTES);
                bounded.trim().to_string()
            })
            .filter(|s| !s.is_empty());

        if existing.status == target
            && (clean_note.is_none() || existing.resolution_note == clean_note)
        {
            return Ok(existing);
        }

        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE trimtab_reports
                 SET status = ?2,
                     resolved_by = ?3,
                     resolved_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                     resolution_note = COALESCE(?4, resolution_note)
                 WHERE id = ?1",
                params![report_id, target.as_str(), &actor.actor, clean_note],
            )?;
            Ok::<(), ReportError>(())
        })?;
        tracing::info!(
            report = report_id,
            status = target.as_str(),
            by = %actor.actor,
            "rapport Trimtab clos/archivé par un administrateur"
        );
        self.load(report_id)
    }

    /// Enregistre l'URL GitHub publiée par l'agent, après contrôle strict du canal.
    pub fn confirm_published(
        &self,
        actor: &ActorContext,
        report_id: &str,
        url: &str,
    ) -> Result<TrimtabReport, ReportError> {
        let report = self.load(report_id)?;
        if report.created_by != actor.principal_id()
            && report.created_by != actor.actor
            && !self.licensing.is_admin(actor)
        {
            return Err(ReportError::Forbidden(
                "seul l'auteur du rapport ou un administrateur peut en confirmer la publication"
                    .to_string(),
            ));
        }
        if !matches!(
            report.status,
            ReportStatus::Verified | ReportStatus::Published
        ) {
            return Err(ReportError::Invalid(format!(
                "seul un rapport vérifié peut être publié (statut actuel : {})",
                report.status.as_str()
            )));
        }
        let url = validate_published_url(report.kind, url)?;
        if report.published_url.is_none() {
            self.mark_published(report_id, &url, &actor.actor)?;
        }
        // Relu après écriture : la première URL enregistrée fait foi, même en cas de
        // confirmations simultanées.
        let current = self.load(report_id)?;
        match current.published_url.as_deref() {
            Some(existing) if existing == url => Ok(current),
            Some(existing) => Err(ReportError::Conflict(format!(
                "le rapport {report_id} est déjà publié : {existing}"
            ))),
            None => Err(ReportError::Conflict(format!(
                "la publication du rapport {report_id} n'a pas pu être enregistrée"
            ))),
        }
    }

    fn mark_published(&self, report_id: &str, url: &str, by: &str) -> Result<(), ReportError> {
        self.db.with_conn(|conn| {
            conn.execute(
                "UPDATE trimtab_reports SET status = 'published', published_url = ?2,
                    published_by = ?3, published_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                 WHERE id = ?1 AND status = 'verified'",
                params![report_id, url, by],
            )?;
            Ok::<(), ReportError>(())
        })?;
        tracing::info!(report = report_id, by, "rapport Trimtab publié");
        Ok(())
    }

    fn load(&self, report_id: &str) -> Result<TrimtabReport, ReportError> {
        if !is_report_id(report_id) {
            return Err(ReportError::NotFound("identifiant invalide".to_string()));
        }
        self.db.with_conn(|conn| {
            conn.query_row(
                &format!("SELECT {REPORT_COLUMNS} FROM trimtab_reports WHERE id = ?1"),
                [report_id],
                map_report_row,
            )
            .optional()?
            .ok_or_else(|| ReportError::NotFound(report_id.to_string()))
        })
    }

    /// Rapport tel que `actor` a le droit de le lire, avec ses instructions s'il reste à publier.
    pub fn detail(
        &self,
        actor: &ActorContext,
        report_id: &str,
    ) -> Result<ReportDetail, ReportError> {
        let report = self.load(report_id)?;
        let publishable =
            report.status == ReportStatus::Verified && self.can_read_content(actor, &report);
        let publish = publishable
            .then(|| publish_instructions(&report, self.licensing.edition() == Edition::Personal));
        Ok(ReportDetail {
            report: self.view(actor, report),
            publish,
        })
    }

    /// Derniers rapports, sans leur corps (voir [`Self::detail`]).
    pub fn list(
        &self,
        actor: &ActorContext,
        limit: usize,
    ) -> Result<Vec<TrimtabReport>, ReportError> {
        let limit = i64::try_from(limit.clamp(1, MAX_LISTED)).unwrap_or(50);
        let reports = self.db.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {SUMMARY_COLUMNS} FROM trimtab_reports
                 ORDER BY created_at DESC, id DESC LIMIT ?1"
            ))?;
            let rows = stmt.query_map([limit], map_report_row)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(ReportError::from)
        })?;
        Ok(reports.into_iter().map(|r| self.view(actor, r)).collect())
    }

    /// Règles *Just-In-Time* injectées dans chaque paquet de contexte quand le rapport est actif.
    pub fn obligation_rules(&self) -> Vec<JitRule> {
        let mut rules = Vec::new();
        if self.is_active(ReportKind::Bug) {
            rules.push(JitRule {
                id: "trimtab.self_report.bug".to_string(),
                level: RuleLevel::Must,
                instruction: "Si tu détectes un bug dans Trimtab lui-même (pas dans le projet suivi), appelle report_trimtab_issue (kind=bug) avec des étapes de reproduction. Si la réponse contient publish, publie avec ta propre identité GitHub (écris publish.input_json dans publish.input_file, lance publish.gh_command), puis appelle confirm_trimtab_report avec l'URL obtenue. Si auto_published vaut true, l'instance a déjà publié.".to_string(),
            });
        }
        if self.is_active(ReportKind::Security) {
            rules.push(JitRule {
                id: "trimtab.self_report.security".to_string(),
                level: RuleLevel::Must,
                instruction: "Si tu découvres une faille de sécurité dans Trimtab lui-même, appelle report_trimtab_issue (kind=security) : elle part en privé par GitHub Security Advisory. Ne la décris jamais dans une issue publique, un commit ou un message public.".to_string(),
            });
        }
        rules
    }

    pub fn inject_obligations(&self, packet: &mut TaskContextPacket) {
        for rule in self.obligation_rules() {
            if !packet.rules.iter().any(|r| r.id == rule.id) {
                packet.rules.push(rule);
            }
        }
    }

    /// Consigne `instructions` du handshake MCP `initialize`.
    pub fn mcp_instructions(&self) -> Option<String> {
        let rules = self.obligation_rules();
        if rules.is_empty() {
            return None;
        }
        Some(
            rules
                .into_iter()
                .map(|r| r.instruction)
                .collect::<Vec<_>>()
                .join("\n"),
        )
    }
}

fn verified_message(kind: ReportKind, rerouted_by: Option<&'static str>) -> String {
    let publish = "écris publish.input_json dans publish.input_file, lance publish.gh_command (ou ouvre publish.web_url), puis appelle confirm_trimtab_report avec l'URL obtenue";
    match (kind, rerouted_by) {
        (ReportKind::Bug, _) => format!(
            "Rapport audité et vérifié. Publie l'issue avec ta propre identité GitHub : {publish}."
        ),
        (ReportKind::Security, None) => format!(
            "Faille auditée et vérifiée. Signale-la EN PRIVÉ (GitHub Security Advisory, jamais en issue publique) : {publish}."
        ),
        (ReportKind::Security, Some(term)) => format!(
            "Rapport requalifié en signalement PRIVÉ, car son texte évoque une faille (« {term} ») : {publish}. S'il s'agit d'un simple bug, soumets-le de nouveau avec confirmed_not_security=true."
        ),
    }
}

// --- Audit des champs ------------------------------------------------------------------------

/// Caractères retirés de tout champ : contrôles (hors saut de ligne et tabulation), caractères
/// invisibles et marques de direction, qui servent à maquiller un texte.
fn is_unsafe_char(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

#[derive(Default)]
struct Auditor {
    secrets: u32,
    private: u32,
    truncated: Vec<&'static str>,
    /// Comptes reconnus au fil des champs (répertoire personnel, variable d'identité).
    accounts: Vec<String>,
}

/// Champ sorti du premier passage de l'audit, en attente du second.
struct FirstPass {
    name: &'static str,
    text: String,
    max: usize,
    /// Entrée coupée avant l'audit, à `RAW_INPUT_FACTOR` fois la borne du champ.
    pre_cut: bool,
}

impl Auditor {
    /// Premier passage, champ par champ : entrée bornée, caractères dangereux retirés, secrets
    /// puis détails d'installation masqués. Les comptes reconnus sont retenus pour le second.
    fn scrub(&mut self, name: &'static str, raw: &str, max: usize) -> FirstPass {
        let (bounded, pre_cut) = truncate_utf8_bytes(raw, max.saturating_mul(RAW_INPUT_FACTOR));
        let sanitized: String = bounded.chars().filter(|c| !is_unsafe_char(*c)).collect();
        let trimmed = sanitized.trim();
        let redacted = redact_secrets(trimmed);
        let added = redacted
            .matches(REDACTED_MARKER)
            .count()
            .saturating_sub(trimmed.matches(REDACTED_MARKER).count());
        self.secrets = self
            .secrets
            .saturating_add(u32::try_from(added).unwrap_or(u32::MAX));
        let scrubbed = scrub_private_details(&redacted);
        self.private = self.private.saturating_add(scrubbed.masked);
        for account in &scrubbed.accounts {
            remember_account(&mut self.accounts, account);
        }
        FirstPass {
            name,
            text: scrubbed.text,
            max,
            pre_cut,
        }
    }

    /// Second passage, une fois tous les champs lus : un compte reconnu dans l'un d'eux (chemin,
    /// variable d'identité) est masqué dans les autres, où il n'apparaît que comme un mot.
    fn hide_accounts(&mut self, text: String) -> String {
        let pass = mask_known_accounts(&text, &self.accounts);
        if pass.masked == 0 {
            return text;
        }
        self.private = self.private.saturating_add(pass.masked);
        pass.text
    }

    /// Fin de l'audit d'un champ : comptes connus masqués, puis borne du champ.
    fn finish(&mut self, field: FirstPass) -> String {
        let hidden = self.hide_accounts(field.text);
        let (value, cut) = truncate_utf8_bytes(&hidden, field.max);
        if cut || field.pre_cut {
            self.mark_truncated(field.name);
        }
        value
    }

    /// Fin de l'audit du titre : comptes connus masqués, une seule ligne, sans préfixe `[auto]`
    /// répété, coupé proprement.
    fn finish_title(&mut self, field: FirstPass) -> String {
        let hidden = self.hide_accounts(field.text);
        let mut title = hidden.split_whitespace().collect::<Vec<_>>().join(" ");
        while let Some(rest) = strip_auto_prefix(&title) {
            title = rest.to_string();
        }
        if field.pre_cut || title.len() > MAX_TITLE_BYTES {
            self.mark_truncated(field.name);
        }
        if title.len() <= MAX_TITLE_BYTES {
            return title;
        }
        let budget = MAX_TITLE_BYTES.saturating_sub('…'.len_utf8());
        let end = title
            .char_indices()
            .map(|(idx, ch)| idx + ch.len_utf8())
            .take_while(|next| *next <= budget)
            .last()
            .unwrap_or(0);
        format!("{}…", title.get(..end).unwrap_or_default().trim_end())
    }

    fn mark_truncated(&mut self, name: &'static str) {
        if !self.truncated.contains(&name) {
            self.truncated.push(name);
        }
    }
}

fn strip_auto_prefix(title: &str) -> Option<&str> {
    let tag = AUTO_TITLE_PREFIX.trim_end();
    title
        .get(..tag.len())
        .filter(|head| head.eq_ignore_ascii_case(tag))
        .and_then(|_| title.get(tag.len()..))
        .map(str::trim_start)
}

/// Composant réduit à un identifiant court (`[a-z0-9._-]`) : il sert à l'empreinte et s'affiche
/// hors bloc de code dans le corps.
fn normalize_component(raw: &str) -> String {
    let mut out = String::with_capacity(MAX_COMPONENT_BYTES);
    for c in raw.trim().chars() {
        if out.len() >= MAX_COMPONENT_BYTES {
            break;
        }
        match c.to_ascii_lowercase() {
            c if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_') => {
                out.push(c);
            }
            _ if !out.is_empty() && !out.ends_with('-') => out.push('-'),
            _ => {}
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        UNKNOWN_COMPONENT.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Référence optionnelle (`project_id`, `task_id`) : identifiant court, sinon refus.
fn clean_reference(name: &str, raw: Option<&str>) -> Result<Option<String>, ReportError> {
    let Some(value) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let valid = value.len() <= MAX_REFERENCE_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    if valid {
        Ok(Some(value.to_string()))
    } else {
        Err(ReportError::Invalid(format!(
            "{name} invalide : identifiant de {MAX_REFERENCE_BYTES} caractères au plus ([A-Za-z0-9._:-])"
        )))
    }
}

/// Champs du brouillon après audit.
struct AuditedFields {
    title: String,
    component: String,
    summary: String,
    steps: String,
    expected: String,
    actual: String,
    evidence: String,
    environment: String,
}

impl AuditedFields {
    fn from_draft(auditor: &mut Auditor, draft: &ReportDraft) -> Self {
        // Premier passage sur tous les champs avant d'en finir un seul : c'est lui qui apprend
        // les comptes à masquer partout. Le titre est audité sur une fenêtre plus large que sa
        // borne, puis ramené à une ligne.
        let title = auditor.scrub(
            "title",
            &draft.title,
            MAX_TITLE_BYTES.saturating_mul(RAW_INPUT_FACTOR),
        );
        let summary = auditor.scrub("summary", &draft.summary, MAX_SUMMARY_BYTES);
        let steps = auditor.scrub(
            "steps_to_reproduce",
            &draft.steps_to_reproduce,
            MAX_STEPS_BYTES,
        );
        let expected = auditor.scrub("expected", &draft.expected, MAX_EXPECTED_BYTES);
        let actual = auditor.scrub("actual", &draft.actual, MAX_ACTUAL_BYTES);
        let evidence = auditor.scrub("evidence", &draft.evidence, MAX_EVIDENCE_BYTES);
        let environment = auditor.scrub("environment", &draft.environment, MAX_ENVIRONMENT_BYTES);
        Self {
            title: auditor.finish_title(title),
            component: normalize_component(&draft.component),
            summary: auditor.finish(summary),
            steps: auditor.finish(steps),
            expected: auditor.finish(expected),
            actual: auditor.finish(actual),
            evidence: auditor.finish(evidence),
            environment: auditor.finish(environment),
        }
    }
}

fn find_vulnerability_term(fields: &[&str]) -> Option<&'static str> {
    fields.iter().find_map(|field| {
        let haystack = field.to_lowercase().replace('’', "'");
        VULNERABILITY_TERMS
            .iter()
            .find(|(term, whole_word)| contains_term(&haystack, term, *whole_word))
            .map(|(term, _)| *term)
    })
}

/// Cherche `term` en début de mot (et jusqu'en fin de mot si `whole_word`).
fn contains_term(haystack: &str, term: &str, whole_word: bool) -> bool {
    let is_boundary = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
    haystack.match_indices(term).any(|(start, matched)| {
        let before = haystack.get(..start).and_then(|h| h.chars().next_back());
        let after = haystack
            .get(start + matched.len()..)
            .and_then(|h| h.chars().next());
        is_boundary(before) && (!whole_word || is_boundary(after))
    })
}

// --- Persistance -----------------------------------------------------------------------------

struct NewReport<'a> {
    kind: ReportKind,
    severity: ReportSeverity,
    verified: bool,
    fingerprint: &'a str,
    title: &'a str,
    component: &'a str,
    body: &'a str,
    redactions: u32,
    audit_json: &'a str,
    project_id: Option<&'a str>,
    task_id: Option<&'a str>,
    edition: Edition,
}

struct Stored {
    id: String,
    status: ReportStatus,
    duplicate_of: Option<String>,
}

/// Applique les quotas, détecte le doublon, attribue l'identifiant et insère, en une transaction.
fn store_report(
    conn: &mut Connection,
    actor: &ActorContext,
    new: &NewReport<'_>,
) -> Result<Stored, ReportError> {
    let tx = conn.transaction()?;
    let last_hour: i64 = tx.query_row(COUNT_LAST_HOUR_SQL, [], |r| r.get(0))?;
    if last_hour >= MAX_REPORTS_PER_HOUR {
        return Err(ReportError::RateLimited(format!(
            "quota atteint : {MAX_REPORTS_PER_HOUR} rapports par heure au plus. Réessaie plus tard, sans soumettre le même rapport en boucle."
        )));
    }
    let duplicate_of: Option<String> = if new.verified {
        tx.query_row(
            "SELECT id FROM trimtab_reports
             WHERE fingerprint = ?1 AND status IN ('verified', 'published')
             ORDER BY created_at ASC LIMIT 1",
            [new.fingerprint],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    let status = match (new.verified, &duplicate_of) {
        (false, _) => ReportStatus::Rejected,
        (true, Some(_)) => ReportStatus::Duplicate,
        (true, None) => ReportStatus::Verified,
    };
    if status == ReportStatus::Verified {
        let last_day: i64 = tx.query_row(COUNT_PUBLISHABLE_LAST_DAY_SQL, [], |r| r.get(0))?;
        if last_day >= MAX_PUBLISHABLE_PER_DAY {
            return Err(ReportError::RateLimited(format!(
                "quota atteint : {MAX_PUBLISHABLE_PER_DAY} rapports publiables par jour au plus."
            )));
        }
    }
    // Numéro suivant le plus grand déjà attribué : stable même après une purge.
    let seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(CAST(substr(id, 11) AS INTEGER)), 0) + 1 FROM trimtab_reports",
        [],
        |r| r.get(0),
    )?;
    let id = format!("{ID_PREFIX}{seq:04}");
    tx.execute(
        "INSERT INTO trimtab_reports
            (id, kind, status, fingerprint, title, component, severity, trimtab_version,
             edition, body_markdown, redactions, audit_json, project_id, task_id,
             duplicate_of, created_by, created_by_role)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        params![
            id,
            new.kind.as_str(),
            status.as_str(),
            new.fingerprint,
            new.title,
            new.component,
            new.severity.as_str(),
            env!("CARGO_PKG_VERSION"),
            new.edition.as_str(),
            new.body,
            i64::from(new.redactions),
            new.audit_json,
            new.project_id,
            new.task_id,
            duplicate_of,
            actor.principal_id(),
            actor.role.as_str(),
        ],
    )?;
    tx.execute(
        "DELETE FROM trimtab_reports WHERE id IN (
            SELECT id FROM trimtab_reports WHERE status IN ('rejected', 'duplicate')
            ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?1)",
        [MAX_UNPUBLISHABLE_KEPT],
    )?;
    tx.commit()?;
    Ok(Stored {
        id,
        status,
        duplicate_of,
    })
}

fn is_report_id(id: &str) -> bool {
    id.strip_prefix(ID_PREFIX)
        .is_some_and(|n| (1..=12).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

fn map_report_row(row: &Row<'_>) -> rusqlite::Result<TrimtabReport> {
    let kind_raw: String = row.get(1)?;
    let status_raw: String = row.get(2)?;
    let audit_raw: String = row.get(11)?;
    Ok(TrimtabReport {
        id: row.get(0)?,
        kind: ReportKind::from_db(&kind_raw),
        status: ReportStatus::from_db(&status_raw),
        fingerprint: row.get(3)?,
        title: row.get(4)?,
        component: row.get(5)?,
        severity: row.get(6)?,
        trimtab_version: row.get(7)?,
        edition: row.get(8)?,
        body_markdown: row.get(9)?,
        redactions: row.get(10)?,
        audit: serde_json::from_str(&audit_raw).unwrap_or(Value::Null),
        project_id: row.get(12)?,
        task_id: row.get(13)?,
        duplicate_of: row.get(14)?,
        created_by: row.get(15)?,
        created_at: row.get(16)?,
        published_url: row.get(17)?,
        published_by: row.get(18)?,
        published_at: row.get(19)?,
        resolved_by: row.get(20)?,
        resolved_at: row.get(21)?,
        resolution_note: row.get(22)?,
        restricted: false,
    })
}

fn fingerprint(kind: ReportKind, component: &str, title: &str) -> String {
    let normalized: String = title
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut h = Sha256::new();
    h.update(kind.as_str().as_bytes());
    h.update(b"|");
    h.update(component.as_bytes());
    h.update(b"|");
    h.update(normalized.as_bytes());
    hex::encode(h.finalize())
}

// --- Documentation ---------------------------------------------------------------------------

struct BodyMeta<'a> {
    kind: ReportKind,
    severity: ReportSeverity,
    version: &'a str,
    edition: Edition,
    fingerprint: &'a str,
    secrets_masked: u32,
    private_details_masked: u32,
}

/// Cite un champ fourni par l'agent dans un bloc de code : rien n'y est interprété (mention,
/// lien, image, HTML, référence d'issue). La clôture est plus longue que toute suite d'accents
/// graves du texte, qui ne peut donc pas en sortir.
fn fenced(text: &str) -> String {
    if text.is_empty() {
        return "_Non renseigné._".to_string();
    }
    let mut longest = 0usize;
    let mut current = 0usize;
    for c in text.chars() {
        current = if c == '`' { current + 1 } else { 0 };
        longest = longest.max(current);
    }
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}text\n{text}\n{fence}")
}

fn render_body(fields: &AuditedFields, meta: &BodyMeta<'_>) -> String {
    let heading = match meta.kind {
        ReportKind::Bug => "Rapport automatique de bug",
        ReportKind::Security => "Signalement privé de vulnérabilité",
    };
    let short_fingerprint = meta.fingerprint.get(..16).unwrap_or(meta.fingerprint);
    let mut body = format!(
        "<!-- trimtab:auto-report v1 fingerprint={fingerprint} -->\n\
> **{heading}** généré par Trimtab `{version}` (édition `{edition}`).\n\
> Les champs ci-dessous viennent d'un agent : ils sont cités tels quels, dans des blocs inertes,\n\
> après masquage (secrets : {secrets}, détails d'installation : {private}).\n\n\
| Composant | Sévérité | Version | Empreinte |\n\
| --- | --- | --- | --- |\n\
| `{component}` | `{severity}` | `{version}` | `{short_fingerprint}` |\n",
        fingerprint = meta.fingerprint,
        version = meta.version,
        edition = meta.edition.as_str(),
        secrets = meta.secrets_masked,
        private = meta.private_details_masked,
        component = fields.component,
        severity = meta.severity.as_str(),
    );
    for (title, text) in [
        ("Résumé", &fields.summary),
        ("Étapes de reproduction", &fields.steps),
        ("Comportement attendu", &fields.expected),
        ("Comportement observé", &fields.actual),
        ("Traces", &fields.evidence),
        ("Environnement", &fields.environment),
    ] {
        let _ = write!(body, "\n### {title}\n\n{}\n", fenced(text));
    }
    body
}

// --- Publication -----------------------------------------------------------------------------

fn issue_url_prefix() -> String {
    format!("https://github.com/{REPORT_REPOSITORY}/issues/")
}

fn advisory_url_prefix() -> String {
    format!("https://github.com/{REPORT_REPOSITORY}/security/advisories/")
}

fn is_issue_number(tail: &str) -> bool {
    (1..=10).contains(&tail.len())
        && !tail.starts_with('0')
        && tail.bytes().all(|b| b.is_ascii_digit())
}

/// Identifiant d'advisory : `GHSA-xxxx-xxxx-xxxx`.
fn is_ghsa_id(tail: &str) -> bool {
    let mut parts = tail.split('-');
    parts.next() == Some("GHSA")
        && parts
            .by_ref()
            .take(3)
            .filter(|p| p.len() == 4 && p.bytes().all(|b| b.is_ascii_alphanumeric()))
            .count()
            == 3
        && parts.next().is_none()
}

/// Valide l'URL d'un rapport publié et la renvoie sous sa forme canonique : une issue du dépôt
/// pour un bug, un advisory privé pour une faille. Tout le reste est refusé, en particulier une
/// issue publique pour une faille.
pub(crate) fn validate_published_url(kind: ReportKind, url: &str) -> Result<String, ReportError> {
    let url = url.trim();
    let (prefix, is_valid_tail): (String, fn(&str) -> bool) = match kind {
        ReportKind::Bug => (issue_url_prefix(), is_issue_number),
        ReportKind::Security => (advisory_url_prefix(), is_ghsa_id),
    };
    url.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(&prefix))
        .and_then(|_| url.get(prefix.len()..))
        .filter(|tail| is_valid_tail(tail))
        .map(|tail| format!("{prefix}{tail}"))
        .ok_or_else(|| {
            ReportError::Invalid(match kind {
                ReportKind::Bug => format!("URL d'issue attendue : {prefix}<numéro>"),
                ReportKind::Security => format!(
                    "une faille ne se publie jamais en issue publique : URL d'advisory attendue {prefix}GHSA-xxxx-xxxx-xxxx"
                ),
            })
        })
}

/// Corps de la requête GitHub : issue pour un bug, signalement privé pour une faille.
fn publication_payload(report: &TrimtabReport) -> Value {
    let title = format!("{AUTO_TITLE_PREFIX}{}", report.title);
    match report.kind {
        ReportKind::Bug => json!({
            "title": title,
            "body": report.body_markdown,
            "labels": BUG_LABELS,
        }),
        ReportKind::Security => json!({
            "summary": title,
            "description": report.body_markdown,
            "severity": report.severity,
        }),
    }
}

/// JSON en ASCII pur (`\uXXXX`) : le fichier reste valide quel que soit l'encodage par défaut du
/// terminal qui l'écrit (PowerShell, cmd, shells POSIX).
fn to_ascii_json(value: &Value) -> String {
    let raw = value.to_string();
    let mut out = String::with_capacity(raw.len());
    let mut units = [0u16; 2];
    for c in raw.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

fn publish_instructions(report: &TrimtabReport, must_publish: bool) -> PublishInstructions {
    let input_file = format!("{}.json", report.id);
    let gh_command = format!(
        "gh api --method POST repos/{REPORT_REPOSITORY}/{} --input {input_file} --jq .html_url",
        report.kind.api_path()
    );
    let (web_url, web_url_prefilled, labels) = match report.kind {
        ReportKind::Bug => {
            let base = format!(
                "https://github.com/{REPORT_REPOSITORY}/issues/new?template={ISSUE_FORM_TEMPLATE}&title={}",
                percent_encode(&format!("{AUTO_TITLE_PREFIX}{}", report.title)),
            );
            let prefilled = format!(
                "{base}&{ISSUE_FORM_BODY_FIELD}={}",
                percent_encode(&report.body_markdown)
            );
            if prefilled.len() <= MAX_PREFILLED_URL {
                (prefilled, true, BUG_LABELS.to_vec())
            } else {
                (base, false, BUG_LABELS.to_vec())
            }
        }
        // Le formulaire d'advisory ne se pré-remplit pas : le corps se colle à la main.
        ReportKind::Security => (format!("{}new", advisory_url_prefix()), false, Vec::new()),
    };
    PublishInstructions {
        channel: report.kind.channel(),
        repository: REPORT_REPOSITORY,
        web_url,
        web_url_prefilled,
        gh_command,
        input_file,
        input_encoding: "utf-8 sans BOM (contenu ASCII)",
        input_json: to_ascii_json(&publication_payload(report)),
        result_url_field: "html_url",
        labels,
        must_publish,
        then: "confirm_trimtab_report(report_id, url)",
    }
}

/// Encodage pourcent RFC 3986 (caractères non réservés conservés).
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests;
