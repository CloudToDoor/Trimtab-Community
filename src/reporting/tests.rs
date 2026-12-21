//! Tests du moteur de rapport : audit, vérification, canal privé, quotas, visibilité, publication.

use axum::http::StatusCode;
use rusqlite::params;
use serde_json::json;

use super::github::tests::{fake_token, mock_github};
use super::*;
use crate::licensing::{flags, LicenseInfo};

const ADMIN_GROUP: &str = "administrateur";

fn engines_with(license: LicenseInfo, oidc: bool) -> (Database, LicensingEngine, ReportingEngine) {
    let db = Database::open_in_memory().expect("db");
    let lic = LicensingEngine::new(db.clone(), license, oidc, ADMIN_GROUP);
    (db.clone(), lic.clone(), ReportingEngine::new(db, lic))
}

fn engines(license: LicenseInfo) -> (LicensingEngine, ReportingEngine) {
    let (_, lic, rep) = engines_with(license, true);
    (lic, rep)
}

fn bot() -> ActorContext {
    ActorContext::agent("bot", "s")
}

fn admin() -> ActorContext {
    let mut admin = ActorContext::human("alice");
    admin.groups = vec![ADMIN_GROUP.to_string()];
    admin
}

/// Secrets et adresses factices assemblés à l'exécution : aucun motif sensible dans le dépôt.
fn fake(parts: &[&str]) -> String {
    parts.concat()
}

fn lan_ip() -> String {
    [192u8, 168, 1, 20].map(|o| o.to_string()).join(".")
}

fn draft(kind: &str) -> ReportDraft {
    ReportDraft {
        kind: Some(kind.to_string()),
        title: "claim_task renvoie 500 sur session vide".to_string(),
        component: "MCP".to_string(),
        summary: format!(
            "Erreur interne avec Authorization: Bearer {}",
            fake(&["abcdefghij", "klmnopqrstuvwxyz0123"])
        ),
        steps_to_reproduce: "1. Appeler claim_task avec session_id=\"\"\n2. Observer".to_string(),
        actual: format!(
            "HTTP 500, GITHUB_TOKEN={} dans le log",
            fake(&["gh", "p_FAKE0fake1FAKE2fake3FAKE4fake5FAKE6"])
        ),
        ..ReportDraft::default()
    }
}

fn titled(kind: &str, title: &str) -> ReportDraft {
    ReportDraft {
        title: title.to_string(),
        ..draft(kind)
    }
}

/// Texte du corps situé hors des blocs de code : ce que GitHub interprète réellement.
fn outside_fences(body: &str) -> String {
    let mut fence: Option<usize> = None;
    let mut out = String::new();
    for line in body.lines() {
        let ticks = line.chars().take_while(|c| *c == '`').count();
        match fence {
            None if ticks >= 3 => fence = Some(ticks),
            Some(open) if ticks >= open && line.chars().all(|c| c == '`') => fence = None,
            None => {
                out.push_str(line);
                out.push('\n');
            }
            Some(_) => {}
        }
    }
    assert!(fence.is_none(), "bloc de code non refermé :\n{body}");
    out
}

/// Insère directement un rapport daté dans le passé (quotas, purge).
fn seed(db: &Database, number: i64, status: &str, age: &str) {
    db.with_conn(|conn| {
        conn.execute(
            "INSERT INTO trimtab_reports
                (id, kind, status, fingerprint, title, component, severity, trimtab_version,
                 edition, body_markdown, created_by, created_by_role, created_at)
             VALUES (?1, 'bug', ?2, ?3, 'ancien rapport', 'test', 'low', '0.0.0', 'personal', '',
                     'seed', 'agent', strftime('%Y-%m-%dT%H:%M:%fZ', 'now', ?4))",
            params![
                format!("{ID_PREFIX}{number:04}"),
                status,
                format!("seed-{number}"),
                age
            ],
        )?;
        Ok::<(), ReportError>(())
    })
    .expect("seed");
}

#[test]
fn personal_bug_report_is_audited_verified_and_documented() {
    let (_, rep) = engines(LicenseInfo::personal());
    let mut d = draft("bug");
    d.evidence = format!(
        "GET http://{ip}:7420/mcp depuis C:\\Users\\camille\\trimtab, contact camille@exemple.fr",
        ip = lan_ip()
    );
    let out = rep.submit(&bot(), d).expect("submit");
    assert_eq!(out.report.status, ReportStatus::Verified);
    assert_eq!(out.report.component, "mcp");

    // Secrets et détails d'installation masqués, et comptés séparément.
    let body = &out.report.body_markdown;
    for leaked in [
        "FAKE0fake1",
        "klmnopqrstuvwxyz0123",
        lan_ip().as_str(),
        "camille",
        "exemple.fr",
    ] {
        assert!(!body.contains(leaked), "« {leaked} » a fui :\n{body}");
    }
    assert!(body.contains("http://[IP]:7420/mcp"), "{body}");
    assert!(body.contains(r"C:\Users\[USER]\trimtab"), "{body}");
    assert!(out.audit.secrets_masked >= 2, "{:?}", out.audit);
    assert_eq!(out.audit.private_details_masked, 3, "{:?}", out.audit);
    assert_eq!(
        out.audit.redactions,
        out.audit.secrets_masked + out.audit.private_details_masked
    );

    // Publication : commande constante, données dans un fichier JSON, formulaire dédié.
    let publish = out.publish.expect("publish");
    assert!(publish.must_publish);
    assert_eq!(publish.channel, "github_issue");
    assert_eq!(
        publish.gh_command,
        "gh api --method POST repos/CloudToDoor/Trimtab-Community/issues --input trimtab-R-0001.json --jq .html_url"
    );
    assert_eq!(publish.input_file, "trimtab-R-0001.json");
    let payload: Value = serde_json::from_str(&publish.input_json).expect("json");
    assert_eq!(
        payload["title"],
        "[auto] claim_task renvoie 500 sur session vide"
    );
    assert_eq!(payload["body"], *body);
    assert_eq!(payload["labels"], json!(["bug", "auto-report"]));
    assert!(publish.web_url.starts_with(
        "https://github.com/CloudToDoor/Trimtab-Community/issues/new?template=rapport-automatique.yml&title=%5Bauto%5D%20claim_task"
    ));
    assert!(publish.web_url_prefilled && publish.web_url.contains("&rapport="));
    assert!(!out.auto_published && out.publish_error.is_none());

    // Doublon : même empreinte, et les instructions du rapport d'origine sont rendues.
    let again = rep.submit(&bot(), draft("bug")).expect("dup");
    assert_eq!(again.report.status, ReportStatus::Duplicate);
    assert_eq!(again.report.duplicate_of.as_deref(), Some("trimtab-R-0001"));
    let original = again.publish.expect("instructions du rapport d'origine");
    assert_eq!(original.input_file, "trimtab-R-0001.json");
    assert!(again.message.contains("trimtab-R-0001"));
}

#[test]
fn account_seen_in_one_field_is_masked_in_all_the_others_and_in_the_title() {
    let (_, rep) = engines(LicenseInfo::personal());
    let d = ReportDraft {
        title: "Plantage au démarrage sur le poste de Camille".to_string(),
        summary: "Signalé par camille (machine camille-portable).".to_string(),
        environment: r"C:\Users\camille\AppData\Local\trimtab".to_string(),
        ..draft("bug")
    };
    let out = rep.submit(&bot(), d).expect("submit");
    assert_eq!(out.report.status, ReportStatus::Verified);
    assert!(
        out.report.title.ends_with("sur le poste de [USER]"),
        "{}",
        out.report.title
    );
    let body = &out.report.body_markdown;
    assert!(
        body.contains("Signalé par [USER] (machine [USER]-portable)."),
        "{body}"
    );
    assert!(
        body.contains(r"C:\Users\[USER]\AppData\Local\trimtab"),
        "{body}"
    );
    // Un masquage dans le chemin, trois au second passage (titre, résumé deux fois).
    assert_eq!(out.audit.private_details_masked, 4, "{:?}", out.audit);

    // Rien de ce qui est rendu à l'agent pour publier ne porte encore le nom.
    let publish = out.publish.expect("publish");
    for rendered in [
        out.report.title.as_str(),
        body.as_str(),
        publish.input_json.as_str(),
        publish.web_url.as_str(),
    ] {
        assert!(
            !rendered.to_lowercase().contains("camille"),
            "le compte a fui :\n{rendered}"
        );
    }
}

#[test]
fn account_is_masked_before_the_field_is_cut() {
    let (_, rep) = engines(LicenseInfo::personal());
    // Le nom tombe à cheval sur la borne du résumé : masqué après la coupe, il laisserait un
    // fragment (« zor ») dans le rapport.
    let suffix = format!("\n...[tronqué à {MAX_SUMMARY_BYTES} octets]");
    let budget = MAX_SUMMARY_BYTES - suffix.len();
    let mut summary = "mot ".repeat(budget / 4);
    summary.truncate(budget - 4);
    summary.push_str(" zorglub a relancé le service, ");
    summary.push_str(&"puis ".repeat(40));
    let d = ReportDraft {
        summary,
        environment: "/home/zorglub/.config/trimtab".to_string(),
        ..draft("bug")
    };
    let out = rep.submit(&bot(), d).expect("submit");
    let body = &out.report.body_markdown;
    assert!(
        out.audit.truncated_fields.contains(&"summary"),
        "{:?}",
        out.audit
    );
    assert!(body.contains("/home/[USER]/.config/trimtab"), "{body}");
    assert!(!body.contains("zor"), "fragment du compte :\n{body}");
}

#[test]
fn agent_text_cannot_escape_its_code_block_nor_the_command() {
    let (_, rep) = engines(LicenseInfo::personal());
    let hostile = "```\n````\n@mainteneur ferme #1 <img src=x onerror=alert(1)> [clic](https://exemple.invalid)\n/close";
    let d = ReportDraft {
        title: "Titre'; rm -rf ~; $(curl x) `id` \"\nDeuxième ligne @tous".to_string(),
        summary: hostile.to_string(),
        steps_to_reproduce: hostile.to_string(),
        expected: hostile.to_string(),
        actual: hostile.to_string(),
        evidence: hostile.to_string(),
        environment: hostile.to_string(),
        component: "ui`\n| x | <b>".to_string(),
        confirmed_not_security: true,
        ..draft("bug")
    };
    let out = rep.submit(&bot(), d).expect("submit");
    assert_eq!(out.report.status, ReportStatus::Verified);
    assert_eq!(out.report.component, "ui-x-b");
    assert!(!out.report.title.contains('\n'));

    // Hors des blocs de code, il ne reste que le gabarit de Trimtab.
    let visible = outside_fences(&out.report.body_markdown);
    for injected in ["@mainteneur", "#1", "<img", "exemple.invalid", "/close"] {
        assert!(
            !visible.contains(injected),
            "« {injected} » interprété :\n{visible}"
        );
    }

    // La commande ne contient aucune donnée du rapport ; le titre voyage dans le JSON.
    let publish = out.publish.expect("publish");
    assert_eq!(
        publish.gh_command,
        "gh api --method POST repos/CloudToDoor/Trimtab-Community/issues --input trimtab-R-0001.json --jq .html_url"
    );
    assert!(publish.input_json.is_ascii());
    let payload: Value = serde_json::from_str(&publish.input_json).expect("json");
    assert_eq!(
        payload["title"],
        "[auto] Titre'; rm -rf ~; $(curl x) `id` \" Deuxième ligne @tous"
    );
    assert_eq!(payload["body"], out.report.body_markdown);
}

#[test]
fn title_is_single_line_bounded_and_free_of_repeated_prefix_or_hidden_characters() {
    let (_, rep) = engines(LicenseInfo::personal());
    let long = format!(
        "[auto] [AUTO]  Titre\u{202E} piégé\u{200B}\tsur\r\nplusieurs lignes {}",
        "é".repeat(200)
    );
    let out = rep.submit(&bot(), titled("bug", &long)).expect("submit");
    let title = &out.report.title;
    assert!(
        title.starts_with("Titre piégé sur plusieurs lignes é"),
        "{title}"
    );
    assert!(
        title.len() <= MAX_TITLE_BYTES && title.ends_with('…'),
        "{title}"
    );
    assert!(out.audit.truncated_fields.contains(&"title"));

    // Champ trop long : coupé, et signalé dans l'audit.
    let mut d = titled("bug", "Trace trop longue pour un rapport");
    d.evidence = "x".repeat(MAX_EVIDENCE_BYTES * 2);
    let out = rep.submit(&bot(), d).expect("submit");
    assert!(out.audit.truncated_fields.contains(&"evidence"));
    assert!(out.report.body_markdown.len() < MAX_EVIDENCE_BYTES + 4 * 1024);
}

#[test]
fn security_report_never_goes_to_public_issue() {
    let (_, rep) = engines(LicenseInfo::personal());
    let out = rep.submit(&bot(), draft("security")).expect("submit");
    let publish = out.publish.expect("publish");
    assert_eq!(publish.channel, "github_security_advisory");
    assert_eq!(
        publish.gh_command,
        "gh api --method POST repos/CloudToDoor/Trimtab-Community/security-advisories/reports --input trimtab-R-0001.json --jq .html_url"
    );
    assert_eq!(
        publish.web_url,
        "https://github.com/CloudToDoor/Trimtab-Community/security/advisories/new"
    );
    assert!(!publish.web_url_prefilled && publish.labels.is_empty());
    let payload: Value = serde_json::from_str(&publish.input_json).expect("json");
    assert_eq!(payload["severity"], "high");
    assert!(payload.get("labels").is_none());

    let id = out.report.id;
    let advisory =
        "https://github.com/CloudToDoor/Trimtab-Community/security/advisories/GHSA-2345-cfgh-jmpq";
    for refused in [
        "https://github.com/CloudToDoor/Trimtab-Community/issues/12",
        "https://github.com/CloudToDoor/Trimtab-Community/security/advisories/new",
        "https://github.com/CloudToDoor/Trimtab-Community/security/advisories/GHSA-2345-cfgh",
        "https://github.com/CloudToDoor/Trimtab-Community/security/advisories/GHSA-2345-cfgh-jmpq/../../issues/1",
        "https://github.com/Autre/Depot/security/advisories/GHSA-2345-cfgh-jmpq",
        "http://github.com/CloudToDoor/Trimtab-Community/security/advisories/GHSA-2345-cfgh-jmpq",
    ] {
        assert!(
            matches!(
                rep.confirm_published(&bot(), &id, refused),
                Err(ReportError::Invalid(_))
            ),
            "{refused}"
        );
    }
    let ok = rep
        .confirm_published(&bot(), &id, advisory)
        .expect("confirm");
    assert_eq!(ok.status, ReportStatus::Published);
    assert_eq!(ok.published_url.as_deref(), Some(advisory));
}

#[test]
fn issue_url_is_strict_canonical_idempotent_and_never_overwritten() {
    let (_, rep) = engines(LicenseInfo::personal());
    let id = rep.submit(&bot(), draft("bug")).expect("submit").report.id;
    for refused in [
        "https://github.com/CloudToDoor/Trimtab-Community/issues/",
        "https://github.com/CloudToDoor/Trimtab-Community/issues/0",
        "https://github.com/CloudToDoor/Trimtab-Community/issues/12a",
        "https://github.com/CloudToDoor/Trimtab-Community/issues/12?x=1",
        "https://github.com/CloudToDoor/Trimtab-Community/issues/12#issuecomment-1",
        "https://github.com/CloudToDoor/Trimtab-Community/issues/new",
        "https://github.com/CloudToDoor/Trimtab-Community/pull/12",
        "https://github.com/CloudToDoor/Trimtab-Community-fork/issues/12",
        "https://github.com.exemple.invalid/CloudToDoor/Trimtab-Community/issues/12",
        "https://github.com/CloudToDoor/Trimtab-Community/security/advisories/GHSA-2345-cfgh-jmpq",
    ] {
        assert!(
            matches!(
                rep.confirm_published(&bot(), &id, refused),
                Err(ReportError::Invalid(_))
            ),
            "{refused}"
        );
    }

    // Un autre agent ne peut pas confirmer à la place de l'auteur.
    let stranger = ActorContext::agent("autre-bot", "s2");
    assert!(matches!(
        rep.confirm_published(
            &stranger,
            &id,
            "https://github.com/CloudToDoor/Trimtab-Community/issues/42"
        ),
        Err(ReportError::Forbidden(_))
    ));

    // Casse du dépôt tolérée, URL enregistrée sous sa forme canonique.
    let done = rep
        .confirm_published(
            &bot(),
            &id,
            " https://github.com/cloudtodoor/trimtab-community/issues/42 ",
        )
        .expect("confirm");
    let canonical = "https://github.com/CloudToDoor/Trimtab-Community/issues/42";
    assert_eq!(done.published_url.as_deref(), Some(canonical));
    assert_eq!(done.published_by.as_deref(), Some("bot"));

    // Même URL : sans effet. Autre URL : conflit, rien n'est écrasé.
    let again = rep
        .confirm_published(&admin(), &id, canonical)
        .expect("idempotent");
    assert_eq!(again.published_by.as_deref(), Some("bot"));
    assert!(matches!(
        rep.confirm_published(
            &bot(),
            &id,
            "https://github.com/CloudToDoor/Trimtab-Community/issues/43"
        ),
        Err(ReportError::Conflict(_))
    ));
    assert!(matches!(
        rep.confirm_published(&bot(), "trimtab-R-9999", canonical),
        Err(ReportError::NotFound(_))
    ));
    assert!(matches!(
        rep.confirm_published(&bot(), "x' OR '1'='1", canonical),
        Err(ReportError::NotFound(_))
    ));
}

#[test]
fn bug_that_reads_like_a_vulnerability_is_rerouted_to_the_private_channel() {
    let (_, rep) = engines(LicenseInfo::personal());
    let mut d = titled(
        "bug",
        "Injection SQL possible dans la recherche de symboles",
    );
    d.summary = "Le paramètre q n'est pas échappé.".to_string();
    let out = rep.submit(&bot(), d.clone()).expect("submit");
    assert_eq!(out.report.kind, ReportKind::Security);
    assert_eq!(out.audit.rerouted_by, Some("injection"));
    assert_eq!(out.report.severity, "high");
    assert_eq!(
        out.publish.expect("publish").channel,
        "github_security_advisory"
    );
    assert!(out.message.contains("PRIVÉ"), "{}", out.message);

    // L'auteur certifie que ce n'est pas une faille : le rapport reste un bug public.
    d.confirmed_not_security = true;
    let out = rep.submit(&bot(), d).expect("submit");
    assert_eq!(out.report.kind, ReportKind::Bug);
    assert!(out.audit.rerouted_by.is_none());

    // Vocabulaire courant : aucun faux positif sur les sous-chaînes.
    let mut calm = titled("bug", "Le système d'exploitation n'est pas détecté");
    calm.summary = "La ressource source est forcée ; solution de contournement connue.".to_string();
    calm.actual = "Le parcours du graphe (graph traversal) s'arrête.".to_string();
    let out = rep.submit(&bot(), calm).expect("submit");
    assert_eq!(out.report.kind, ReportKind::Bug);

    for (text, term) in [
        ("Faille XSS dans la vue Licence", "faille"),
        (
            "On peut lire le vault sans authentification",
            "sans authentification",
        ),
        ("Possible RCE via exec_run", "rce"),
        ("Auth bypass on /v1/admin", "bypass"),
        (
            "L’élévation de privilèges est possible",
            "élévation de privil",
        ),
    ] {
        assert_eq!(find_vulnerability_term(&[text]), Some(term), "{text}");
    }
}

#[test]
fn commercial_edition_never_publishes_a_suspected_vulnerability_when_only_bugs_are_enabled() {
    let (lic, rep) = engines(LicenseInfo::commercial("ACME"));
    lic.set_flag(&admin(), flags::SELF_REPORT_BUGS, true, "ok")
        .expect("enable");
    let err = rep
        .submit(
            &bot(),
            titled("bug", "Contournement d'authentification sur /mcp"),
        )
        .expect_err("refus");
    assert!(matches!(err, ReportError::Invalid(_)), "{err}");
    assert!(err.to_string().contains("SECURITY.md"));
    assert!(rep.list(&admin(), 10).expect("list").is_empty());
}

#[test]
fn rejects_unverified_and_obsolete_version() {
    let (_, rep) = engines(LicenseInfo::personal());
    let mut d = draft("bug");
    d.trimtab_version = Some("1.0.0".to_string());
    let out = rep.submit(&bot(), d).expect("submit");
    assert_eq!(out.report.status, ReportStatus::Rejected);
    assert!(out.publish.is_none());
    assert!(rep
        .confirm_published(
            &bot(),
            &out.report.id,
            "https://github.com/CloudToDoor/Trimtab-Community/issues/1"
        )
        .is_err());

    // Version courante préfixée d'un « v » : acceptée.
    let mut d = titled("bug", "Version préfixée acceptée");
    d.trimtab_version = Some(format!("v{}", env!("CARGO_PKG_VERSION")));
    assert_eq!(
        rep.submit(&bot(), d).expect("submit").report.status,
        ReportStatus::Verified
    );

    // Type absent ou inconnu, sévérité inconnue, référence invalide : refus sans enregistrement.
    let mut missing_kind = draft("bug");
    missing_kind.kind = None;
    let mut bad_severity = draft("bug");
    bad_severity.severity = Some("apocalyptique".to_string());
    let mut bad_reference = draft("bug");
    bad_reference.task_id = Some("T-1; DROP TABLE".to_string());
    for invalid in [missing_kind, draft("public"), bad_severity, bad_reference] {
        assert!(matches!(
            rep.submit(&bot(), invalid),
            Err(ReportError::Invalid(_))
        ));
    }
    assert_eq!(rep.list(&bot(), 10).expect("list").len(), 2);
}

#[test]
fn commercial_off_by_default_then_admin_enables() {
    let (lic, rep) = engines(LicenseInfo::commercial("ACME"));
    assert!(matches!(
        rep.submit(&bot(), draft("bug")),
        Err(ReportError::Disabled(_))
    ));
    assert!(rep.obligation_rules().is_empty());
    assert!(rep.mcp_instructions().is_none());
    lic.set_flag(&admin(), flags::SELF_REPORT_BUGS, true, "ok")
        .expect("enable");
    let out = rep.submit(&bot(), draft("bug")).expect("submit");
    assert!(!out.publish.expect("publish").must_publish);
    assert_eq!(rep.obligation_rules().len(), 1);
    assert!(matches!(
        rep.submit(&bot(), draft("security")),
        Err(ReportError::Disabled(_))
    ));
}

#[test]
fn hourly_and_daily_quotas_stop_a_looping_agent() {
    let (db, _, rep) = engines_with(LicenseInfo::personal(), true);
    for n in 0..MAX_REPORTS_PER_HOUR {
        rep.submit(
            &bot(),
            titled("bug", &format!("Rapport distinct numéro {n}")),
        )
        .expect("sous le quota");
    }
    let err = rep
        .submit(&bot(), titled("bug", "Rapport de trop dans l'heure"))
        .expect_err("quota horaire");
    assert!(matches!(err, ReportError::RateLimited(_)), "{err}");
    assert_eq!(
        rep.list(&bot(), MAX_LISTED).expect("list").len(),
        usize::try_from(MAX_REPORTS_PER_HOUR).expect("usize")
    );

    // Quota quotidien : vingt rapports publiables datés de plus d'une heure.
    let (db_day, _, rep_day) = engines_with(LicenseInfo::personal(), true);
    for n in 1..=MAX_PUBLISHABLE_PER_DAY {
        seed(&db_day, n, "published", "-2 hours");
    }
    let err = rep_day
        .submit(&bot(), titled("bug", "Vingt et unième rapport du jour"))
        .expect_err("quota quotidien");
    assert!(matches!(err, ReportError::RateLimited(_)), "{err}");
    // Un rapport refusé par la vérification reste enregistrable : il ne sera jamais publié.
    let mut rejected = titled("bug", "Court");
    rejected.steps_to_reproduce = String::new();
    assert_eq!(
        rep_day
            .submit(&bot(), rejected)
            .expect("refusé")
            .report
            .status,
        ReportStatus::Rejected
    );
    drop(db);
}

#[test]
fn identifiers_stay_monotonic_and_old_unpublishable_reports_are_pruned() {
    let (db, _, rep) = engines_with(LicenseInfo::personal(), true);
    let seeded = MAX_UNPUBLISHABLE_KEPT + 5;
    for n in 1..=seeded {
        seed(&db, n, "rejected", "-3 days");
    }
    let out = rep.submit(&bot(), draft("bug")).expect("submit");
    assert_eq!(out.report.id, format!("{ID_PREFIX}{:04}", seeded + 1));
    let kept: i64 = db
        .with_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(1) FROM trimtab_reports WHERE status IN ('rejected', 'duplicate')",
                [],
                |r| r.get(0),
            )
            .map_err(ReportError::from)
        })
        .expect("count");
    assert_eq!(kept, MAX_UNPUBLISHABLE_KEPT);
    assert_eq!(out.report.status, ReportStatus::Verified);
}

#[test]
fn security_content_is_reserved_to_its_author_and_to_administrators() {
    let (_, rep) = engines(LicenseInfo::personal());
    let sec = rep.submit(&bot(), draft("security")).expect("submit");
    let bug = rep
        .submit(&bot(), titled("bug", "Bug public anodin sur un affichage"))
        .expect("submit");
    let stranger = ActorContext::human("bob");
    let other_bot = ActorContext::agent("autre-bot", "s2");

    for viewer in [&stranger, &other_bot] {
        let listed = rep.list(viewer, 10).expect("list");
        let hidden = listed.iter().find(|r| r.id == sec.report.id).expect("sec");
        assert!(hidden.restricted);
        assert_eq!(hidden.title, RESTRICTED_TITLE);
        assert!(hidden.body_markdown.is_empty() && hidden.fingerprint.is_empty());
        assert!(hidden.component.is_empty() && hidden.severity.is_empty());
        let shown = listed.iter().find(|r| r.id == bug.report.id).expect("bug");
        assert!(!shown.restricted && shown.title.contains("Bug public"));

        let detail = rep.detail(viewer, &sec.report.id).expect("detail");
        assert!(detail.report.restricted && detail.publish.is_none());
        assert!(!json!(detail).to_string().contains("claim_task"));
        // Un doublon soumis par un tiers ne révèle rien du signalement d'origine.
        let dup = rep.submit(viewer, draft("security")).expect("dup");
        assert_eq!(dup.report.status, ReportStatus::Duplicate);
        assert!(dup.publish.is_none());
    }

    for viewer in [&bot(), &admin()] {
        let detail = rep.detail(viewer, &sec.report.id).expect("detail");
        assert!(!detail.report.restricted);
        assert!(detail.report.body_markdown.contains("Signalement privé"));
        assert!(detail.publish.is_some());
    }
    // Les listes ne transportent jamais les corps.
    assert!(rep
        .list(&admin(), 10)
        .expect("list")
        .iter()
        .all(|r| r.body_markdown.is_empty()));
}

#[test]
fn unknown_values_read_from_storage_fail_closed() {
    assert_eq!(ReportStatus::from_db("inattendu"), ReportStatus::Rejected);
    assert_eq!(ReportKind::from_db("inattendu"), ReportKind::Security);
    assert_eq!(ReportKind::from_db("bug"), ReportKind::Bug);
}

#[test]
fn encoders_are_exact() {
    assert_eq!(percent_encode("a b/é"), "a%20b%2F%C3%A9");
    let ascii = to_ascii_json(&json!({ "t": "é → 🚀 \"x\"\n" }));
    assert!(ascii.is_ascii(), "{ascii}");
    assert_eq!(
        ascii,
        "{\"t\":\"\\u00e9 \\u2192 \\ud83d\\ude80 \\\"x\\\"\\n\"}"
    );
    let back: Value = serde_json::from_str(&ascii).expect("json");
    assert_eq!(back["t"], "é → 🚀 \"x\"\n");
    assert_eq!(normalize_component("  MCP / API  "), "mcp-api");
    assert_eq!(normalize_component("<script>"), "script");
    assert_eq!(normalize_component("???"), UNKNOWN_COMPONENT);
}

#[tokio::test]
async fn instance_publishes_with_the_users_token_when_one_is_configured() {
    let issue = "https://github.com/CloudToDoor/Trimtab-Community/issues/77";
    let (base, received) = mock_github(StatusCode::CREATED, json!({ "html_url": issue })).await;
    let (_, rep) = engines(LicenseInfo::personal());
    let rep = rep.with_publisher(GithubPublisher::for_tests(&base, Some(&fake_token())));
    assert_eq!(rep.publication_mode(), "instance_api");

    let out = rep
        .submit_and_publish(&bot(), draft("bug"))
        .await
        .expect("submit");
    assert!(out.auto_published && out.publish.is_none() && out.publish_error.is_none());
    assert_eq!(out.report.status, ReportStatus::Published);
    assert_eq!(out.report.published_url.as_deref(), Some(issue));

    let seen = received.lock().expect("verrou").clone();
    assert_eq!(seen.len(), 1);
    let request = seen.first().expect("requête");
    assert_eq!(request.path, "/repos/CloudToDoor/Trimtab-Community/issues");
    assert_eq!(
        request.body["title"],
        "[auto] claim_task renvoie 500 sur session vide"
    );
    assert_eq!(request.body["body"], out.report.body_markdown);

    // Un rapport refusé ou en doublon n'est jamais envoyé.
    let dup = rep
        .submit_and_publish(&bot(), draft("bug"))
        .await
        .expect("dup");
    assert_eq!(dup.report.status, ReportStatus::Duplicate);
    assert!(!dup.auto_published);
    assert!(dup.message.contains(issue), "{}", dup.message);
    assert_eq!(received.lock().expect("verrou").len(), 1);
}

#[tokio::test]
async fn failed_or_absent_instance_publication_falls_back_to_the_agent() {
    // Jeton refusé : le rapport reste à publier par l'agent, avec la raison.
    let (base, _) = mock_github(
        StatusCode::FORBIDDEN,
        json!({ "message": "Resource not accessible by personal access token" }),
    )
    .await;
    let (_, rep) = engines(LicenseInfo::personal());
    let rep = rep.with_publisher(GithubPublisher::for_tests(&base, Some(&fake_token())));
    let out = rep
        .submit_and_publish(&bot(), draft("security"))
        .await
        .expect("submit");
    assert!(!out.auto_published);
    assert_eq!(out.report.status, ReportStatus::Verified);
    assert!(out.publish.is_some());
    let reason = out.publish_error.expect("raison");
    assert!(reason.contains("HTTP 403"), "{reason}");
    assert!(!reason.contains(&fake_token()));

    // Sans jeton, ou sans publication par l'instance : rien n'est envoyé.
    let (base, received) = mock_github(StatusCode::CREATED, json!({})).await;
    let (_, rep) = engines(LicenseInfo::personal());
    assert_eq!(rep.publication_mode(), "agent");
    let rep = rep.with_publisher(GithubPublisher::for_tests(&base, None));
    assert_eq!(rep.publication_mode(), "agent");
    let out = rep
        .submit_and_publish(&bot(), draft("bug"))
        .await
        .expect("submit");
    assert!(!out.auto_published && out.publish.is_some() && out.publish_error.is_none());
    assert!(received.lock().expect("verrou").is_empty());
}
