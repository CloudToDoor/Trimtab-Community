//! Lot 17 (v1.8.1) : édition de licence, feature flags, onboarding et rapports automatiques.
//!
//! - Édition personnelle : rapport obligatoire et verrouillé (409), onboarding humain uniquement,
//!   obligations annoncées au handshake MCP et dans le paquet JIT, rapport audité, vérifié et
//!   documenté, faille refusée sur une URL d'issue publique, contenu d'une faille réservé.
//! - Édition commerciale : rapport coupé par défaut (403), activable par un administrateur.
//! - Modules sous licence : 402 sur l'API et refus sur le MCP sans le droit correspondant.
//! - OIDC : qui peut accepter les conditions, modifier un flag, lire une faille, la confirmer.
//! - Sauvegarde JSON : l'état d'instance est exporté et restauré, pour les administrateurs.
//! - Interface : en-têtes de défense en profondeur, focus et dégradés lisibles, zéro CDN.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::tempdir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use trimtab::api::{router, AppState};
use trimtab::config::AppConfig;
use trimtab::licensing::LicenseInfo;
use trimtab::pack::PackRegistry;
use trimtab::security::OidcConfig;
use trimtab::storage::backup::BackupSnapshot;
use trimtab::storage::Database;

const ISSUE_42: &str = "https://github.com/CloudToDoor/Trimtab-Community/issues/42";
const ADVISORY: &str =
    "https://github.com/CloudToDoor/Trimtab-Community/security/advisories/GHSA-2345-cfgh-jmpq";
const ROLES_CLAIM: &str = "urn:zitadel:iam:org:project:roles";

/// Identité présentée par une requête de test.
#[derive(Clone, Copy)]
enum Caller<'a> {
    /// Mode local : rôle et acteur déclarés par en-têtes.
    Local {
        actor: &'a str,
        role: &'a str,
    },
    /// Mode OIDC : jeton porteur signé par le fournisseur d'identité de test.
    Bearer(&'a str),
    Anonymous,
}

const HUMAN: Caller<'static> = Caller::Local {
    actor: "test-human",
    role: "human",
};
const AGENT: Caller<'static> = Caller::Local {
    actor: "test-agent",
    role: "agent",
};
const OTHER_AGENT: Caller<'static> = Caller::Local {
    actor: "autre-agent",
    role: "agent",
};

fn build_state_with(root: &Path, license: LicenseInfo, oidc: OidcConfig) -> AppState {
    let packs_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("packs");
    let db_path = root.join("trimtab.db");
    let packs = Arc::new(PackRegistry::load_from_path(&packs_root).expect("packs"));
    let db = Database::open(&db_path).expect("db");
    db.sync_projects(&packs).expect("sync");
    let cfg = Arc::new(AppConfig {
        bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        db_path,
        packs_dir: packs_root,
        work_dir: root.join("work"),
        qdrant_url: "http://127.0.0.1:1".to_string(),
        llm_mode: "off".to_string(),
        oidc,
    });
    AppState::new(cfg, db, packs)
        .expect("state")
        .with_license(license)
}

fn build_state(root: &Path, license: LicenseInfo) -> AppState {
    build_state_with(root, license, OidcConfig::default())
}

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    caller: Caller<'_>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    builder = match caller {
        Caller::Local { actor, role } => builder
            .header("x-trimtab-actor", actor)
            .header("x-trimtab-role", role)
            .header("x-trimtab-session", "lot17"),
        Caller::Bearer(token) => builder.header("authorization", format!("Bearer {token}")),
        Caller::Anonymous => builder,
    };
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .expect("req"),
        None => builder.body(Body::empty()).expect("req"),
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, parsed)
}

async fn mcp_as(app: &Router, caller: Caller<'_>, method: &str, params: Value) -> Value {
    let (st, resp) = send(
        app,
        Method::POST,
        "/mcp",
        caller,
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    resp
}

async fn mcp(app: &Router, method: &str, params: Value) -> Value {
    mcp_as(app, AGENT, method, params).await
}

async fn tool(app: &Router, caller: Caller<'_>, name: &str, arguments: Value) -> (bool, Value) {
    let resp = mcp_as(
        app,
        caller,
        "tools/call",
        json!({ "name": name, "arguments": arguments }),
    )
    .await;
    tool_payload(&resp)
}

fn tool_payload(resp: &Value) -> (bool, Value) {
    let is_err = resp["result"]["isError"].as_bool().unwrap_or(true);
    let text = resp["result"]["content"][0]["text"].as_str().unwrap_or("");
    let payload = serde_json::from_str(text).unwrap_or_else(|_| json!({ "error": text }));
    (is_err, payload)
}

fn report_args(kind: &str) -> Value {
    // Jetons factices assemblés à l'exécution : aucun motif de secret littéral dans le dépôt.
    let jwt = ["ey", "JhbGciOiJSUzI1NiJ9.ey", "JzdWIiOiJ4In0.c2lnbmF0dXJl"].concat();
    let bao = ["hvs", ".FAKEfakeFAKEfakeFAKEfake"].concat();
    let lan = [10u8, 20, 30, 40].map(|o| o.to_string()).join(".");
    json!({
        "kind": kind,
        "title": "claim_task renvoie 500 avec une session vide",
        "component": "mcp",
        "steps_to_reproduce": "1. claim_task avec session_id vide\n2. lire la réponse",
        "actual": format!("HTTP 500 ; Authorization: Bearer {jwt}"),
        "evidence": format!("OPENBAO_TOKEN={bao}\nGET http://{lan}:7420/mcp depuis /home/camille/trimtab")
    })
}

fn titled_report(title: &str) -> Value {
    let mut args = report_args("bug");
    args["title"] = json!(title);
    args
}

#[tokio::test]
async fn personal_edition_makes_self_report_mandatory_and_auditable() {
    let dir = tempdir().expect("tmp");
    let app = router(build_state(dir.path(), LicenseInfo::personal()));

    // Licence : édition personnelle, flags verrouillés, onboarding à faire.
    let (st, ov) = send(&app, Method::GET, "/v1/system/licence", HUMAN, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov["edition"], "personal");
    assert_eq!(ov["license_status"], "active");
    assert_eq!(ov["auth_mode"], "local");
    assert_eq!(ov["onboarding"]["completed"], false);
    let bug_flag = ov["flags"]
        .as_array()
        .expect("flags")
        .iter()
        .find(|f| f["key"] == "self_report.bugs")
        .expect("flag")
        .clone();
    assert_eq!(bug_flag["enabled"], true);
    assert_eq!(bug_flag["locked"], true);

    // Impossible de couper le rapport en édition personnelle, même pour un humain administrateur.
    for flag in ["self_report.bugs", "self_report.security"] {
        let (st, refused) = send(
            &app,
            Method::PUT,
            &format!("/v1/system/flags/{flag}"),
            HUMAN,
            Some(json!({ "enabled": false })),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["error"], "flag_locked");
    }

    // Onboarding : refusé à un agent, accepté par un humain, jamais réécrit ensuite.
    let body = json!({ "terms_version": ov["onboarding"]["terms_version"] });
    let (st, _) = send(
        &app,
        Method::POST,
        "/v1/system/onboarding/accept",
        AGENT,
        Some(body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = send(
        &app,
        Method::POST,
        "/v1/system/onboarding/accept",
        HUMAN,
        Some(json!({ "terms_version": "0.0.1" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, onb) = send(
        &app,
        Method::POST,
        "/v1/system/onboarding/accept",
        HUMAN,
        Some(body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(onb["completed"], true);
    assert_eq!(onb["accepted_by"], "test-human");
    let other_human = Caller::Local {
        actor: "autre-humain",
        role: "human",
    };
    let (st, replay) = send(
        &app,
        Method::POST,
        "/v1/system/onboarding/accept",
        other_human,
        Some(body),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(replay, onb, "la première acceptation fait foi");

    // MCP : obligations au handshake, outils exposés, règles JIT injectées. Aucun outil MCP ne
    // permet d'accepter les conditions ni de modifier un flag.
    let init = mcp(&app, "initialize", json!({})).await;
    let instructions = init["result"]["instructions"].as_str().unwrap_or("");
    assert!(instructions.contains("report_trimtab_issue"));
    let tools = mcp(&app, "tools/list", json!({})).await;
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(names.len(), 53, "catalogue MCP : {names:?}");
    for expected in [
        "report_trimtab_issue",
        "confirm_trimtab_report",
        "list_trimtab_reports",
        "resolve_trimtab_report",
    ] {
        assert!(names.contains(&expected), "{expected} absent de tools/list");
    }
    assert!(
        !names
            .iter()
            .any(|n| n.contains("onboarding") || n.contains("flag") || n.contains("licen")),
        "un outil MCP touche à la licence : {names:?}"
    );
    let (_, task) = tool(
        &app,
        AGENT,
        "create_task",
        json!({ "project_id": "default", "title": "Essai lot 17" }),
    )
    .await;
    let (is_err, packet) = tool(
        &app,
        AGENT,
        "get_task_context",
        json!({ "project_id": "default", "task_id": task["id"] }),
    )
    .await;
    assert!(!is_err, "{packet}");
    let rule_ids: Vec<&str> = packet["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .filter_map(|r| r["id"].as_str())
        .collect();
    assert!(rule_ids.contains(&"trimtab.self_report.bug"));
    assert!(rule_ids.contains(&"trimtab.self_report.security"));

    // Rapport de bug : secrets et détails d'installation masqués, vérifié, publication obligatoire.
    let (is_err, out) = tool(&app, AGENT, "report_trimtab_issue", report_args("bug")).await;
    assert!(!is_err, "{out}");
    assert_eq!(out["report"]["status"], "verified");
    assert_eq!(out["auto_published"], false);
    assert_eq!(out["publish"]["must_publish"], true);
    assert_eq!(
        out["publish"]["gh_command"],
        "gh api --method POST repos/CloudToDoor/Trimtab-Community/issues --input trimtab-R-0001.json --jq .html_url"
    );
    let body_md = out["report"]["body_markdown"].as_str().expect("body");
    for leaked in ["FAKEfakeFAKE", "JhbGciOiJSUzI1NiJ9", "20.30.40", "camille"] {
        assert!(!body_md.contains(leaked), "« {leaked} » non masqué");
    }
    assert!(body_md.contains("http://[IP]:7420/mcp") && body_md.contains("/home/[USER]/trimtab"));
    let input: Value =
        serde_json::from_str(out["publish"]["input_json"].as_str().expect("input_json"))
            .expect("JSON de publication");
    assert_eq!(input["body"], body_md);
    assert_eq!(
        input["title"],
        "[auto] claim_task renvoie 500 avec une session vide"
    );
    let bug_id = out["report"]["id"].as_str().expect("id").to_string();

    // Détail : instructions tant que le rapport reste à publier.
    let detail_uri = format!("/v1/system/reports/{bug_id}");
    let (st, detail) = send(&app, Method::GET, &detail_uri, AGENT, None).await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["publish"]["input_file"], "trimtab-R-0001.json");
    let (is_err, via_mcp) = tool(
        &app,
        AGENT,
        "list_trimtab_reports",
        json!({ "report_id": bug_id }),
    )
    .await;
    assert!(!is_err && via_mcp["body_markdown"] == detail["body_markdown"]);

    // Confirmation : URL stricte, réservée à l'auteur ou à un administrateur, jamais écrasée.
    let published_uri = format!("/v1/system/reports/{bug_id}/published");
    for (caller, url, expected, code) in [
        (
            AGENT,
            "https://exemple.invalid/issues/1",
            StatusCode::BAD_REQUEST,
            "invalid_report",
        ),
        (
            AGENT,
            "https://github.com/CloudToDoor/Trimtab-Community/issues/42/../../pulls",
            StatusCode::BAD_REQUEST,
            "invalid_report",
        ),
        (OTHER_AGENT, ISSUE_42, StatusCode::FORBIDDEN, "forbidden"),
    ] {
        let (st, refused) = send(
            &app,
            Method::POST,
            &published_uri,
            caller,
            Some(json!({ "url": url })),
        )
        .await;
        assert_eq!(st, expected, "{url} : {refused}");
        assert_eq!(refused["error"], code);
    }
    let (st, published) = send(
        &app,
        Method::POST,
        &published_uri,
        AGENT,
        Some(json!({ "url": ISSUE_42 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{published}");
    assert_eq!(published["status"], "published");
    let (st, again) = send(
        &app,
        Method::POST,
        &published_uri,
        AGENT,
        Some(json!({ "url": ISSUE_42 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{again}");
    let (st, conflict) = send(
        &app,
        Method::POST,
        &published_uri,
        AGENT,
        Some(json!({ "url": "https://github.com/CloudToDoor/Trimtab-Community/issues/43" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(conflict["error"], "report_conflict");
    let (_, detail) = send(&app, Method::GET, &detail_uri, AGENT, None).await;
    assert!(detail["publish"].is_null());
    assert_eq!(detail["published_url"], ISSUE_42);

    // Faille : canal privé uniquement, URL d'issue publique refusée.
    let (st, sec) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(report_args("security")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(sec["publish"]["channel"], "github_security_advisory");
    assert_eq!(
        sec["publish"]["web_url"],
        "https://github.com/CloudToDoor/Trimtab-Community/security/advisories/new"
    );
    let sec_id = sec["report"]["id"].as_str().expect("id");
    let sec_published = format!("/v1/system/reports/{sec_id}/published");
    let (st, refused) = send(
        &app,
        Method::POST,
        &sec_published,
        AGENT,
        Some(json!({ "url": "https://github.com/CloudToDoor/Trimtab-Community/issues/43" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{refused}");

    // Le contenu de la faille n'est lisible ni par un autre agent, ni dans une liste.
    let sec_uri = format!("/v1/system/reports/{sec_id}");
    let (st, hidden) = send(&app, Method::GET, &sec_uri, OTHER_AGENT, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hidden["restricted"], true);
    assert!(hidden.get("body_markdown").is_none() && hidden["publish"].is_null());
    assert!(!hidden.to_string().contains("claim_task"));
    let (st, list) = send(&app, Method::GET, "/v1/system/reports", OTHER_AGENT, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["publication_mode"], "agent");
    let reports = list["reports"].as_array().expect("reports");
    assert_eq!(reports.len(), 2);
    assert!(reports.iter().all(|r| r.get("body_markdown").is_none()));
    assert!(reports
        .iter()
        .any(|r| r["restricted"] == true && r["kind"] == "security"));
    // En mode local, l'humain est administrateur : il lit le signalement et peut le confirmer.
    let (_, full) = send(&app, Method::GET, &sec_uri, HUMAN, None).await;
    assert_eq!(full["restricted"], false);
    assert!(full["body_markdown"]
        .as_str()
        .is_some_and(|b| b.contains("Signalement privé")));
    let (st, done) = send(
        &app,
        Method::POST,
        &sec_published,
        HUMAN,
        Some(json!({ "url": ADVISORY })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done}");
    assert_eq!(done["published_url"], ADVISORY);

    // Identifiants inconnus ou malformés : 404 sans écho de la saisie.
    for id in ["trimtab-R-9999", "..%2F..%2Fetc", "trimtab-R-00x1"] {
        let (st, missing) = send(
            &app,
            Method::GET,
            &format!("/v1/system/reports/{id}"),
            HUMAN,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{id} : {missing}");
        assert_eq!(missing["error"], "report_not_found");
    }

    let (_, health) = send(&app, Method::GET, "/healthz", Caller::Anonymous, None).await;
    assert_eq!(health["licensing"]["edition"], "personal");
    assert_eq!(health["licensing"]["license_status"], "active");
    assert_eq!(health["licensing"]["onboarding_completed"], true);
}

#[tokio::test]
async fn commercial_edition_keeps_self_report_off_until_an_admin_enables_it() {
    let dir = tempdir().expect("tmp");
    let app = router(build_state(dir.path(), LicenseInfo::commercial("ACME")));

    let (st, refused) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(report_args("bug")),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "report_disabled");

    let init = mcp(&app, "initialize", json!({})).await;
    let init_instr = init["result"]["instructions"].as_str().unwrap_or("");
    assert!(
        init_instr.contains("get_task_context"),
        "la boucle protocole Trimtab doit toujours figurer dans initialize.instructions"
    );
    assert!(
        !init_instr.contains("report_trimtab_issue"),
        "en édition commerciale avec self_report désactivé, aucune consigne de rapport auto ne doit apparaître"
    );

    // Un agent ne peut pas activer l'option ; un humain (administrateur en mode local) le peut.
    let (st, _) = send(
        &app,
        Method::PUT,
        "/v1/system/flags/self_report.bugs",
        AGENT,
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, flag) = send(
        &app,
        Method::PUT,
        "/v1/system/flags/self_report.bugs",
        HUMAN,
        Some(json!({ "enabled": true, "reason": "politique qualité" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{flag}");
    assert_eq!(flag["source"], "admin_override");

    let (st, out) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(report_args("bug")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
    assert_eq!(out["publish"]["must_publish"], false);

    // Le signalement des failles reste coupé tant qu'il n'est pas activé séparément : une
    // faille déclarée est refusée, et un bug qui en a tout l'air ne part pas en public.
    let (st, _) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(report_args("security")),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, suspicious) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(titled_report("Contournement d'authentification sur /mcp")),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{suspicious}");
    assert_eq!(suspicious["error"], "invalid_report");

    // Un module cœur n'est pas modifiable par un administrateur ; un flag inconnu est un 404.
    let (st, _) = send(
        &app,
        Method::PUT,
        "/v1/system/flags/module.exec",
        HUMAN,
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = send(
        &app,
        Method::PUT,
        "/v1/system/flags/inconnu",
        HUMAN,
        Some(json!({ "enabled": true })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // L'administrateur peut recouper l'option : le rapport redevient refusé.
    let (st, _) = send(
        &app,
        Method::PUT,
        "/v1/system/flags/self_report.bugs",
        HUMAN,
        Some(json!({ "enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(titled_report("Second rapport après coupure de l'option")),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_looping_agent_is_rate_limited() {
    let dir = tempdir().expect("tmp");
    let app = router(build_state(dir.path(), LicenseInfo::personal()));
    for n in 0..12 {
        let (st, out) = send(
            &app,
            Method::POST,
            "/v1/system/reports",
            AGENT,
            Some(titled_report(&format!("Rapport distinct numéro {n}"))),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{out}");
    }
    let (st, limited) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(titled_report("Rapport de trop dans la même heure")),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{limited}");
    assert_eq!(limited["error"], "rate_limited");
    let (is_err, refused) = tool(
        &app,
        AGENT,
        "report_trimtab_issue",
        titled_report("Rapport de trop par le MCP"),
    )
    .await;
    assert!(is_err, "{refused}");
    let (_, list) = send(
        &app,
        Method::GET,
        "/v1/system/reports?limit=500",
        HUMAN,
        None,
    )
    .await;
    assert_eq!(list["reports"].as_array().map(Vec::len), Some(12));
}

/// Réponse brute d'une route (en-têtes et corps texte), sans identité particulière.
async fn fetch_text(app: &Router, uri: &str) -> (StatusCode, HeaderMap, String) {
    let req = Request::builder()
        .uri(uri)
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
async fn the_interface_is_hardened_and_ships_the_v1_8_1_experience() {
    let dir = tempdir().expect("tempdir");
    let app = router(build_state(dir.path(), LicenseInfo::personal()));

    // Page, ressource, API et route inconnue : chaque réponse interdit l'encadrement par un autre
    // site (détournement de clic sur l'acceptation des conditions) et ne fuit pas en Referer.
    for uri in [
        "/",
        "/assets/experience.js",
        "/healthz",
        "/v1/system/licence",
        "/route-inconnue",
    ] {
        let (_, headers, _) = fetch_text(&app, uri).await;
        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        assert_eq!(header("x-frame-options"), Some("DENY"), "{uri}");
        let csp = header("content-security-policy").unwrap_or("");
        assert!(csp.contains("frame-ancestors 'none'"), "{uri}: {csp}");
        assert!(csp.contains("script-src 'self'"), "{uri}: {csp}");
        assert!(csp.contains("object-src 'none'"), "{uri}: {csp}");
        assert_eq!(header("x-content-type-options"), Some("nosniff"), "{uri}");
        assert_eq!(header("referrer-policy"), Some("no-referrer"), "{uri}");
    }

    let (st, _, html) = fetch_text(&app, "/").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, tokens) = fetch_text(&app, "/assets/tokens.css").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, components) = fetch_text(&app, "/assets/components.css").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, experience_css) = fetch_text(&app, "/assets/experience.css").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, experience_js) = fetch_text(&app, "/assets/experience.js").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, app_js) = fetch_text(&app, "/assets/app.js").await;
    assert_eq!(st, StatusCode::OK);

    // Accueil refermable et décrit, détail d'un rapport, vue Licence & confiance.
    for marker in [
        concat!("/assets/experience.css?v=", env!("CARGO_PKG_VERSION")),
        concat!("/assets/experience.js?v=", env!("CARGO_PKG_VERSION")),
        "id=\"onboardingDialog\" aria-labelledby=\"onbTitle\" aria-describedby=\"onbLead\"",
        "id=\"onbClose\"",
        "id=\"onbProgress\" aria-live=\"polite\"",
        "id=\"reportDialog\" aria-labelledby=\"reportDialogTitle\"",
        "id=\"view-licence\"",
        // Icône embarquée : le navigateur ne réclame pas de /favicon.ico (404 en console).
        "<link rel=\"icon\" href=\"data:image/svg+xml,",
    ] {
        assert!(html.contains(marker), "index.html : {marker}");
    }

    // Focus clavier : un anneau plein, jamais l'ancien halo translucide (contraste 1,7:1).
    assert!(tokens.contains("--focus: var(--violet-200);"));
    assert!(tokens.contains("--focus: var(--violet-700);"));
    assert!(components.contains("outline: 2px solid var(--focus);"));
    assert!(experience_css.contains("outline: 2px solid var(--focus);"));
    for css in [&components, &experience_css] {
        assert!(!css.contains("--focus-ring"));
    }
    // Texte en dégradé : un dégradé dédié par thème, jamais le dégradé décoratif (1,3:1 en clair).
    assert_eq!(tokens.matches("--brand-gradient-text:").count(), 2);
    assert!(!experience_css.contains("background: var(--brand-gradient); -webkit-background-clip"));

    // Parcours de publication d'un rapport et liens externes sans Referer.
    for marker in [
        "/v1/system/reports/",
        "/published",
        "publication_mode",
        "auth_mode",
        "license_status",
    ] {
        assert!(experience_js.contains(marker), "experience.js : {marker}");
    }
    assert!(!experience_js.contains("rel=\"noopener\">"));

    // Module hors licence : ses routes ne sont plus appelées (pas de 402 en rafale) et sa vue
    // reste lisible sans être actionnable.
    for marker in [
        "async function loadLicensedModules()",
        "moduleApi(\"module.forge\",",
        "moduleApi(\"module.exec\",",
        "moduleApi(\"module.design\",",
        "moduleApi(\"module.radar\",",
    ] {
        assert!(app_js.contains(marker), "app.js : {marker}");
    }
    assert!(experience_js.contains("child.inert = unlicensed"));

    // Interface autonome : aucune ressource tierce.
    let surface =
        format!("{html}\n{tokens}\n{components}\n{experience_css}\n{experience_js}\n{app_js}")
            .to_ascii_lowercase();
    for foreign in [
        "cdn.jsdelivr.net",
        "unpkg.com",
        "fonts.googleapis.com",
        "cdnjs.",
    ] {
        assert!(!surface.contains(foreign), "{foreign}");
    }
}

/// Statut d'une route appelée par un humain local (les handlers gèrent ensuite leurs erreurs).
async fn status_of(app: &Router, method: Method, uri: &str) -> (StatusCode, Value) {
    let body = (method == Method::POST).then(|| json!({}));
    send(app, method, uri, HUMAN, body).await
}

const MODULE_ROUTES: &[(&str, &str, &str)] = &[
    ("exec", "GET", "/v1/projects/default/exec"),
    ("exec", "GET", "/api/projects/default/exec"),
    ("exec", "GET", "/v1/projects/default/exec/run-1"),
    ("exec", "POST", "/v1/projects/default/exec/run-1/approve"),
    ("radar", "GET", "/v1/projects/default/radar/findings"),
    ("radar", "POST", "/v1/projects/default/radar/scan"),
    ("radar", "GET", "/v1/projects/default/resources"),
    (
        "radar",
        "GET",
        "/v1/projects/default/resources/search?q=rust",
    ),
    ("forge", "GET", "/v1/projects/default/repos/status"),
    ("forge", "POST", "/v1/projects/default/repos/process-jobs"),
    ("forge", "POST", "/v1/projects/default/webhooks/github"),
    ("design", "GET", "/v1/projects/default/design/status"),
    ("design", "POST", "/v1/projects/default/design/lint"),
];

#[tokio::test]
async fn licensed_modules_are_refused_without_their_entitlement() {
    // Licence commerciale limitée au module design.
    let dir = tempdir().expect("tmp");
    let mut license = LicenseInfo::commercial("ACME");
    license.entitlements = vec!["design".to_string()];
    let app = router(build_state(dir.path(), license));

    for (module, method, uri) in MODULE_ROUTES {
        let method = Method::from_bytes(method.as_bytes()).expect("méthode");
        let (st, body) = status_of(&app, method, uri).await;
        if *module == "design" {
            assert_ne!(st, StatusCode::PAYMENT_REQUIRED, "{uri} : {body}");
        } else {
            assert_eq!(st, StatusCode::PAYMENT_REQUIRED, "{uri} : {body}");
            assert_eq!(body["error"], "not_entitled", "{uri}");
            assert!(
                body["message"]
                    .as_str()
                    .is_some_and(|m| m.contains(&format!("'{module}'"))),
                "{uri} : {body}"
            );
        }
    }
    // Même règle par le MCP.
    for (name, arguments, licensed) in [
        ("radar_list", json!({ "project_id": "default" }), false),
        ("resources_list", json!({ "project_id": "default" }), false),
        (
            "resources_search",
            json!({ "project_id": "default", "query": "rust" }),
            false,
        ),
        ("exec_list", json!({ "project_id": "default" }), false),
        ("design_status", json!({ "project_id": "default" }), true),
    ] {
        let (is_err, out) = tool(&app, AGENT, name, arguments).await;
        let refused_by_licence = out["error"]
            .as_str()
            .is_some_and(|m| m.contains("droit de licence"));
        assert_eq!(is_err && refused_by_licence, !licensed, "{name} : {out}");
    }
    // Le cœur du produit ne dépend d'aucun droit.
    let (st, _) = status_of(&app, Method::GET, "/v1/projects/default/tasks").await;
    assert_eq!(st, StatusCode::OK);
    let (st, overview) = status_of(&app, Method::GET, "/v1/system/licence").await;
    assert_eq!(st, StatusCode::OK);
    let exec_flag = overview["flags"]
        .as_array()
        .expect("flags")
        .iter()
        .find(|f| f["key"] == "module.exec")
        .expect("module.exec");
    assert_eq!(exec_flag["enabled"], false);
    assert_eq!(exec_flag["source"], "not_entitled");

    // Édition personnelle : tous les modules sont inclus.
    let dir = tempdir().expect("tmp");
    let app = router(build_state(dir.path(), LicenseInfo::personal()));
    for (_, method, uri) in MODULE_ROUTES {
        let method = Method::from_bytes(method.as_bytes()).expect("méthode");
        let (st, body) = status_of(&app, method, uri).await;
        assert_ne!(st, StatusCode::PAYMENT_REQUIRED, "{uri} : {body}");
    }

    // Licence expirée : les modules sous licence sont coupés, l'obligation de rapport demeure.
    let dir = tempdir().expect("tmp");
    let mut expired = LicenseInfo::personal();
    expired.expires_at = Some("2000-01-01".to_string());
    let app = router(build_state(dir.path(), expired));
    for (_, method, uri) in MODULE_ROUTES {
        let method = Method::from_bytes(method.as_bytes()).expect("méthode");
        let (st, body) = status_of(&app, method, uri).await;
        assert_eq!(st, StatusCode::PAYMENT_REQUIRED, "{uri} : {body}");
    }
    let (_, overview) = status_of(&app, Method::GET, "/v1/system/licence").await;
    assert_eq!(overview["license_status"], "expired");
    let (st, out) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(report_args("bug")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{out}");
}

/// Instance commerciale locale où un humain a accepté les conditions et activé les deux
/// rapports, puis où un agent a soumis un bug et une faille.
async fn instance_with_state(root: &Path) -> Router {
    let app = router(build_state(root, LicenseInfo::commercial("ACME")));
    let (_, overview) = send(&app, Method::GET, "/v1/system/licence", HUMAN, None).await;
    let terms = json!({ "terms_version": overview["onboarding"]["terms_version"] });
    let (st, _) = send(
        &app,
        Method::POST,
        "/v1/system/onboarding/accept",
        HUMAN,
        Some(terms),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for flag in ["self_report.bugs", "self_report.security"] {
        let (st, _) = send(
            &app,
            Method::PUT,
            &format!("/v1/system/flags/{flag}"),
            HUMAN,
            Some(json!({ "enabled": true, "reason": "essai de sauvegarde" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    for kind in ["bug", "security"] {
        let (st, out) = send(
            &app,
            Method::POST,
            "/v1/system/reports",
            AGENT,
            Some(report_args(kind)),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{out}");
    }
    app
}

/// Empreinte telle que la calculaient les versions antérieures à la V1.7.0 (sans `exec_runs`).
fn pre_1_7_checksum(snapshot: &Value) -> String {
    let canonical = json!({
        "schema_version": snapshot["schema_version"],
        "projects": snapshot["projects"],
        "tasks": snapshot["tasks"],
        "task_evidences": snapshot["task_evidences"],
        "user_waits": snapshot["user_waits"],
        "inbox_items": snapshot["inbox_items"],
        "audit_events": snapshot["audit_events"],
        "radar_findings": snapshot["radar_findings"],
        "data_packs": snapshot["data_packs"],
    });
    hex::encode(Sha256::digest(canonical.to_string().as_bytes()))
}

#[tokio::test]
async fn json_backup_round_trips_the_instance_state() {
    let source_dir = tempdir().expect("tmp");
    let source = instance_with_state(source_dir.path()).await;
    let (st, snapshot) = send(&source, Method::GET, "/v1/admin/backup/export", HUMAN, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(snapshot["counts"]["instance_settings"], 1);
    assert_eq!(snapshot["counts"]["feature_flag_overrides"], 2);
    assert_eq!(snapshot["counts"]["trimtab_reports"], 2);
    assert_eq!(
        snapshot["instance"]["reports"].as_array().map(Vec::len),
        Some(2)
    );

    // Restauration dans une instance vierge : conditions, flags et rapports reviennent.
    let target_dir = tempdir().expect("tmp");
    let target = router(build_state(
        target_dir.path(),
        LicenseInfo::commercial("ACME"),
    ));
    let (_, before) = send(&target, Method::GET, "/v1/system/licence", HUMAN, None).await;
    assert_eq!(before["onboarding"]["completed"], false);
    let (st, restored) = send(
        &target,
        Method::POST,
        "/v1/admin/backup/restore",
        HUMAN,
        Some(json!({ "snapshot": snapshot, "replace": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{restored}");
    assert_eq!(restored["summary"]["counts"]["trimtab_reports"], 2);
    let assert_instance_state = |overview: &Value, reports: &Value| {
        assert_eq!(overview["onboarding"]["completed"], true);
        assert_eq!(overview["onboarding"]["accepted_by"], "test-human");
        let bugs = overview["flags"]
            .as_array()
            .expect("flags")
            .iter()
            .find(|f| f["key"] == "self_report.bugs")
            .expect("flag");
        assert_eq!(bugs["enabled"], true);
        assert_eq!(bugs["source"], "admin_override");
        assert_eq!(reports["reports"].as_array().map(Vec::len), Some(2));
    };
    let (_, overview) = send(&target, Method::GET, "/v1/system/licence", HUMAN, None).await;
    let (_, reports) = send(&target, Method::GET, "/v1/system/reports", HUMAN, None).await;
    assert_instance_state(&overview, &reports);
    let (_, again) = send(&target, Method::GET, "/v1/admin/backup/export", HUMAN, None).await;
    assert_eq!(again["payload_sha256"], snapshot["payload_sha256"]);

    // Un instantané sans état d'instance (export ancien ou non-administrateur) n'y touche pas,
    // même en remplacement complet.
    let typed: BackupSnapshot = serde_json::from_value(snapshot.clone()).expect("typage");
    let without = typed.without_instance_state().expect("sans instance");
    assert!(without.instance.is_none());
    let without = serde_json::to_value(&without).expect("JSON");
    assert!(without.get("instance").is_none());
    let (st, out) = send(
        &target,
        Method::POST,
        "/v1/admin/backup/restore",
        HUMAN,
        Some(json!({ "snapshot": without, "replace": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");
    let (_, overview) = send(&target, Method::GET, "/v1/system/licence", HUMAN, None).await;
    let (_, reports) = send(&target, Method::GET, "/v1/system/reports", HUMAN, None).await;
    assert_instance_state(&overview, &reports);

    // Un export antérieur à la V1.7.0 (empreinte calculée sans exec_runs) reste restaurable.
    let mut legacy = without.clone();
    legacy["payload_sha256"] = json!(pre_1_7_checksum(&without));
    assert_ne!(legacy["payload_sha256"], without["payload_sha256"]);
    let (st, out) = send(
        &target,
        Method::POST,
        "/v1/admin/backup/restore",
        HUMAN,
        Some(json!({ "snapshot": legacy, "replace": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{out}");

    // Toute altération du contenu, état d'instance compris, est détectée.
    let mut tampered = snapshot.clone();
    tampered["instance"]["feature_flag_overrides"][0]["enabled"] = json!(0);
    let mut stripped = snapshot.clone();
    stripped.as_object_mut().expect("objet").remove("instance");
    let mut invalid = snapshot.clone();
    invalid["instance"]["reports"][0]["status"] = json!("inconnu");
    invalid["payload_sha256"] = json!("");
    for (label, body) in [
        ("altéré", tampered),
        ("amputé", stripped),
        ("hors domaine", invalid),
    ] {
        let (st, out) = send(
            &target,
            Method::POST,
            "/v1/admin/backup/restore",
            HUMAN,
            Some(json!({ "snapshot": body, "replace": true })),
        )
        .await;
        assert!(
            st.is_client_error() || st.is_server_error(),
            "{label} : {st} {out}"
        );
    }
    // Un import refusé n'a rien modifié.
    let (_, overview) = send(&target, Method::GET, "/v1/system/licence", HUMAN, None).await;
    let (_, reports) = send(&target, Method::GET, "/v1/system/reports", HUMAN, None).await;
    assert_instance_state(&overview, &reports);
}

// --- OIDC ------------------------------------------------------------------------------------

struct KeyMaterial {
    pkcs8: Vec<u8>,
    jwk: Value,
}

const KEY_ID: &str = "lot17";

fn generate_ed25519_key() -> KeyMaterial {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("clé Ed25519");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("pkcs8");
    let jwk = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": KEY_ID,
        "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
    });
    KeyMaterial {
        pkcs8: pkcs8.as_ref().to_vec(),
        jwk,
    }
}

async fn start_mock_idp(jwk: Value) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("écoute");
    let issuer = format!("http://{}", listener.local_addr().expect("adresse"));
    let app =
        Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(|State((issuer, _)): State<(String, Value)>| async move {
                    Json(json!({ "issuer": issuer, "jwks_uri": format!("{issuer}/keys") }))
                }),
            )
            .route(
                "/keys",
                get(|State((_, jwk)): State<(String, Value)>| async move {
                    Json(json!({ "keys": [jwk] }))
                }),
            )
            .with_state((issuer.clone(), jwk));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    issuer
}

/// Jeton signé : `roles` alimente le claim de rôles, `groups` le claim de groupes.
fn token(
    key: &KeyMaterial,
    issuer: &str,
    subject: &str,
    roles: &[&str],
    groups: &[&str],
) -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        + 600;
    let roles: serde_json::Map<String, Value> = roles
        .iter()
        .map(|r| ((*r).to_string(), json!({})))
        .collect();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(KEY_ID.to_string());
    encode(
        &header,
        &json!({
            "iss": issuer,
            "aud": "trimtab-api",
            "sub": subject,
            "preferred_username": subject,
            "exp": exp,
            ROLES_CLAIM: roles,
            "groups": groups,
        }),
        &EncodingKey::from_ed_der(&key.pkcs8),
    )
    .expect("signature")
}

#[tokio::test]
async fn oidc_decides_who_may_accept_toggle_read_and_confirm() {
    let key = generate_ed25519_key();
    let issuer = start_mock_idp(key.jwk.clone()).await;
    let oidc = OidcConfig {
        enabled: true,
        issuer_url: Some(issuer.clone()),
        audience: Some("trimtab-api".to_string()),
        role_claim: ROLES_CLAIM.to_string(),
        ..OidcConfig::default()
    };
    let dir = tempdir().expect("tmp");
    let app = router(build_state_with(
        dir.path(),
        LicenseInfo::commercial("ACME"),
        oidc,
    ));

    let admin = token(&key, &issuer, "alice", &["human"], &["Administrateur"]);
    let human = token(&key, &issuer, "bob", &["human"], &["equipe"]);
    let agent = token(&key, &issuer, "bot-a", &["agent"], &[]);
    let other_agent = token(&key, &issuer, "bot-b", &["agent"], &[]);
    // Élévations tentées : agent ou viewer déclaré administrateur, et jeton sans rôle (fail-closed).
    let agent_in_admin_group = token(&key, &issuer, "bot-c", &["agent"], &["administrateur"]);
    let viewer_in_admin_group = token(&key, &issuer, "bot-d", &["viewer"], &["administrateur"]);
    let no_role_in_admin_group = token(&key, &issuer, "bot-e", &[], &["administrateur"]);
    let rogue_key = generate_ed25519_key();
    let forged = token(
        &rogue_key,
        &issuer,
        "alice",
        &["human"],
        &["administrateur"],
    );

    // Sans jeton, ou avec un jeton forgé : 401 partout, y compris sur les routes de modules
    // (un anonyme n'apprend rien de la licence) et quel que soit l'en-tête de rôle déclaré.
    let flag_uri = "/v1/system/flags/self_report.bugs";
    let routes: &[(Method, &str)] = &[
        (Method::GET, "/v1/system/licence"),
        (Method::POST, "/v1/system/onboarding/accept"),
        (Method::PUT, flag_uri),
        (Method::GET, "/v1/system/reports"),
        (Method::POST, "/v1/system/reports"),
        (Method::GET, "/v1/system/reports/trimtab-R-0001"),
        (Method::POST, "/v1/system/reports/trimtab-R-0001/published"),
        (Method::GET, "/v1/projects/default/exec"),
        (Method::GET, "/v1/projects/default/radar/findings"),
        (Method::GET, "/v1/projects/default/repos/status"),
        (Method::GET, "/v1/projects/default/design/status"),
    ];
    for (method, uri) in routes {
        for caller in [
            Caller::Anonymous,
            Caller::Bearer(&forged),
            Caller::Local {
                actor: "intrus",
                role: "human",
            },
        ] {
            // Corps valide pour chaque route : le refus vient bien de l'authentification.
            let body = (*method != Method::GET).then(|| {
                json!({ "enabled": true, "terms_version": "1.8.1", "url": ISSUE_42, "kind": "bug" })
            });
            let (st, _) = send(&app, method.clone(), uri, caller, body).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
    }

    // Module hors licence : un anonyme reçoit 401 et n'apprend rien de la licence ; seul un
    // appelant authentifié voit le 402.
    let limited_dir = tempdir().expect("tmp");
    let mut limited = LicenseInfo::commercial("ACME");
    limited.entitlements = vec!["design".to_string()];
    let limited_oidc = OidcConfig {
        enabled: true,
        issuer_url: Some(issuer.clone()),
        audience: Some("trimtab-api".to_string()),
        role_claim: ROLES_CLAIM.to_string(),
        ..OidcConfig::default()
    };
    let limited_app = router(build_state_with(limited_dir.path(), limited, limited_oidc));
    for uri in [
        "/v1/projects/default/exec",
        "/v1/projects/default/radar/findings",
        "/v1/projects/default/repos/status",
    ] {
        for caller in [Caller::Anonymous, Caller::Bearer(&forged)] {
            let (st, body) = send(&limited_app, Method::GET, uri, caller, None).await;
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{uri} : {body}");
            assert!(!body.to_string().contains("licence"), "{uri} : {body}");
        }
        let (st, body) = send(&limited_app, Method::GET, uri, Caller::Bearer(&agent), None).await;
        assert_eq!(st, StatusCode::PAYMENT_REQUIRED, "{uri} : {body}");
    }

    // Vue licence : identifiant de licence et droits d'administration selon le groupe.
    let (st, as_admin) = send(
        &app,
        Method::GET,
        "/v1/system/licence",
        Caller::Bearer(&admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(as_admin["viewer"]["is_admin"], true);
    assert_eq!(as_admin["auth_mode"], "oidc");
    for token in [
        &human,
        &agent,
        &agent_in_admin_group,
        &viewer_in_admin_group,
    ] {
        let (_, overview) = send(
            &app,
            Method::GET,
            "/v1/system/licence",
            Caller::Bearer(token),
            None,
        )
        .await;
        assert_eq!(overview["viewer"]["is_admin"], false, "{overview}");
    }
    let (st_no_role, _) = send(
        &app,
        Method::GET,
        "/v1/system/licence",
        Caller::Bearer(&no_role_in_admin_group),
        None,
    )
    .await;
    assert_eq!(st_no_role, StatusCode::FORBIDDEN);

    // Conditions d'usage : un humain, même hors groupe administrateur ; jamais un agent ni un viewer.
    let terms = json!({ "terms_version": as_admin["onboarding"]["terms_version"] });
    for token in [
        &agent,
        &agent_in_admin_group,
        &viewer_in_admin_group,
        &no_role_in_admin_group,
    ] {
        let (st, _) = send(
            &app,
            Method::POST,
            "/v1/system/onboarding/accept",
            Caller::Bearer(token),
            Some(terms.clone()),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let (st, accepted) = send(
        &app,
        Method::POST,
        "/v1/system/onboarding/accept",
        Caller::Bearer(&human),
        Some(terms),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["accepted_by"], "bob");

    // Activation du rapport en édition commerciale : groupe administrateur uniquement.
    for token in [
        &human,
        &agent,
        &agent_in_admin_group,
        &viewer_in_admin_group,
        &no_role_in_admin_group,
    ] {
        let (st, refused) = send(
            &app,
            Method::PUT,
            flag_uri,
            Caller::Bearer(token),
            Some(json!({ "enabled": true })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{refused}");
        let (st, _) = send(
            &app,
            Method::POST,
            "/v1/system/reports",
            Caller::Bearer(&agent),
            Some(report_args("bug")),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "le rapport doit rester coupé");
    }
    for flag in ["self_report.bugs", "self_report.security"] {
        let (st, enabled) = send(
            &app,
            Method::PUT,
            &format!("/v1/system/flags/{flag}"),
            Caller::Bearer(&admin),
            Some(json!({ "enabled": true, "reason": "politique qualité" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{enabled}");
    }

    // Une faille signalée par un agent : contenu réservé à son auteur et à l'administrateur.
    let (st, sec) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        Caller::Bearer(&agent),
        Some(report_args("security")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sec}");
    assert_eq!(sec["report"]["created_by"], "bot-a");
    let sec_id = sec["report"]["id"].as_str().expect("id");
    let detail_uri = format!("/v1/system/reports/{sec_id}");
    for token in [&human, &other_agent, &agent_in_admin_group] {
        let (st, hidden) = send(&app, Method::GET, &detail_uri, Caller::Bearer(token), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hidden["restricted"], true, "{hidden}");
        assert!(hidden.get("body_markdown").is_none() && hidden["publish"].is_null());
        let (st, _) = send(
            &app,
            Method::POST,
            &format!("{detail_uri}/published"),
            Caller::Bearer(token),
            Some(json!({ "url": ADVISORY })),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    for token in [&agent, &admin] {
        let (_, full) = send(&app, Method::GET, &detail_uri, Caller::Bearer(token), None).await;
        assert_eq!(full["restricted"], false);
        assert!(full["publish"]["gh_command"]
            .as_str()
            .is_some_and(|c| c.contains("security-advisories/reports")));
    }
    let (st, done) = send(
        &app,
        Method::POST,
        &format!("{detail_uri}/published"),
        Caller::Bearer(&admin),
        Some(json!({ "url": ADVISORY })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done}");
    assert_eq!(done["published_by"], "alice");

    // Sauvegarde JSON : export et restauration sont strictement réservés au groupe administrateur
    // (un humain non-admin ni un agent ne peuvent exporter ni écraser la base / `/data/packs`).
    let (st, _) = send(
        &app,
        Method::GET,
        "/v1/admin/backup/export",
        Caller::Bearer(&human),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, as_admin) = send(
        &app,
        Method::GET,
        "/v1/admin/backup/export",
        Caller::Bearer(&admin),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        as_admin["instance"]["reports"].as_array().map(Vec::len),
        Some(1)
    );
    let (st, _) = send(
        &app,
        Method::GET,
        "/v1/admin/backup/export",
        Caller::Bearer(&agent),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    for (token, expected) in [
        (&human, StatusCode::FORBIDDEN),
        (&agent, StatusCode::FORBIDDEN),
        (&admin, StatusCode::OK),
    ] {
        let (st, out) = send(
            &app,
            Method::POST,
            "/v1/admin/backup/restore",
            Caller::Bearer(token),
            Some(json!({ "snapshot": as_admin, "replace": false })),
        )
        .await;
        assert_eq!(st, expected, "{out}");
    }
}

/// V1.20.1 : clôture (`resolved`) et archivage (`archived`) des rapports R-XXXX réservés aux
/// administrateurs (HTTP + MCP), purge des secrets dans la note, libération de la déduplication,
/// round-trip sauvegarde/restauration et vérification `packs/trimtab/design.yaml` en `read_only`.
#[tokio::test]
async fn admin_can_resolve_and_archive_reports_http_mcp_and_backup_roundtrip() {
    let dir = tempdir().expect("tempdir");
    let state = build_state(dir.path(), LicenseInfo::personal());
    let app = router(state);

    // 1. Pack `trimtab` déclare OpenPencil en mode `read_only: true`.
    let (st, design) = send(
        &app,
        Method::GET,
        "/v1/projects/trimtab/design/status",
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{design}");
    assert_eq!(design["enabled"], true, "{design}");
    assert_eq!(design["read_only"], true, "{design}");

    // 2. Un agent dépose un rapport de bug vérifié (`verified`).
    let (st, created) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(report_args("bug")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let report_id = created["report"]["id"].as_str().expect("id").to_string();
    assert_eq!(created["report"]["status"], "verified");

    // 3. Un agent (non-admin) ne peut ni clore en HTTP ni via MCP.
    let (st, err_http) = send(
        &app,
        Method::POST,
        &format!("/v1/system/reports/{report_id}/resolve"),
        AGENT,
        Some(json!({ "status": "resolved", "note": "tentative agent" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err_http}");

    let (is_err, err_mcp) = tool(
        &app,
        AGENT,
        "resolve_trimtab_report",
        json!({ "report_id": report_id, "status": "resolved" }),
    )
    .await;
    assert!(
        is_err,
        "un agent non-admin ne doit pas pouvoir clore : {err_mcp}"
    );

    // 4. Statut cible inconnu refusé 400.
    let (st, bad) = send(
        &app,
        Method::POST,
        &format!("/v1/system/reports/{report_id}/resolve"),
        HUMAN,
        Some(json!({ "status": "deleted" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");

    // 5. Un administrateur clôt le rapport en HTTP ; la note masque les secrets éventuels.
    let (st, resolved) = send(
        &app,
        Method::POST,
        &format!("/v1/system/reports/{report_id}/resolve"),
        HUMAN,
        Some(json!({
            "status": "resolved",
            "note": "Corrigé en v1.20.0 (token=ghp_1234567890abcdefghijklmnopqrstuvwx)"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resolved}");
    assert_eq!(resolved["status"], "resolved");
    assert_eq!(resolved["resolved_by"], "test-human");
    assert!(resolved["resolved_at"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));
    let note = resolved["resolution_note"].as_str().expect("note");
    assert!(note.contains("Corrigé en v1.20.0"), "{note}");
    assert!(
        !note.contains("ghp_1234567890"),
        "secret non masqué : {note}"
    );

    // Le détail ne propose plus d'instructions de publication.
    let (st, detail) = send(
        &app,
        Method::GET,
        &format!("/v1/system/reports/{report_id}"),
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert!(detail["publish"].is_null(), "{detail}");

    // 6. L'administrateur peut basculer en `archived` via l'outil MCP `resolve_trimtab_report`.
    let (is_err, archived) = tool(
        &app,
        HUMAN,
        "resolve_trimtab_report",
        json!({
            "report_id": report_id,
            "status": "archived",
            "note": "Archivé après vérification en production"
        }),
    )
    .await;
    assert!(!is_err, "{archived}");
    assert_eq!(archived["status"], "archived");
    assert_eq!(
        archived["resolution_note"],
        "Archivé après vérification en production"
    );

    // 7. Un rapport clos/archivé n'empêche pas la soumission d'un nouveau rapport si le bug revient.
    let (st, resubmitted) = send(
        &app,
        Method::POST,
        "/v1/system/reports",
        AGENT,
        Some(report_args("bug")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{resubmitted}");
    assert_eq!(resubmitted["report"]["status"], "verified");
    assert_ne!(resubmitted["report"]["id"], report_id);

    // 8. Export + restauration sauvegarde JSON conserve `resolved_by`, `resolved_at`, `resolution_note`.
    let (st, snapshot_json) = send(&app, Method::GET, "/v1/admin/backup/export", HUMAN, None).await;
    assert_eq!(st, StatusCode::OK, "{snapshot_json}");
    let dir2 = tempdir().expect("tempdir2");
    let app2 = router(build_state(dir2.path(), LicenseInfo::personal()));
    let (st, restored) = send(
        &app2,
        Method::POST,
        "/v1/admin/backup/restore",
        HUMAN,
        Some(json!({ "snapshot": snapshot_json, "replace": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{restored}");
    let (st, reloaded) = send(
        &app2,
        Method::GET,
        &format!("/v1/system/reports/{report_id}"),
        HUMAN,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reloaded}");
    assert_eq!(reloaded["status"], "archived");
    assert_eq!(reloaded["resolved_by"], "test-human");
    assert_eq!(
        reloaded["resolution_note"],
        "Archivé après vérification en production"
    );
}
