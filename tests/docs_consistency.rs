//! Garde-fou déterministe de cohérence entre le code (`Cargo.toml`, catalogue MCP),
//! la documentation publique du dépôt (`README.md`, `CHANGELOG.md`, `SECURITY.md`, `deploy/`),
//! et le pack de gouvernance `packs/trimtab/`.
//!
//! Exécuté systématiquement par `cargo test` et la CI GitHub afin d'empêcher tout oubli de mise à
//! jour du README ou des versions lors d'une montée de version ou de l'ajout d'un outil MCP.

use std::path::Path;

use trimtab::domain::{RigourProfile, TaskState};
use trimtab::mcp::tools_catalog;
use trimtab::pack::LoadedPack;

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read_repo_file(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("impossible de lire '{}' : {e}", path.display()))
}

#[test]
fn readme_and_security_match_cargo_version_and_mcp_tool_count() {
    let version = env!("CARGO_PKG_VERSION");
    let mut parts = version.split('.');
    let major = parts.next().expect("version majeure");
    let minor = parts.next().expect("version mineure");
    let minor_series = format!("`{major}.{minor}.x`");

    let readme = read_repo_file("README.md");
    let expected_version_badge = format!("version-v{version}");
    assert!(
        readme.contains(&expected_version_badge),
        "README.md ne contient pas le badge de version attendu '{expected_version_badge}' — mettez à jour README.md avant tout commit de release."
    );

    let mcp_count = tools_catalog()
        .as_array()
        .expect("catalogue MCP en tableau JSON")
        .len();
    let expected_mcp_badge = format!("MCP-{mcp_count}%20outils");
    assert!(
        readme.contains(&expected_mcp_badge),
        "README.md ne contient pas le badge MCP attendu '{expected_mcp_badge}' (catalogue réel = {mcp_count} outils) — mettez à jour README.md."
    );

    let changelog = read_repo_file("CHANGELOG.md");
    let expected_changelog_heading = format!("## [{version}]");
    assert!(
        changelog.contains(&expected_changelog_heading),
        "CHANGELOG.md ne contient pas la section '{expected_changelog_heading}'."
    );

    let security = read_repo_file("SECURITY.md");
    assert!(
        security.contains(&minor_series),
        "SECURITY.md ne référence pas la série supportée courante {minor_series}."
    );
}

#[test]
fn deploy_manifests_and_readmes_match_cargo_version() {
    let version = env!("CARGO_PKG_VERSION");
    let tag = format!("v{version}");

    let expected_files = [
        (
            "deploy/compose/compose.yaml",
            format!("ghcr.io/cloudtodoor/trimtab-community:{tag}"),
        ),
        (
            "deploy/compose/README.md",
            format!("ghcr.io/cloudtodoor/trimtab-community:{tag}"),
        ),
        (
            "deploy/ansible/roles/trimtab/defaults/main.yml",
            format!("trimtab_version: \"{tag}\""),
        ),
        (
            "deploy/ansible/roles/trimtab/defaults/main.yml",
            "ghcr.io/cloudtodoor/trimtab-community:{{ trimtab_version }}".to_string(),
        ),
        ("deploy/ansible/README.md", format!("`{tag}`")),
        (
            "deploy/helm/trimtab/Chart.yaml",
            format!("version: {version}"),
        ),
        (
            "deploy/helm/trimtab/Chart.yaml",
            format!("appVersion: \"{tag}\""),
        ),
        (
            "deploy/helm/trimtab/Chart.yaml",
            format!("ghcr.io/cloudtodoor/trimtab-community:{tag}"),
        ),
        (
            "deploy/helm/trimtab/values.yaml",
            "repository: \"cloudtodoor/trimtab-community\"".to_string(),
        ),
        (
            "deploy/helm/trimtab/README.md",
            format!("Version: {version}"),
        ),
        (
            "deploy/helm/trimtab/README.md",
            format!("AppVersion: {tag}"),
        ),
        (
            "crates/trimtab-sync/Cargo.toml",
            format!("version = \"{version}\""),
        ),
    ];

    for (rel, needle) in expected_files {
        let content = read_repo_file(rel);
        assert!(
            content.contains(&needle),
            "'{rel}' n'est pas aligné sur {tag} (motif attendu : '{needle}')."
        );
    }

    // Étanchéité OSS : aucun code propriétaire Bridge/Enterprise dans Trimtab-Community (D026)
    for forbidden in [
        "crates/trimtab-fleet-proto",
        "src/fleet",
        "src/cli/fleet.rs",
        "crates/trimtab-sync/src/fleet.rs",
        "docs/rfc/RFC-0002-fleet-control-plane.md",
    ] {
        assert!(
            !repo_root().join(forbidden).exists(),
            "artefact propriétaire Bridge/Enterprise interdit dans Trimtab-Community : '{forbidden}'"
        );
    }
}

#[test]
fn trimtab_self_pack_enforces_docs_repo_gate_and_rule() {
    let pack_dir = repo_root().join("packs/trimtab");
    let pack = LoadedPack::load_from_dir(&pack_dir).expect("chargement packs/trimtab valide");

    let proto = pack.protocol.as_ref().expect("protocols.yaml présent");
    assert!(
        proto.gates.contains_key("docs_repo_synchronises"),
        "packs/trimtab/protocols.yaml doit déclarer la porte 'docs_repo_synchronises'"
    );
    for profile_slug in ["doc", "leger", "standard", "critique"] {
        let profile = RigourProfile::from_str_slug(profile_slug).expect("profil valide");
        let gates = proto.required_gates(&profile, TaskState::Verification, TaskState::Clos);
        assert!(
            gates.iter().any(|g| g == "docs_repo_synchronises"),
            "le profil '{profile_slug}' doit exiger la porte 'docs_repo_synchronises' sur verification->clos"
        );
    }

    let rules = pack.rules.as_ref().expect("rules.yaml présent");
    assert!(
        rules
            .rules
            .iter()
            .any(|r| r.id == "R-TRIMTAB-DOCS-REPO" && r.always),
        "packs/trimtab/rules.yaml doit déclarer la règle active 'R-TRIMTAB-DOCS-REPO' (always: true)"
    );
}
