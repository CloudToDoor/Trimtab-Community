//! Endpoint `/metrics` au format texte Prometheus exposition `0.0.4` (zéro crate lourde, D015).

use std::fmt::Write;

use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::api::admin_handlers::probe_qdrant;
use crate::api::AppState;

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// `GET /metrics` : métriques opérationnelles Prometheus/VictoriaMetrics (sans secret).
pub async fn prometheus_metrics(State(state): State<AppState>) -> Result<Response, StatusCode> {
    let snap = state
        .db
        .prometheus_snapshot(&state.config.db_path)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let qdrant_ok = probe_qdrant(&state.config.qdrant_url).await;
    let registry = state.packs.snapshot();

    let mut out = String::with_capacity(2048);

    // 1. trimtab_up
    let _ = writeln!(
        out,
        "# HELP trimtab_up Indique si le moteur Trimtab est disponible (1=up)."
    );
    let _ = writeln!(out, "# TYPE trimtab_up gauge");
    let _ = writeln!(out, "trimtab_up 1");

    // 2. trimtab_tasks_total{project,state}
    let _ = writeln!(
        out,
        "# HELP trimtab_tasks_total Nombre de tâches par projet et état."
    );
    let _ = writeln!(out, "# TYPE trimtab_tasks_total gauge");
    for (project, task_state, count) in &snap.tasks_by_project_state {
        let _ = writeln!(
            out,
            "trimtab_tasks_total{{project=\"{}\",state=\"{}\"}} {}",
            esc_label(project),
            esc_label(task_state),
            count
        );
    }

    // 3. trimtab_waits_open{project,blocking}
    let _ = writeln!(
        out,
        "# HELP trimtab_waits_open Nombre d'attentes utilisateur ouvertes par projet et caractère bloquant."
    );
    let _ = writeln!(out, "# TYPE trimtab_waits_open gauge");
    for project in registry.projects.keys() {
        for blocking in [true, false] {
            let count = snap
                .waits_open_by_project_blocking
                .get(&(project.clone(), blocking))
                .copied()
                .unwrap_or(0);
            let _ = writeln!(
                out,
                "trimtab_waits_open{{project=\"{}\",blocking=\"{}\"}} {}",
                esc_label(project),
                if blocking { "true" } else { "false" },
                count
            );
        }
    }

    // 4. trimtab_inbox_open{project}
    let _ = writeln!(
        out,
        "# HELP trimtab_inbox_open Nombre d'éléments Inbox ouverts (new/triaged) par projet."
    );
    let _ = writeln!(out, "# TYPE trimtab_inbox_open gauge");
    for project in registry.projects.keys() {
        let count = snap
            .inbox_open_by_project
            .get(project)
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "trimtab_inbox_open{{project=\"{}\"}} {}",
            esc_label(project),
            count
        );
    }

    // 5. trimtab_code_files{project}
    let _ = writeln!(
        out,
        "# HELP trimtab_code_files Nombre de fichiers sources indexés dans le graphe AST par projet."
    );
    let _ = writeln!(out, "# TYPE trimtab_code_files gauge");
    for project in registry.projects.keys() {
        let count = snap
            .code_files_by_project
            .get(project)
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "trimtab_code_files{{project=\"{}\"}} {}",
            esc_label(project),
            count
        );
    }

    // 6. trimtab_code_symbols{project}
    let _ = writeln!(
        out,
        "# HELP trimtab_code_symbols Nombre de symboles indexés dans le graphe AST par projet."
    );
    let _ = writeln!(out, "# TYPE trimtab_code_symbols gauge");
    for project in registry.projects.keys() {
        let count = snap
            .code_symbols_by_project
            .get(project)
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "trimtab_code_symbols{{project=\"{}\"}} {}",
            esc_label(project),
            count
        );
    }

    // 7. trimtab_code_edges{project}
    let _ = writeln!(
        out,
        "# HELP trimtab_code_edges Nombre d'arêtes relationnelles dans le graphe AST par projet."
    );
    let _ = writeln!(out, "# TYPE trimtab_code_edges gauge");
    for project in registry.projects.keys() {
        let count = snap
            .code_edges_by_project
            .get(project)
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "trimtab_code_edges{{project=\"{}\"}} {}",
            esc_label(project),
            count
        );
    }

    // 8. trimtab_replication_jobs{project,status}
    let _ = writeln!(
        out,
        "# HELP trimtab_replication_jobs Nombre de jobs de réplication Git par projet et statut."
    );
    let _ = writeln!(out, "# TYPE trimtab_replication_jobs gauge");
    for (project, status, count) in &snap.replication_jobs_by_project_status {
        let _ = writeln!(
            out,
            "trimtab_replication_jobs{{project=\"{}\",status=\"{}\"}} {}",
            esc_label(project),
            esc_label(status),
            count
        );
    }

    // 9. trimtab_repo_sync_status{project,repo,status}
    let _ = writeln!(
        out,
        "# HELP trimtab_repo_sync_status Statut de synchronisation courant par dépôt (1=actif)."
    );
    let _ = writeln!(out, "# TYPE trimtab_repo_sync_status gauge");
    for (project, repo, status) in &snap.repo_sync_states {
        let _ = writeln!(
            out,
            "trimtab_repo_sync_status{{project=\"{}\",repo=\"{}\",status=\"{}\"}} 1",
            esc_label(project),
            esc_label(repo),
            esc_label(status)
        );
    }

    // 10. trimtab_qdrant_reachable
    let _ = writeln!(
        out,
        "# HELP trimtab_qdrant_reachable Indique si Qdrant répond sur /collections (1=joignable, 0=injoignable)."
    );
    let _ = writeln!(out, "# TYPE trimtab_qdrant_reachable gauge");
    let _ = writeln!(out, "trimtab_qdrant_reachable {}", u8::from(qdrant_ok));

    // 11. trimtab_sqlite_db_bytes
    let _ = writeln!(
        out,
        "# HELP trimtab_sqlite_db_bytes Taille sur disque du fichier SQLite principal en octets."
    );
    let _ = writeln!(out, "# TYPE trimtab_sqlite_db_bytes gauge");
    let _ = writeln!(out, "trimtab_sqlite_db_bytes {}", snap.db_size_bytes);

    // 12. trimtab_sqlite_wal_bytes
    let _ = writeln!(
        out,
        "# HELP trimtab_sqlite_wal_bytes Taille sur disque du journal SQLite WAL en octets."
    );
    let _ = writeln!(out, "# TYPE trimtab_sqlite_wal_bytes gauge");
    let _ = writeln!(out, "trimtab_sqlite_wal_bytes {}", snap.wal_size_bytes);

    // 13. trimtab_exec_runs_total{project,target,classification,become,status}
    let _ = writeln!(
        out,
        "# HELP trimtab_exec_runs_total Nombre cumulé d'exécutions distantes par projet, cible, classe, become et statut."
    );
    let _ = writeln!(out, "# TYPE trimtab_exec_runs_total counter");
    for (project, target, classification, become_root, status, count) in &snap.exec_runs_by_labels {
        let _ = writeln!(
            out,
            "trimtab_exec_runs_total{{project=\"{}\",target=\"{}\",classification=\"{}\",become=\"{}\",status=\"{}\"}} {}",
            esc_label(project),
            esc_label(target),
            esc_label(classification),
            if *become_root { "true" } else { "false" },
            esc_label(status),
            count
        );
    }

    // 14. trimtab_exec_pending_approvals{project}
    let _ = writeln!(
        out,
        "# HELP trimtab_exec_pending_approvals Nombre d'exécutions distantes en attente d'approbation humaine par projet."
    );
    let _ = writeln!(out, "# TYPE trimtab_exec_pending_approvals gauge");
    for project in registry.projects.keys() {
        let count = snap
            .exec_pending_approvals_by_project
            .get(project)
            .copied()
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "trimtab_exec_pending_approvals{{project=\"{}\"}} {}",
            esc_label(project),
            count
        );
    }

    // 15. trimtab_exec_duration_seconds
    let _ = writeln!(
        out,
        "# HELP trimtab_exec_duration_seconds Durée cumulée et nombre d'exécutions distantes par projet et cible."
    );
    let _ = writeln!(out, "# TYPE trimtab_exec_duration_seconds summary");
    for (project, target, count, sum_secs) in &snap.exec_duration_by_project_target {
        let _ = writeln!(
            out,
            "trimtab_exec_duration_seconds_sum{{project=\"{}\",target=\"{}\"}} {:.6}",
            esc_label(project),
            esc_label(target),
            sum_secs
        );
        let _ = writeln!(
            out,
            "trimtab_exec_duration_seconds_count{{project=\"{}\",target=\"{}\"}} {}",
            esc_label(project),
            esc_label(target),
            count
        );
    }

    // 16. Réindexation (V1.9.0) : jobs, avancement par dépôt et phase, dernière réussite, durée,
    // erreurs.
    let projects: Vec<String> = registry.projects.keys().cloned().collect();
    state.reindex.write_prometheus(&mut out, &projects);

    // 17. Latence des appels au moteur d'embeddings (histogramme, tous rôles).
    let lat = crate::inference::embeddings::latency::snapshot();
    let _ = writeln!(
        out,
        "# HELP trimtab_embeddings_request_duration_seconds Latence des appels au moteur d'embeddings."
    );
    let _ = writeln!(
        out,
        "# TYPE trimtab_embeddings_request_duration_seconds histogram"
    );
    for (bound, count) in crate::inference::embeddings::latency::BUCKETS_SECONDS
        .iter()
        .zip(lat.cumulative.iter())
    {
        let _ = writeln!(
            out,
            "trimtab_embeddings_request_duration_seconds_bucket{{le=\"{bound}\"}} {count}"
        );
    }
    let _ = writeln!(
        out,
        "trimtab_embeddings_request_duration_seconds_bucket{{le=\"+Inf\"}} {}",
        lat.count
    );
    let _ = writeln!(
        out,
        "trimtab_embeddings_request_duration_seconds_sum {:.6}",
        lat.sum_seconds
    );
    let _ = writeln!(
        out,
        "trimtab_embeddings_request_duration_seconds_count {}",
        lat.count
    );
    let _ = writeln!(
        out,
        "# HELP trimtab_embeddings_request_errors_total Appels au moteur d'embeddings en échec."
    );
    let _ = writeln!(
        out,
        "# TYPE trimtab_embeddings_request_errors_total counter"
    );
    let _ = writeln!(
        out,
        "trimtab_embeddings_request_errors_total {}",
        lat.errors
    );

    let mut resp = out.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
    );
    Ok(resp)
}

fn esc_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::esc_label;

    #[test]
    fn escapes_prometheus_label_values() {
        assert_eq!(esc_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
