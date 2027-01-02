//! Ponts inter-dépôts, onde d'impact animée (Blast-Radius Wavefront) et Radar Code <-> Doc (V1.4, D007, D015).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::codegraph::community::tokenize_identifier_text;
use crate::codegraph::{CodeGraphEngine, CodeGraphError, CodeSymbol, EdgeKind, SymbolKind};
use crate::storage::StorageError;

/// Arête inter-dépôts résolue (appel, import, implémentation ou contrat partagé).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossRepoEdge {
    pub source: i64,
    pub target: i64,
    pub src_repo: String,
    pub dst_repo: String,
    pub kind: String,
    pub target_name: String,
}

/// Exemple représentatif d'un pont entre deux dépôts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeLinkSample {
    pub src_id: i64,
    pub src_name: String,
    pub dst_id: i64,
    pub dst_name: String,
    pub kind: String,
}

/// Synthèse d'un pont inter-dépôts entre `src_repo` et `dst_repo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoBridgeSummary {
    pub src_repo: String,
    pub dst_repo: String,
    pub edge_count: usize,
    pub contract_count: usize,
    pub kinds: BTreeMap<String, usize>,
    pub samples: Vec<BridgeLinkSample>,
}

/// Résultat global d'analyse des ponts inter-dépôts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrossRepoAnalysis {
    pub bridges: Vec<RepoBridgeSummary>,
    pub cross_edges: Vec<CrossRepoEdge>,
    pub bridge_scores: HashMap<i64, usize>,
}

/// Nœud atteint par l'onde d'impact (*Blast-Radius Wavefront*).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastNode {
    pub symbol: CodeSymbol,
    pub hop: usize,
    pub direction: String,
    pub via_edge_kind: String,
    pub parent_id: i64,
}

/// Arête de propagation de l'onde d'impact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastEdge {
    pub source: i64,
    pub target: i64,
    pub kind: String,
    pub direction: String,
    pub hop: usize,
}

/// Agrégat de l'onde d'impact par dépôt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRepoImpact {
    pub repo_id: String,
    pub upstream_count: usize,
    pub downstream_count: usize,
    pub test_count: usize,
}

/// Réponse complète de `GET /v1/projects/{id}/graph/blast-radius`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusReport {
    pub project_id: String,
    pub root: CodeSymbol,
    pub max_depth: usize,
    pub upstream: Vec<BlastNode>,
    pub downstream: Vec<BlastNode>,
    pub tests: Vec<BlastNode>,
    pub wave_edges: Vec<BlastEdge>,
    pub summary_by_repo: Vec<BlastRepoImpact>,
}

/// Jumeau sémantique Code <-> Note Obsidian.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticTwin {
    pub symbol_id: i64,
    pub repo_id: String,
    pub qualified_name: String,
    pub file_path: String,
    pub vault_id: String,
    pub note_path: String,
    pub heading: String,
    pub similarity: f32,
    pub match_kind: String,
}

/// Symbole de code important sans couverture documentaire ni doc_comment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UndocumentedIsland {
    pub symbol_id: i64,
    pub repo_id: String,
    pub name: String,
    pub qualified_name: String,
    pub file_path: String,
    pub degree: usize,
    pub best_doc_similarity: f32,
}

/// Note ou section documentaire sans code proche ou contenant des références obsolètes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrphanDocEntry {
    pub vault_id: String,
    pub note_path: String,
    pub heading: String,
    pub best_code_similarity: f32,
    pub stale_refs: Vec<String>,
}

/// Rapport consolidé de dérive Code <-> Documentation (`GET /graph/semantic-drift`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemanticDriftReport {
    pub project_id: String,
    pub source: String,
    pub total_code_sampled: usize,
    pub total_docs_sampled: usize,
    pub code_documented_pct: f32,
    pub docs_linked_pct: f32,
    pub twins: Vec<SemanticTwin>,
    pub undocumented_islands: Vec<UndocumentedIsland>,
    pub orphan_docs: Vec<OrphanDocEntry>,
}

/// Descripteur compact d'un symbole pour la résolution cross-repo en mémoire.
pub(crate) struct CompactSymbol {
    pub id: i64,
    pub repo_id: String,
    pub kind: String,
    pub name: String,
    pub qualified_name: String,
    pub file_path: String,
    pub has_doc: bool,
}

/// Détecte et résout les ponts inter-dépôts du graphe AST (résolus, cibles cross-repo non résolues,
/// imports de crates/packages inter-dépôts et contrats partagés).
pub(crate) fn analyze_cross_repo_bridges(
    conn: &Connection,
    project_id: &str,
    symbols: &[CompactSymbol],
    max_cross_edges: usize,
) -> Result<CrossRepoAnalysis, CodeGraphError> {
    if symbols.is_empty() {
        return Ok(CrossRepoAnalysis::default());
    }

    let mut sym_by_id: HashMap<i64, &CompactSymbol> = HashMap::with_capacity(symbols.len());
    let mut qname_lookup: HashMap<&str, Vec<&CompactSymbol>> = HashMap::new();
    let mut unique_name_lookup: HashMap<&str, Option<&CompactSymbol>> = HashMap::new();
    let mut contract_groups: BTreeMap<&str, Vec<&CompactSymbol>> = BTreeMap::new();
    let mut repo_aliases: HashMap<String, String> = HashMap::new();

    for sym in symbols {
        sym_by_id.insert(sym.id, sym);
        qname_lookup
            .entry(sym.qualified_name.as_str())
            .or_default()
            .push(sym);

        if sym.name.len() >= 6 && sym.kind != "module" {
            match unique_name_lookup.get_mut(sym.name.as_str()) {
                None => {
                    unique_name_lookup.insert(sym.name.as_str(), Some(sym));
                }
                Some(slot) => {
                    if slot.is_some_and(|prev| prev.repo_id != sym.repo_id || prev.id != sym.id) {
                        *slot = None;
                    }
                }
            }
        }

        if matches!(
            sym.kind.as_str(),
            "struct" | "class" | "interface" | "trait" | "enum" | "type"
        ) && sym.name.len() >= 6
        {
            contract_groups
                .entry(sym.name.as_str())
                .or_default()
                .push(sym);
        }

        // Enregistre les alias de package/crate pour chaque dépôt (ex. `repo-a` -> `repo_a` et dossiers `crates/<name>`)
        repo_aliases
            .entry(sym.repo_id.to_ascii_lowercase())
            .or_insert_with(|| sym.repo_id.clone());
        repo_aliases
            .entry(sym.repo_id.replace('-', "_").to_ascii_lowercase())
            .or_insert_with(|| sym.repo_id.clone());
        register_package_alias(&sym.file_path, &sym.repo_id, &mut repo_aliases);
    }

    // Représentants principaux par dépôt pour rattacher les imports de modules/packages sans symbole exact.
    let mut repo_root_module: HashMap<&str, i64> = HashMap::new();
    for sym in symbols {
        if sym.kind == "module" {
            repo_root_module
                .entry(sym.repo_id.as_str())
                .or_insert(sym.id);
        }
    }
    for sym in symbols {
        repo_root_module
            .entry(sym.repo_id.as_str())
            .or_insert(sym.id);
    }

    let mut bridge_scores: HashMap<i64, usize> = HashMap::new();
    let mut pair_stats: BTreeMap<(String, String), BridgeAcc> = BTreeMap::new();
    let mut cross_edges: Vec<CrossRepoEdge> = Vec::new();
    let mut seen_edge_pairs: HashSet<(i64, i64, String)> = HashSet::new();

    // 1. Parcourt les arêtes du projet : déjà résolues cross-repo + non résolues ciblant un autre dépôt.
    let mut stmt = conn
        .prepare_cached(
            "SELECT src_symbol_id, dst_symbol_id, dst_target, kind
             FROM code_edges
             WHERE project_id = ?1",
        )
        .map_err(StorageError::from)?;
    let rows = stmt
        .query_map(params![project_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(StorageError::from)?;

    let lookup = BridgeLookup {
        qname_lookup: &qname_lookup,
        unique_name_lookup: &unique_name_lookup,
        repo_aliases: &repo_aliases,
        repo_root_module: &repo_root_module,
        sym_by_id: &sym_by_id,
    };

    for row in rows {
        let (src_id, dst_opt, dst_target, kind) = row.map_err(StorageError::from)?;
        let Some(src_sym) = sym_by_id.get(&src_id).copied() else {
            continue;
        };

        let resolved_dst: Option<&CompactSymbol> = if let Some(dst_id) = dst_opt {
            sym_by_id
                .get(&dst_id)
                .copied()
                .filter(|d| d.repo_id != src_sym.repo_id)
        } else {
            resolve_cross_target(src_sym, &dst_target, &lookup)
        };

        let Some(dst_sym) = resolved_dst else {
            continue;
        };
        if dst_sym.repo_id == src_sym.repo_id || dst_sym.id == src_sym.id {
            continue;
        }

        record_bridge_edge(
            src_sym,
            dst_sym,
            &kind,
            false,
            max_cross_edges,
            &mut seen_edge_pairs,
            &mut bridge_scores,
            &mut pair_stats,
            &mut cross_edges,
        );
    }

    // 2. Contrats et types partagés entre dépôts différents (`shared_contract`).
    for (_name, group) in contract_groups {
        let mut by_repo: BTreeMap<&str, &CompactSymbol> = BTreeMap::new();
        for sym in group {
            by_repo.entry(sym.repo_id.as_str()).or_insert(sym);
        }
        if by_repo.len() < 2 {
            continue;
        }
        let reps: Vec<&CompactSymbol> = by_repo.into_values().collect();
        for i in 0..reps.len() {
            for j in (i + 1)..reps.len() {
                if let (Some(&a), Some(&b)) = (reps.get(i), reps.get(j)) {
                    record_bridge_edge(
                        a,
                        b,
                        "shared_contract",
                        true,
                        max_cross_edges,
                        &mut seen_edge_pairs,
                        &mut bridge_scores,
                        &mut pair_stats,
                        &mut cross_edges,
                    );
                }
            }
        }
    }

    let mut bridges: Vec<RepoBridgeSummary> = pair_stats
        .into_iter()
        .map(|((src_repo, dst_repo), acc)| RepoBridgeSummary {
            src_repo,
            dst_repo,
            edge_count: acc.edge_count,
            contract_count: acc.contract_count,
            kinds: acc.kinds,
            samples: acc.samples,
        })
        .collect();
    bridges.sort_by(|a, b| {
        b.edge_count
            .cmp(&a.edge_count)
            .then_with(|| a.src_repo.cmp(&b.src_repo))
            .then_with(|| a.dst_repo.cmp(&b.dst_repo))
    });

    Ok(CrossRepoAnalysis {
        bridges,
        cross_edges,
        bridge_scores,
    })
}

#[derive(Default)]
struct BridgeAcc {
    edge_count: usize,
    contract_count: usize,
    kinds: BTreeMap<String, usize>,
    samples: Vec<BridgeLinkSample>,
}

#[allow(clippy::too_many_arguments)]
fn record_bridge_edge(
    src: &CompactSymbol,
    dst: &CompactSymbol,
    kind: &str,
    is_contract: bool,
    max_cross_edges: usize,
    seen: &mut HashSet<(i64, i64, String)>,
    scores: &mut HashMap<i64, usize>,
    pair_stats: &mut BTreeMap<(String, String), BridgeAcc>,
    cross_edges: &mut Vec<CrossRepoEdge>,
) {
    if !seen.insert((src.id, dst.id, kind.to_string())) {
        return;
    }
    *scores.entry(src.id).or_insert(0) += 1;
    *scores.entry(dst.id).or_insert(0) += 1;

    let acc = pair_stats
        .entry((src.repo_id.clone(), dst.repo_id.clone()))
        .or_default();
    acc.edge_count += 1;
    if is_contract {
        acc.contract_count += 1;
    }
    *acc.kinds.entry(kind.to_string()).or_insert(0) += 1;
    if acc.samples.len() < 8 {
        acc.samples.push(BridgeLinkSample {
            src_id: src.id,
            src_name: src.name.clone(),
            dst_id: dst.id,
            dst_name: dst.name.clone(),
            kind: kind.to_string(),
        });
    }
    if cross_edges.len() < max_cross_edges {
        cross_edges.push(CrossRepoEdge {
            source: src.id,
            target: dst.id,
            src_repo: src.repo_id.clone(),
            dst_repo: dst.repo_id.clone(),
            kind: kind.to_string(),
            target_name: dst.name.clone(),
        });
    }
}

fn register_package_alias(file_path: &str, repo_id: &str, aliases: &mut HashMap<String, String>) {
    let parts: Vec<&str> = file_path.split('/').collect();
    if let (Some(&first), Some(&second)) = (parts.first(), parts.get(1)) {
        if matches!(first, "crates" | "packages" | "services" | "apps" | "libs")
            && second.len() >= 4
        {
            let lower = second.to_ascii_lowercase();
            aliases
                .entry(lower.clone())
                .or_insert_with(|| repo_id.to_string());
            aliases
                .entry(lower.replace('-', "_"))
                .or_insert_with(|| repo_id.to_string());
        }
    }
}

struct BridgeLookup<'a> {
    qname_lookup: &'a HashMap<&'a str, Vec<&'a CompactSymbol>>,
    unique_name_lookup: &'a HashMap<&'a str, Option<&'a CompactSymbol>>,
    repo_aliases: &'a HashMap<String, String>,
    repo_root_module: &'a HashMap<&'a str, i64>,
    sym_by_id: &'a HashMap<i64, &'a CompactSymbol>,
}

fn resolve_cross_target<'a>(
    src: &CompactSymbol,
    dst_target: &str,
    lookup: &BridgeLookup<'a>,
) -> Option<&'a CompactSymbol> {
    let trimmed = dst_target.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Match exact sur qualified_name dans un autre dépôt
    if let Some(cands) = lookup.qname_lookup.get(trimmed) {
        if let Some(&hit) = cands.iter().find(|c| c.repo_id != src.repo_id) {
            return Some(hit);
        }
    }

    // 2. Match sur dernier segment si suffisamment spécifique
    let tail = trimmed.rsplit([':', '.']).next().unwrap_or(trimmed);
    if let Some(Some(hit)) = lookup.unique_name_lookup.get(tail) {
        if hit.repo_id != src.repo_id {
            return Some(hit);
        }
    }

    // 3. Match sur préfixe de crate/package/repo dans un import ou appel qualifié (`crate_b::foo`, `@org/pkg-b/...`)
    let head = trimmed
        .trim_start_matches('@')
        .split([':', '/', '.'])
        .find(|seg| seg.len() >= 4)
        .map(str::to_ascii_lowercase);
    if let Some(h) = head {
        if let Some(target_repo) = lookup.repo_aliases.get(&h) {
            if target_repo != &src.repo_id {
                if let Some(mod_id) = lookup.repo_root_module.get(target_repo.as_str()) {
                    return lookup.sym_by_id.get(mod_id).copied();
                }
            }
        }
    }

    None
}

impl CodeGraphEngine {
    /// Calcule l'onde d'impact bidirectionnelle par distance de saut (`hop 1 -> depth`)
    /// pour animer la propagation (*Blast-Radius Wavefront*).
    pub fn blast_radius(
        &self,
        project_id: &str,
        symbol_id: Option<i64>,
        target: Option<&str>,
        max_depth: usize,
        limit: usize,
    ) -> Result<BlastRadiusReport, CodeGraphError> {
        let depth_cap = max_depth.clamp(1, 4);
        let item_cap = limit.clamp(1, 350);

        let root = if let Some(sid) = symbol_id {
            self.load_symbol_by_id(project_id, sid)?
        } else if let Some(tgt) = target.map(str::trim).filter(|s| !s.is_empty()) {
            let exact = self.get_symbol(project_id, tgt, None, 5)?;
            if let Some(first) = exact.into_iter().next() {
                first
            } else {
                self.search_symbols(project_id, tgt, None, 1)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        CodeGraphError::InvalidInput(format!(
                            "symbole '{tgt}' introuvable dans le projet '{project_id}'"
                        ))
                    })?
            }
        } else {
            return Err(CodeGraphError::InvalidInput(
                "fournissez 'symbol_id' ou 'target'".to_string(),
            ));
        };

        let mut upstream = Vec::new();
        let mut downstream = Vec::new();
        let mut tests = Vec::new();
        let mut wave_edges = Vec::new();

        self.db.with_conn(|conn| {
            let mut visited_up: HashSet<i64> = HashSet::new();
            visited_up.insert(root.id);
            let mut q_up: VecDeque<(i64, String, String, usize)> = VecDeque::new();
            q_up.push_back((root.id, root.name.clone(), root.qualified_name.clone(), 0));

            let mut stmt_in = conn
                .prepare_cached(
                    "SELECT e.kind, s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                            s.name, s.qualified_name, s.signature, s.visibility,
                            s.start_line, s.end_line, s.doc_comment
                     FROM code_edges e
                     JOIN code_symbols s ON s.id = e.src_symbol_id
                     JOIN code_files f ON f.id = s.file_id
                     WHERE e.project_id = ?1
                       AND e.kind IN ('calls', 'tests', 'implements', 'extends', 'uses_type')
                       AND (e.dst_symbol_id = ?2 OR (e.dst_symbol_id IS NULL AND e.confidence != 'ambiguous' AND (e.dst_target = ?3 OR e.dst_target = ?4)))
                     UNION ALL
                     SELECT cx.kind, s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                            s.name, s.qualified_name, s.signature, s.visibility,
                            s.start_line, s.end_line, s.doc_comment
                     FROM code_cross_edges cx
                     JOIN code_symbols s ON s.id = cx.src_symbol_id
                     JOIN code_files f ON f.id = s.file_id
                     WHERE cx.project_id = ?1 AND cx.dst_symbol_id = ?2
                     LIMIT 60",
                )
                .map_err(StorageError::from)?;

            while let Some((cur_id, cur_name, cur_qname, hop)) = q_up.pop_front() {
                if hop >= depth_cap || upstream.len() + tests.len() >= item_cap {
                    break;
                }
                let rows = stmt_in
                    .query_map(params![project_id, cur_id, cur_name, cur_qname], |r| {
                        let kind_raw: String = r.get(0)?;
                        let sym = map_sym_offset(r, 1)?;
                        Ok((kind_raw, sym))
                    })
                    .map_err(StorageError::from)?;
                for row in rows {
                    let (ek_raw, caller_sym) = row.map_err(StorageError::from)?;
                    if !visited_up.insert(caller_sym.id) {
                        continue;
                    }
                    let next_hop = hop + 1;
                    let is_test = ek_raw == EdgeKind::Tests.as_str()
                        || caller_sym.name.starts_with("test_")
                        || caller_sym.name.starts_with("Test")
                        || caller_sym.file_path.contains("/tests/")
                        || caller_sym.file_path.starts_with("tests/");
                    let dir = if is_test { "test" } else { "upstream" };
                    wave_edges.push(BlastEdge {
                        source: caller_sym.id,
                        target: cur_id,
                        kind: ek_raw.clone(),
                        direction: dir.to_string(),
                        hop: next_hop,
                    });
                    if is_test {
                        tests.push(BlastNode {
                            symbol: caller_sym,
                            hop: next_hop,
                            direction: "test".to_string(),
                            via_edge_kind: ek_raw,
                            parent_id: cur_id,
                        });
                    } else {
                        let cid = caller_sym.id;
                        let cname = caller_sym.name.clone();
                        let cqname = caller_sym.qualified_name.clone();
                        upstream.push(BlastNode {
                            symbol: caller_sym,
                            hop: next_hop,
                            direction: "upstream".to_string(),
                            via_edge_kind: ek_raw,
                            parent_id: cur_id,
                        });
                        q_up.push_back((cid, cname, cqname, next_hop));
                    }
                    if upstream.len() + tests.len() >= item_cap {
                        break;
                    }
                }
            }

            // BFS Downstream (dépendances appelées par `root`)
            let mut visited_down: HashSet<i64> = HashSet::new();
            visited_down.insert(root.id);
            let mut q_down: VecDeque<(i64, usize)> = VecDeque::new();
            q_down.push_back((root.id, 0));

            let mut stmt_out = conn
                .prepare_cached(
                    "SELECT e.kind, d.id, d.project_id, d.repo_id, df.path, df.language, d.kind,
                            d.name, d.qualified_name, d.signature, d.visibility,
                            d.start_line, d.end_line, d.doc_comment
                     FROM code_edges e
                     JOIN code_symbols d ON d.id = e.dst_symbol_id
                     JOIN code_files df ON df.id = d.file_id
                     WHERE e.project_id = ?1 AND e.src_symbol_id = ?2
                       AND e.kind IN ('calls', 'implements', 'extends', 'uses_type')
                     UNION ALL
                     SELECT cx.kind, d.id, d.project_id, d.repo_id, df.path, df.language, d.kind,
                            d.name, d.qualified_name, d.signature, d.visibility,
                            d.start_line, d.end_line, d.doc_comment
                     FROM code_cross_edges cx
                     JOIN code_symbols d ON d.id = cx.dst_symbol_id
                     JOIN code_files df ON df.id = d.file_id
                     WHERE cx.project_id = ?1 AND cx.src_symbol_id = ?2
                     LIMIT 60",
                )
                .map_err(StorageError::from)?;

            while let Some((cur_id, hop)) = q_down.pop_front() {
                if hop >= depth_cap || downstream.len() >= item_cap {
                    break;
                }
                let rows = stmt_out
                    .query_map(params![project_id, cur_id], |r| {
                        let kind_raw: String = r.get(0)?;
                        let sym = map_sym_offset(r, 1)?;
                        Ok((kind_raw, sym))
                    })
                    .map_err(StorageError::from)?;
                for row in rows {
                    let (ek_raw, callee_sym) = row.map_err(StorageError::from)?;
                    if !visited_down.insert(callee_sym.id) {
                        continue;
                    }
                    let next_hop = hop + 1;
                    wave_edges.push(BlastEdge {
                        source: cur_id,
                        target: callee_sym.id,
                        kind: ek_raw.clone(),
                        direction: "downstream".to_string(),
                        hop: next_hop,
                    });
                    let nid = callee_sym.id;
                    downstream.push(BlastNode {
                        symbol: callee_sym,
                        hop: next_hop,
                        direction: "downstream".to_string(),
                        via_edge_kind: ek_raw,
                        parent_id: cur_id,
                    });
                    q_down.push_back((nid, next_hop));
                    if downstream.len() >= item_cap {
                        break;
                    }
                }
            }

            Ok::<_, CodeGraphError>(())
        })?;

        let mut repo_map: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
        for n in &upstream {
            repo_map.entry(n.symbol.repo_id.clone()).or_default().0 += 1;
        }
        for n in &downstream {
            repo_map.entry(n.symbol.repo_id.clone()).or_default().1 += 1;
        }
        for n in &tests {
            repo_map.entry(n.symbol.repo_id.clone()).or_default().2 += 1;
        }
        let summary_by_repo = repo_map
            .into_iter()
            .map(|(repo_id, (u, d, t))| BlastRepoImpact {
                repo_id,
                upstream_count: u,
                downstream_count: d,
                test_count: t,
            })
            .collect();

        Ok(BlastRadiusReport {
            project_id: project_id.to_string(),
            root,
            max_depth: depth_cap,
            upstream,
            downstream,
            tests,
            wave_edges,
            summary_by_repo,
        })
    }

    fn load_symbol_by_id(
        &self,
        project_id: &str,
        symbol_id: i64,
    ) -> Result<CodeSymbol, CodeGraphError> {
        let _ = self.require_project(project_id)?;
        self.db.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT s.id, s.project_id, s.repo_id, f.path, f.language, s.kind,
                            s.name, s.qualified_name, s.signature, s.visibility,
                            s.start_line, s.end_line, s.doc_comment
                     FROM code_symbols s
                     JOIN code_files f ON f.id = s.file_id
                     WHERE s.project_id = ?1 AND s.id = ?2
                     LIMIT 1",
                )
                .map_err(StorageError::from)?;
            stmt.query_row(params![project_id, symbol_id], |r| map_sym_offset(r, 0))
                .map_err(|_| {
                    CodeGraphError::InvalidInput(format!(
                        "symbole id={symbol_id} introuvable dans '{project_id}'"
                    ))
                })
        })
    }
}

fn map_sym_offset(row: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<CodeSymbol> {
    let kind_raw: String = row.get(offset + 5)?;
    let kind = SymbolKind::from_str_slug(&kind_raw).unwrap_or(SymbolKind::Function);
    Ok(CodeSymbol {
        id: row.get(offset)?,
        project_id: row.get(offset + 1)?,
        repo_id: row.get(offset + 2)?,
        file_path: row.get(offset + 3)?,
        language: row.get(offset + 4)?,
        kind,
        name: row.get(offset + 6)?,
        qualified_name: row.get(offset + 7)?,
        signature: row.get(offset + 8)?,
        visibility: row.get(offset + 9)?,
        start_line: row.get(offset + 10)?,
        end_line: row.get(offset + 11)?,
        doc_comment: row.get(offset + 12)?,
    })
}

/// Détection déterministe de dérive Code <-> Vaults Obsidian (repli lexical sans vecteurs
/// ou en complément de la détection vectorielle).
pub fn detect_lexical_code_doc_drift(
    project_id: &str,
    symbols: &[(&CodeSymbol, usize)],
    vault_notes: &[(String, String, String, String)], // (vault_id, path, title, body)
) -> SemanticDriftReport {
    let mut known_names: HashSet<String> = HashSet::with_capacity(symbols.len());
    let mut sym_tokens: Vec<(usize, HashSet<String>)> = Vec::with_capacity(symbols.len());
    for (idx, (sym, _deg)) in symbols.iter().enumerate() {
        known_names.insert(sym.name.to_ascii_lowercase());
        known_names.insert(sym.qualified_name.to_ascii_lowercase());
        if let Some(fname) = Path::new(&sym.file_path)
            .file_name()
            .and_then(|f| f.to_str())
        {
            known_names.insert(fname.to_ascii_lowercase());
        }
        let mut tset: HashSet<String> = tokenize_identifier_text(&sym.qualified_name)
            .into_iter()
            .collect();
        for t in tokenize_identifier_text(&sym.file_path) {
            tset.insert(t);
        }
        sym_tokens.push((idx, tset));
    }

    let mut twins: Vec<SemanticTwin> = Vec::new();
    let mut orphan_docs: Vec<OrphanDocEntry> = Vec::new();
    let mut code_best: Vec<f32> = vec![0.0_f32; symbols.len()];
    let mut linked_docs = 0usize;

    for (vault_id, note_path, heading, body) in vault_notes {
        let mut doc_toks: HashSet<String> = tokenize_identifier_text(heading).into_iter().collect();
        for t in tokenize_identifier_text(note_path) {
            doc_toks.insert(t);
        }
        for t in tokenize_identifier_text(body).into_iter().take(60) {
            doc_toks.insert(t);
        }

        let mut best_sym_idx: Option<usize> = None;
        let mut best_sim = 0.0_f32;
        let body_lower = body.to_ascii_lowercase();

        for (s_idx, s_toks) in &sym_tokens {
            let Some((sym, _)) = symbols.get(*s_idx) else {
                continue;
            };
            let explicit_hit =
                sym.name.len() >= 6 && body_lower.contains(&sym.name.to_ascii_lowercase());
            let inter = doc_toks.intersection(s_toks).count();
            let union = doc_toks.len() + s_toks.len() - inter;
            let jaccard = if union > 0 {
                (inter as f32) / (union as f32)
            } else {
                0.0
            };
            let sim = if explicit_hit {
                (0.62 + jaccard * 0.35).min(0.98)
            } else {
                (jaccard * 1.65).min(0.92)
            };
            if sim > best_sim {
                best_sim = sim;
                best_sym_idx = Some(*s_idx);
            }
            if let Some(slot) = code_best.get_mut(*s_idx) {
                if sim > *slot {
                    *slot = sim;
                }
            }
        }

        let stale_refs = extract_backtick_code_refs(body, &known_names);
        if best_sim >= 0.28 {
            linked_docs += 1;
            if let Some(s_idx) = best_sym_idx {
                if let Some((sym, _)) = symbols.get(s_idx) {
                    twins.push(SemanticTwin {
                        symbol_id: sym.id,
                        repo_id: sym.repo_id.clone(),
                        qualified_name: sym.qualified_name.clone(),
                        file_path: sym.file_path.clone(),
                        vault_id: vault_id.clone(),
                        note_path: note_path.clone(),
                        heading: heading.clone(),
                        similarity: (best_sim * 1000.0).round() / 1000.0,
                        match_kind: "lexical".to_string(),
                    });
                }
            }
        }
        if best_sim < 0.25 || !stale_refs.is_empty() {
            orphan_docs.push(OrphanDocEntry {
                vault_id: vault_id.clone(),
                note_path: note_path.clone(),
                heading: heading.clone(),
                best_code_similarity: (best_sim * 1000.0).round() / 1000.0,
                stale_refs,
            });
        }
    }

    twins.sort_by(|a, b| b.similarity.total_cmp(&a.similarity));
    twins.truncate(60);
    orphan_docs.truncate(50);

    let mut undocumented_islands = Vec::new();
    let mut doc_covered_count = 0usize;
    for (idx, (sym, degree)) in symbols.iter().enumerate() {
        let best_sim = code_best.get(idx).copied().unwrap_or(0.0);
        let has_inline_doc = sym
            .doc_comment
            .as_deref()
            .is_some_and(|d| !d.trim().is_empty());
        if has_inline_doc || best_sim >= 0.30 {
            doc_covered_count += 1;
        } else if *degree >= 2 {
            undocumented_islands.push(UndocumentedIsland {
                symbol_id: sym.id,
                repo_id: sym.repo_id.clone(),
                name: sym.name.clone(),
                qualified_name: sym.qualified_name.clone(),
                file_path: sym.file_path.clone(),
                degree: *degree,
                best_doc_similarity: (best_sim * 1000.0).round() / 1000.0,
            });
        }
    }
    undocumented_islands.sort_by_key(|a| std::cmp::Reverse(a.degree));
    undocumented_islands.truncate(50);

    let code_pct = if symbols.is_empty() {
        0.0
    } else {
        ((doc_covered_count as f32) * 100.0 / (symbols.len() as f32) * 10.0).round() / 10.0
    };
    let docs_pct = if vault_notes.is_empty() {
        0.0
    } else {
        ((linked_docs as f32) * 100.0 / (vault_notes.len() as f32) * 10.0).round() / 10.0
    };

    SemanticDriftReport {
        project_id: project_id.to_string(),
        source: "lexical_fallback".to_string(),
        total_code_sampled: symbols.len(),
        total_docs_sampled: vault_notes.len(),
        code_documented_pct: code_pct,
        docs_linked_pct: docs_pct,
        twins,
        undocumented_islands,
        orphan_docs,
    }
}

/// Repère les identifiants entre backticks (`foo_bar`, `MyStruct`, `src/foo.rs`) absents du graphe AST.
pub fn extract_backtick_code_refs(body: &str, known_lower: &HashSet<String>) -> Vec<String> {
    let mut stale = BTreeSet::new();
    let mut rest = body;
    while let Some(open) = rest.find('`') {
        let Some(after) = rest.get(open + 1..) else {
            break;
        };
        let Some(close) = after.find('`') else {
            break;
        };
        if let Some(snippet) = after.get(..close) {
            let trimmed = snippet.trim();
            if trimmed.len() >= 6
                && trimmed.len() <= 64
                && !trimmed.contains(' ')
                && (trimmed.contains('_')
                    || trimmed.contains("::")
                    || trimmed.ends_with(".rs")
                    || trimmed.ends_with(".ts"))
            {
                let norm = trimmed.to_ascii_lowercase();
                let tail = norm.rsplit([':', '.']).next().unwrap_or(&norm);
                if !known_lower.contains(&norm) && !known_lower.contains(tail) {
                    stale.insert(trimmed.to_string());
                }
            }
        }
        rest = after.get(close + 1..).unwrap_or("");
        if stale.len() >= 8 {
            break;
        }
    }
    stale.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{analyze_cross_repo_bridges, extract_backtick_code_refs, CompactSymbol};
    use crate::storage::Database;

    #[test]
    fn resolves_cross_repo_targets_and_shared_contracts() {
        let db = Database::open_in_memory().expect("db");
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO projects (id, name, pack_id, pack_sha256, qdrant_prefix)
                 VALUES ('p1', 'P1', 'pack1', 'sha', 'trimtab_p1')",
                [],
            )?;
            conn.execute(
                "INSERT INTO code_files (id, project_id, repo_id, path, language, blob_sha)
                 VALUES (1, 'p1', 'repo-core', 'src/auth.rs', 'rust', 'a'),
                        (2, 'p1', 'repo-ui', 'src/client.ts', 'typescript', 'b')",
                [],
            )?;
            conn.execute(
                "INSERT INTO code_symbols (id, project_id, repo_id, file_id, kind, name, qualified_name, start_line, end_line)
                 VALUES (10, 'p1', 'repo-core', 1, 'function', 'verifyTokenSignature', 'src::auth::verifyTokenSignature', 1, 10),
                        (11, 'p1', 'repo-core', 1, 'struct', 'SharedSessionDto', 'src::auth::SharedSessionDto', 12, 20),
                        (20, 'p1', 'repo-ui', 2, 'function', 'loginWithJwt', 'src::client::loginWithJwt', 1, 12),
                        (21, 'p1', 'repo-ui', 2, 'interface', 'SharedSessionDto', 'src::client::SharedSessionDto', 14, 22)",
                [],
            )?;
            conn.execute(
                "INSERT INTO code_edges (project_id, repo_id, src_symbol_id, dst_symbol_id, dst_target, kind, line)
                 VALUES ('p1', 'repo-ui', 20, NULL, 'verifyTokenSignature', 'calls', 5)",
                [],
            )?;

            let syms = vec![
                CompactSymbol {
                    id: 10,
                    repo_id: "repo-core".into(),
                    kind: "function".into(),
                    name: "verifyTokenSignature".into(),
                    qualified_name: "src::auth::verifyTokenSignature".into(),
                    file_path: "src/auth.rs".into(),
                    has_doc: false,
                },
                CompactSymbol {
                    id: 11,
                    repo_id: "repo-core".into(),
                    kind: "struct".into(),
                    name: "SharedSessionDto".into(),
                    qualified_name: "src::auth::SharedSessionDto".into(),
                    file_path: "src/auth.rs".into(),
                    has_doc: false,
                },
                CompactSymbol {
                    id: 20,
                    repo_id: "repo-ui".into(),
                    kind: "function".into(),
                    name: "loginWithJwt".into(),
                    qualified_name: "src::client::loginWithJwt".into(),
                    file_path: "src/client.ts".into(),
                    has_doc: false,
                },
                CompactSymbol {
                    id: 21,
                    repo_id: "repo-ui".into(),
                    kind: "interface".into(),
                    name: "SharedSessionDto".into(),
                    qualified_name: "src::client::SharedSessionDto".into(),
                    file_path: "src/client.ts".into(),
                    has_doc: false,
                },
            ];

            let analysis = analyze_cross_repo_bridges(conn, "p1", &syms, 500).expect("bridges");
            assert!(!analysis.bridges.is_empty());
            assert!(analysis
                .cross_edges
                .iter()
                .any(|e| e.source == 20 && e.target == 10 && e.kind == "calls"));
            assert!(analysis
                .cross_edges
                .iter()
                .any(|e| e.kind == "shared_contract"));
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .expect("bridge check");
    }

    #[test]
    fn detects_stale_backtick_references() {
        let mut known = HashSet::new();
        known.insert("verify_token".to_string());
        let stale = extract_backtick_code_refs(
            "Voir `verify_token` et l'ancien `legacy_obsolete_handler` dans `old_module.rs`.",
            &known,
        );
        assert!(stale.contains(&"legacy_obsolete_handler".to_string()));
        assert!(!stale.contains(&"verify_token".to_string()));
    }
}
