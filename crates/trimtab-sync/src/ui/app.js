const $ = id => document.getElementById(id);
const CSRF_TOKEN = document.querySelector('meta[name="sync-token"]')?.content || "";

const state = {
  data: null,
  winTasks: [],
  winSupported: false,
  autostart: null,
  editingId: null,
  editingImportedFrom: null,
  filterKind: "all",
  sse: null
};

const HEALTH_META = {
  synced: ["ok", "À jour"],
  idle: ["", "Prêt"],
  syncing: ["gold", "Synchronisation…"],
  dirty: ["warn", "Modifications"],
  diverged: ["danger", "Divergé (D013)"],
  paused: ["", "En pause"],
  error: ["danger", "Erreur"],
  missing: ["danger", "Dossier absent"]
};

const MODE_LABEL = {
  auto_commit_push: "Auto commit & push",
  monitor_only: "Surveillance seule",
  fetch_only: "Fetch seul",
  pull_ff_only: "Pull fast-forward"
};

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
  }[c]));
}

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" });
}

function fmtInterval(secs) {
  const n = Number(secs || 0);
  if (n < 60) return `${n} s`;
  if (n % 3600 === 0) return `${n / 3600} h`;
  if (n % 60 === 0) return `${n / 60} min`;
  return `${Math.floor(n / 60)} min ${n % 60} s`;
}

function toast(msg, kind = "info") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $("toasts").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function api(path, opts = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  if (opts.method && opts.method !== "GET") {
    headers["X-Trimtab-Sync-Token"] = CSRF_TOKEN;
  }
  const resp = await fetch(path, Object.assign({}, opts, { headers }));
  const payload = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(payload.message || `Erreur HTTP ${resp.status}`);
  }
  return payload;
}

function setTab(name) {
  document.querySelectorAll("#mainTabs .tab").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll("main .view").forEach(v => v.classList.toggle("active", v.id === `view-${name}`));
  if (name === "windows") {
    loadWindowsPanel().catch(e => toast(e.message, "err"));
  } else if (name === "fleet") {
    refreshFleetPanel(false).catch(e => toast(e.message, "err"));
  }
}

async function loadState() {
  state.data = await api("/api/state");
  renderAll();
}

function renderAll() {
  const d = state.data;
  if (!d) return;
  $("metaSub").textContent = `v${d.version} • Config : ${d.config_path}`;
  $("tabTargetsCount").textContent = d.summary.total;
  $("btnGlobalPause").textContent = d.global_paused ? "Reprendre tout" : "Mettre en pause";
  $("btnGlobalPause").className = d.global_paused ? "btn gold" : "btn ghost";

  const fleetAlerts = Number(d.summary.fleet_alerts || 0);
  const tabFleet = $("tabFleetAlerts");
  if (tabFleet) {
    tabFleet.textContent = fleetAlerts;
    tabFleet.hidden = fleetAlerts === 0;
  }

  $("kpiGrid").innerHTML = `
    <div class="kpi"><div class="kpi-label">Cibles surveillées</div><div class="kpi-val">${d.summary.total}</div></div>
    <div class="kpi ok"><div class="kpi-label">À jour</div><div class="kpi-val">${d.summary.synced}</div></div>
    <div class="kpi gold"><div class="kpi-label">Modifiées / en cours</div><div class="kpi-val">${d.summary.dirty + d.summary.syncing}</div></div>
    <div class="kpi ${d.summary.alerts > 0 ? "alert" : ""}"><div class="kpi-label">Alertes / Divergences</div><div class="kpi-val">${d.summary.alerts}</div></div>
    <div class="kpi ${fleetAlerts > 0 ? "alert" : ""}"><div class="kpi-label">Alertes Bridge / Flotte</div><div class="kpi-val">${fleetAlerts}</div></div>`;

  renderTargets(d.targets || []);
  renderFleetList(d.fleet || [], d.remotes || []);
  renderRemoteSelect(d.remotes || []);
  renderRemotesList(d.remotes || []);
  renderHistory(d.history || []);
}

function renderTargets(targets) {
  const filtered = state.filterKind === "all" ? targets : targets.filter(t => t.kind === state.filterKind);
  if (!filtered.length) {
    $("targetsGrid").innerHTML = `
      <div class="empty" style="grid-column:1/-1">
        <strong>Aucune cible configurée pour le moment.</strong>
        <p class="muted">Ajoutez un Vault Obsidian (<code>--git-dir</code> hors cloud), un dépôt Git code, ou importez vos tâches planifiées Windows existantes depuis l'onglet « Tâches Windows ».</p>
      </div>`;
    return;
  }
  $("targetsGrid").innerHTML = filtered.map(t => {
    const rt = t.runtime || {};
    const snap = rt.snapshot || {};
    const [cls, label] = HEALTH_META[rt.health] || ["", rt.health || "inconnu"];
    const cardCls = ["diverged", "error", "missing"].includes(rt.health) ? "alert" : rt.health === "syncing" ? "syncing" : "";
    const kindBadge = t.kind === "vault" ? '<span class="badge accent">Vault Obsidian</span>' : '<span class="badge">Dépôt Git</span>';
    const watchBadge = t.watch_fs ? `<span class="badge ${rt.watcher_active ? "ok" : ""}">${rt.watcher_active ? "Watcher actif" : "Watcher inactif"} (${t.debounce_secs}s)</span>` : "";
    const gitBadges = [];
    if (snap.branch) gitBadges.push(`<span class="badge mono">${esc(snap.branch)}${snap.head_sha ? ` · ${esc(snap.head_sha.slice(0, 7))}` : ""}</span>`);
    if (snap.dirty_count > 0) gitBadges.push(`<span class="badge warn">${snap.dirty_count} fichier(s) modifié(s)</span>`);
    if (snap.ahead > 0) gitBadges.push(`<span class="badge gold">↑ ${snap.ahead}</span>`);
    if (snap.behind > 0) gitBadges.push(`<span class="badge warn">↓ ${snap.behind}</span>`);

    return `
      <article class="card ${cardCls}">
        <div class="between">
          <div>
            <div class="card-title">${esc(t.name)}</div>
            <div class="mono muted">${esc(t.id)}${t.project_id ? ` • projet ${esc(t.project_id)}` : ""}</div>
          </div>
          <span class="badge ${cls}">${esc(label)}</span>
        </div>
        <div class="card-path mono" title="${esc(t.work_tree)}">${esc(t.work_tree)}</div>
        ${t.git_dir ? `<div class="card-path mono" title="git-dir hors cloud">git-dir : ${esc(t.git_dir)}</div>` : ""}
        <div class="card-meta">
          ${kindBadge}
          <span class="badge">${esc(MODE_LABEL[t.mode] || t.mode)}</span>
          <span class="badge">Toutes les ${esc(fmtInterval(t.interval_secs))}</span>
          ${watchBadge}
          ${gitBadges.join("")}
        </div>
        <div class="card-msg">
          <div>${esc(rt.last_message || "Prêt")}</div>
          <div class="muted" style="font-size:11.5px;margin-top:3px">
            Dernière synchro : ${esc(fmtDate(rt.last_sync_at))}${rt.last_duration_ms != null ? ` (${rt.last_duration_ms} ms)` : ""}
            ${rt.remote_refresh_status ? ` • ${esc(rt.remote_refresh_status)}` : ""}
          </div>
        </div>
        <div class="card-actions">
          <button type="button" class="btn sm primary" data-sync="${esc(t.id)}">Synchroniser</button>
          <button type="button" class="btn sm ghost" data-pause="${esc(t.id)}" data-next-paused="${t.paused ? "0" : "1"}">${t.paused ? "Reprendre" : "Pause"}</button>
          <button type="button" class="btn sm ghost" data-edit="${esc(t.id)}">Régler</button>
          <button type="button" class="btn sm ghost" data-open-dir="${esc(t.id)}">Ouvrir dossier</button>
          <button type="button" class="btn sm ghost" data-logs="${esc(t.id)}">Détails</button>
          <button type="button" class="btn sm danger" data-del="${esc(t.id)}">Retirer</button>
        </div>
      </article>`;
  }).join("");
}

const FLEET_STATE_META = {
  compliant: ["ok", "Conforme"],
  grace_read_only: ["warn", "Lecture seule (bail expiré)"],
  locked: ["danger", "Verrouillé (bail expiré)"],
  revoked: ["danger", "Révoqué"],
  version_outdated: ["warn", "Mise à jour requise"],
  unmanaged: ["", "Autonome (non enrôlé)"]
};

function fmtLease(secs) {
  if (secs == null) return "—";
  const n = Number(secs);
  if (n <= 0) return "Expiré";
  if (n < 3600) return `${Math.ceil(n / 60)} min restantes`;
  const hours = Math.round(n / 3600);
  if (hours < 48) return `${hours} h restantes`;
  return `${Math.round(hours / 24)} j restants`;
}

function renderFleetList(items, remotes) {
  const box = $("fleetList");
  if (!box) return;
  if (!remotes.length) {
    box.innerHTML = `<div class="empty"><strong>Aucun serveur Trimtab configuré.</strong><p class="muted">Ajoutez votre instance locale (ex. <code>http://127.0.0.1:7420</code>) ou déportée dans l'onglet « Journal &amp; Trimtab distant » pour suivre sa conformité Bridge.</p></div>`;
    return;
  }
  if (!items.length) {
    box.innerHTML = '<div class="empty">Cliquez sur « ↻ Actualiser » pour interroger vos instances Trimtab.</div>';
    return;
  }
  box.innerHTML = items.map(f => {
    const [cls, label] = FLEET_STATE_META[f.compliance_state] || ["", f.compliance_state || "inconnu"];
    const cardCls = f.alert_level === "critical" ? "alert" : "";
    const badges = [];
    if (!f.reachable) {
      const errTxt = String(f.last_error || "");
      if (errTxt.includes("HTTP 404")) {
        badges.push('<span class="badge warn">Version &lt; v1.15.0 (Bridge absent)</span>');
      } else if (errTxt.includes("HTTP 401")) {
        badges.push('<span class="badge warn">Auth OIDC / jeton requis</span>');
      } else {
        badges.push('<span class="badge danger">Injoignable</span>');
      }
    } else {
      badges.push(`<span class="badge ${cls}">${esc(label)}</span>`);
      if (f.managed && f.fleet_id) badges.push(`<span class="badge accent">flotte ${esc(f.fleet_id)}</span>`);
      if (f.managed && f.policy_revision != null) badges.push(`<span class="badge mono">rév. ${esc(f.policy_revision)}</span>`);
      if (f.expiring_soon) badges.push(`<span class="badge warn">Bail : ${esc(fmtLease(f.lease_remaining_secs))}</span>`);
      if (f.signed_license_active) badges.push(`<span class="badge gold">Licence signée Ed25519${f.license_licensee ? ` · ${esc(f.license_licensee)}` : ""}</span>`);
      else if (f.license_edition) badges.push(`<span class="badge">Édition ${esc(f.license_edition)}</span>`);
      if (f.update_available && f.latest_version) badges.push(`<span class="badge gold">MAJ v${esc(f.latest_version)} disponible</span>`);
    }
    return `
      <article class="card ${cardCls}">
        <div class="between">
          <div>
            <div class="card-title">${esc(f.remote_name)}</div>
            <div class="mono muted">${esc(f.remote_url)}${f.instance_id ? ` • ${esc(f.instance_id)}` : ""}</div>
          </div>
          <button type="button" class="btn sm ghost" data-refresh-fleet="${esc(f.remote_id)}">↻ Vérifier</button>
        </div>
        <div class="card-meta">${badges.join("")}</div>
        ${f.alert_summary ? `<div class="notice warn" style="margin-top:8px">${esc(f.alert_summary)}</div>` : ""}
        ${!f.reachable && f.last_error ? `<div class="notice warn" style="margin-top:8px">${esc(f.last_error)}</div>` : ""}
        <div class="muted" style="font-size:11.5px;margin-top:6px">
          Vérifié : ${esc(fmtDate(f.checked_at))}${f.expires_at ? ` • Bail jusqu'au ${esc(fmtDate(f.expires_at))}` : ""}${f.restrictions_count ? ` • ${f.restrictions_count} règle(s)/restriction(s)` : ""}${f.reachable && f.last_error ? ` • ${esc(f.last_error)}` : ""}
        </div>
      </article>`;
  }).join("");
}

async function refreshFleetPanel(showToast = true, remoteId = null) {
  const res = await api("/api/fleet/refresh", {
    method: "POST",
    body: JSON.stringify(remoteId ? { remote_id: remoteId } : {})
  });
  if (res.state) {
    state.data = res.state;
    renderAll();
  }
  if (showToast) toast("État Trimtab Bridge actualisé", "ok");
}

function buildEnrollPayload(dryRun) {
  return {
    bridge_url: $("eBridgeUrl").value.trim(),
    token: $("eToken").value.trim(),
    db_path: $("eDbPath").value.trim() || null,
    key_file: $("eKeyFile").value.trim() || null,
    dry_run: Boolean(dryRun),
    allow_insecure_loopback_http: $("eInsecureLoopback").checked
  };
}

function renderEnrollResult(res) {
  const box = $("enrollOutput");
  if (!box) return;
  box.innerHTML = `
    <div class="notice ${res.ok ? "ok" : "warn"}">
      <div><strong>${esc(res.summary)}</strong></div>
      <div class="mono" style="margin-top:8px;word-break:break-all;font-size:12px">${esc(res.enroll_command)}</div>
      <div style="margin-top:8px">
        <button type="button" class="btn sm gold" data-copy-enroll="${esc(res.enroll_command)}">Copier la commande</button>
      </div>
    </div>`;
}

function renderRemoteSelect(remotes) {
  const sel = $("fRemoteServer");
  const cur = sel.value;
  sel.innerHTML = '<option value="">— Aucun (ou premier serveur configuré) —</option>' +
    remotes.map(r => `<option value="${esc(r.id)}">${esc(r.name)} (${esc(r.url)})</option>`).join("");
  if (cur && remotes.some(r => r.id === cur)) sel.value = cur;
}

function renderRemotesList(remotes) {
  if (!remotes.length) {
    $("remotesList").innerHTML = '<div class="empty">Aucun serveur Trimtab déporté configuré.</div>';
    return;
  }
  $("remotesList").innerHTML = remotes.map(r => `
    <div class="card">
      <div class="between">
        <div>
          <div class="card-title">${esc(r.name)}</div>
          <div class="mono muted">${esc(r.url)}${r.oidc_secret_env ? ` • OIDC ${esc(r.oidc_secret_env)}` : ""}${r.token_env ? ` • ${esc(r.token_env)}` : ""}</div>
        </div>
        <div class="row">
          <button type="button" class="btn sm primary" data-discover-remote="${esc(r.id)}">Tester &amp; Découvrir</button>
          <button type="button" class="btn sm danger" data-del-remote="${esc(r.id)}">Supprimer</button>
        </div>
      </div>
      <div id="remoteProj-${esc(r.id)}" style="margin-top:8px"></div>
    </div>`).join("");
}

function renderHistory(history) {
  $("historyMeta").textContent = `${history.length} événement(s) récent(s)`;
  if (!history.length) {
    $("historyList").innerHTML = '<div class="empty">Aucune synchronisation enregistrée pour le moment.</div>';
    return;
  }
  $("historyList").innerHTML = history.map(h => {
    const [cls, label] = HEALTH_META[h.health] || ["", h.health];
    const tags = [
      h.committed ? '<span class="badge accent">commit</span>' : "",
      h.pushed ? '<span class="badge ok">push</span>' : "",
      h.pulled ? '<span class="badge gold">pull</span>' : ""
    ].join("");
    return `
      <div class="hist-row">
        <div class="between">
          <strong>${esc(h.target_name)}</strong>
          <div class="row">${tags}<span class="badge ${cls}">${esc(label)}</span></div>
        </div>
        <div style="font-size:12.5px;margin-top:4px">${esc(h.message)}</div>
        <div class="muted" style="font-size:11.5px;margin-top:3px">${esc(fmtDate(h.timestamp))} • déclencheur : ${esc(h.trigger)} • ${h.duration_ms} ms</div>
      </div>`;
  }).join("");
}

function syncKindFormVisibility() {
  const isVault = $("fKind").value === "vault";
  $("fGitDirWrap").style.display = isVault ? "flex" : "flex";
  $("fGitDir").required = isVault;
  if (!state.editingId) {
    $("fMode").value = isVault ? "auto_commit_push" : "monitor_only";
    $("fInterval").value = isVault ? "600" : "300";
  }
}

function resetTargetForm() {
  state.editingId = null;
  state.editingImportedFrom = null;
  $("editorTitle").textContent = "Nouvelle cible de synchronisation";
  $("targetForm").reset();
  $("fId").disabled = false;
  $("fKind").value = "vault";
  $("fMode").value = "auto_commit_push";
  $("fRemote").value = "origin";
  $("fBranch").value = "main";
  $("fInterval").value = "600";
  $("fDebounce").value = "15";
  $("fWatchFs").checked = true;
  $("fNotifyRefresh").checked = true;
  $("fPaused").checked = false;
  syncKindFormVisibility();
}

function loadTargetIntoForm(id) {
  const hit = (state.data?.targets || []).find(t => t.id === id);
  if (!hit) return;
  state.editingId = id;
  state.editingImportedFrom = hit.imported_from_task || null;
  $("editorTitle").textContent = `Régler « ${hit.name} »`;
  $("fKind").value = hit.kind;
  $("fId").value = hit.id;
  $("fId").disabled = true;
  $("fName").value = hit.name;
  $("fMode").value = hit.mode;
  $("fWorkTree").value = hit.work_tree;
  $("fGitDir").value = hit.git_dir || "";
  $("fRemote").value = hit.remote || "origin";
  $("fBranch").value = hit.branch || "main";
  $("fInterval").value = hit.interval_secs || 600;
  $("fDebounce").value = hit.debounce_secs || 15;
  $("fRemoteServer").value = hit.remote_server_id || "";
  $("fProjectId").value = hit.project_id || "";
  $("fVaultId").value = hit.vault_id || "";
  $("fWatchFs").checked = Boolean(hit.watch_fs);
  $("fNotifyRefresh").checked = Boolean(hit.notify_remote_refresh);
  $("fPaused").checked = Boolean(hit.paused);
  syncKindFormVisibility();
  setTab("editor");
}

async function loadWindowsPanel() {
  const [auto, tasksRes] = await Promise.all([
    api("/api/windows/autostart"),
    api("/api/windows/tasks")
  ]);
  state.autostart = auto;
  state.winSupported = Boolean(tasksRes.supported);
  state.winTasks = tasksRes.tasks || [];

  const btn = $("btnToggleAutostart");
  $("autostartDetail").textContent = auto.detail;
  if (!auto.supported) {
    btn.disabled = true;
    btn.textContent = "Windows uniquement";
  } else {
    btn.disabled = false;
    btn.textContent = auto.enabled ? "Désactiver démarrage auto" : "Activer démarrage auto";
    btn.className = auto.enabled ? "btn ghost" : "btn primary";
  }

  const badge = $("tabWinCount");
  const activeLegacy = state.winTasks.filter(t => t.state !== "Disabled").length;
  badge.hidden = activeLegacy === 0;
  badge.textContent = String(activeLegacy);

  if (!state.winSupported) {
    $("winTasksList").innerHTML = '<div class="empty">La migration des tâches planifiées Windows est disponible lorsque Trimtab Sync tourne sous Windows.</div>';
    return;
  }
  if (!state.winTasks.length) {
    $("winTasksList").innerHTML = '<div class="empty">Aucune ancienne tâche planifiée Windows <code>Trimtab*</code> détectée — votre poste est propre !</div>';
    return;
  }
  $("winTasksList").innerHTML = state.winTasks.map(t => `
    <div class="card">
      <div class="between">
        <div>
          <div class="card-title mono">${esc(t.task_name)}</div>
          <div class="muted" style="font-size:12px">
            État : <strong>${esc(t.state)}</strong>
            ${t.last_run_time ? ` • Dernier passage : ${esc(fmtDate(t.last_run_time))}` : ""}
          </div>
        </div>
        <div class="row">
          ${t.already_imported ? '<span class="badge ok">Importée</span>' : '<span class="badge warn">Non importée</span>'}
        </div>
      </div>
      ${t.detected_work_tree ? `<div class="card-path mono">work-tree : ${esc(t.detected_work_tree)}</div>` : ""}
      ${t.detected_git_dir ? `<div class="card-path mono">git-dir : ${esc(t.detected_git_dir)}</div>` : ""}
      ${t.script_path ? `<div class="card-path mono">script : ${esc(t.script_path)}</div>` : ""}
      <div class="card-actions" style="margin-top:10px">
        ${t.detected_work_tree ? `<button type="button" class="btn sm primary" data-win-import="${esc(t.task_name)}" data-disable="1">Importer &amp; désactiver l'ancienne tâche</button>` : ""}
        ${t.detected_work_tree ? `<button type="button" class="btn sm ghost" data-win-import="${esc(t.task_name)}" data-disable="0">Importer seulement</button>` : ""}
        ${t.state !== "Disabled" ? `<button type="button" class="btn sm ghost" data-win-disable="${esc(t.task_name)}">Désactiver</button>` : ""}
        <button type="button" class="btn sm danger" data-win-delete="${esc(t.task_name)}">Supprimer la tâche Windows</button>
      </div>
    </div>`).join("");
}

function openLogsModal(targetId) {
  const hit = (state.data?.targets || []).find(t => t.id === targetId);
  if (!hit) return;
  const rt = hit.runtime || {};
  const snap = rt.snapshot || {};
  $("logModalTitle").textContent = `${hit.name} (${hit.id})`;
  $("logModalBody").innerHTML = `
    <div class="stack">
      <div class="notice">
        <div><strong>Message :</strong> ${esc(rt.last_message || "—")}</div>
        <div class="muted">Remote : <code>${esc(snap.remote_url || "aucun")}</code> • Branche : <code>${esc(snap.branch || hit.branch)}</code> • HEAD : <code>${esc(snap.head_sha || "—")}</code></div>
      </div>
      ${rt.last_stderr ? `<div><strong>Sortie Git (identifiants masqués)</strong><pre>${esc(rt.last_stderr)}</pre></div>` : '<div class="muted">Aucune erreur stderr enregistrée.</div>'}
    </div>`;
  $("logModal").showModal();
}

function connectSse() {
  if (state.sse) state.sse.close();
  const es = new EventSource("/api/events");
  state.sse = es;
  const badge = $("liveBadge");
  const label = $("liveLabel");
  es.onopen = () => {
    badge.classList.add("on");
    label.textContent = "En direct";
  };
  es.onerror = () => {
    badge.classList.remove("on");
    label.textContent = "Reconnexion…";
  };
  const onEvt = () => { loadState().catch(() => {}); };
  ["state_changed", "sync_started", "sync_finished", "config_updated"].forEach(ev => es.addEventListener(ev, onEvt));
}

/* Events */
$("mainTabs").addEventListener("click", e => {
  const tab = e.target.closest(".tab");
  if (tab) setTab(tab.dataset.tab);
});
$("btnQuickAdd").addEventListener("click", () => { resetTargetForm(); setTab("editor"); });
$("btnResetForm").addEventListener("click", resetTargetForm);
$("btnCancelEdit").addEventListener("click", () => { resetTargetForm(); setTab("dashboard"); });
$("fKind").addEventListener("change", syncKindFormVisibility);
$("filterKind").addEventListener("change", e => {
  state.filterKind = e.target.value;
  renderTargets(state.data?.targets || []);
});
$("btnCloseModal").addEventListener("click", () => $("logModal").close());
$("btnRefreshWinTasks").addEventListener("click", () => loadWindowsPanel().then(() => toast("Planificateur analysé", "ok")).catch(e => toast(e.message, "err")));

$("btnTheme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("trimtab-sync-theme", next); } catch {}
});

$("btnSyncAll").addEventListener("click", async () => {
  try {
    toast("Synchronisation globale lancée…");
    await api("/api/sync-all", { method: "POST", body: "{}" });
    await loadState();
    toast("Toutes les cibles actives ont été synchronisées", "ok");
  } catch (e) { toast(e.message, "err"); }
});

$("btnGlobalPause").addEventListener("click", async () => {
  try {
    const next = !Boolean(state.data?.global_paused);
    await api("/api/global-pause", { method: "POST", body: JSON.stringify({ paused: next }) });
    await loadState();
    toast(next ? "Synchronisation globale en pause" : "Synchronisation globale reprise", "ok");
  } catch (e) { toast(e.message, "err"); }
});

$("btnToggleAutostart").addEventListener("click", async () => {
  if (!state.autostart?.supported) return;
  try {
    const next = !Boolean(state.autostart.enabled);
    await api("/api/windows/autostart", { method: "POST", body: JSON.stringify({ enabled: next }) });
    await loadWindowsPanel();
    toast(next ? "Démarrage automatique Windows activé" : "Démarrage automatique Windows désactivé", "ok");
  } catch (e) { toast(e.message, "err"); }
});

$("targetForm").addEventListener("submit", async e => {
  e.preventDefault();
  const payload = {
    id: $("fId").value.trim(),
    name: $("fName").value.trim(),
    kind: $("fKind").value,
    work_tree: $("fWorkTree").value.trim(),
    git_dir: $("fGitDir").value.trim() || null,
    remote: $("fRemote").value.trim() || "origin",
    branch: $("fBranch").value.trim() || "main",
    mode: $("fMode").value,
    interval_secs: Number($("fInterval").value || 600),
    watch_fs: $("fWatchFs").checked,
    debounce_secs: Number($("fDebounce").value || 15),
    paused: $("fPaused").checked,
    project_id: $("fProjectId").value.trim() || null,
    remote_server_id: $("fRemoteServer").value.trim() || null,
    vault_id: $("fVaultId").value.trim() || null,
    notify_remote_refresh: $("fNotifyRefresh").checked,
    imported_from_task: state.editingImportedFrom
  };
  try {
    if (state.editingId) {
      await api(`/api/targets/${encodeURIComponent(state.editingId)}`, { method: "PUT", body: JSON.stringify(payload) });
      toast(`Cible « ${payload.name} » mise à jour`, "ok");
    } else {
      await api("/api/targets", { method: "POST", body: JSON.stringify(payload) });
      toast(`Cible « ${payload.name} » ajoutée`, "ok");
    }
    resetTargetForm();
    await loadState();
    setTab("dashboard");
  } catch (err) { toast(err.message, "err"); }
});

$("btnRefreshFleet")?.addEventListener("click", () => {
  refreshFleetPanel(true).catch(e => toast(e.message, "err"));
});

$("enrollForm")?.addEventListener("submit", async e => {
  e.preventDefault();
  try {
    const res = await api("/api/fleet/enroll", {
      method: "POST",
      body: JSON.stringify(buildEnrollPayload(false))
    });
    $("eToken").value = "";
    renderEnrollResult(res);
    toast(res.summary, "ok");
    await refreshFleetPanel(false).catch(() => {});
  } catch (err) {
    toast(err.message, "err");
  }
});

$("btnPreviewEnrollCmd")?.addEventListener("click", async () => {
  try {
    const res = await api("/api/fleet/enroll", {
      method: "POST",
      body: JSON.stringify(buildEnrollPayload(true))
    });
    renderEnrollResult(res);
    if (navigator.clipboard && res.enroll_command) {
      navigator.clipboard.writeText(res.enroll_command).then(
        () => toast("Commande trimtab enroll copiée", "ok"),
        () => toast("Commande générée ci-dessous", "ok")
      );
    } else {
      toast("Commande générée ci-dessous", "ok");
    }
  } catch (err) {
    toast(err.message, "err");
  }
});

$("remoteForm").addEventListener("submit", async e => {
  e.preventDefault();
  const payload = {
    id: $("rId").value.trim(),
    name: $("rName").value.trim(),
    url: $("rUrl").value.trim(),
    token_env: $("rTokenEnv").value.trim() || null,
    oidc_secret_env: $("rOidcSecretEnv")?.value.trim() || null,
    oidc_issuer: $("rOidcIssuer")?.value.trim() || null,
    oidc_scopes: $("rOidcScopes")?.value.trim() || null
  };
  try {
    await api("/api/remotes", { method: "POST", body: JSON.stringify(payload) });
    $("remoteForm").reset();
    await loadState();
    toast(`Serveur « ${payload.name} » enregistré`, "ok");
  } catch (err) { toast(err.message, "err"); }
});

document.addEventListener("click", async e => {
  const syncBtn = e.target.closest("[data-sync]");
  if (syncBtn) {
    const id = syncBtn.dataset.sync;
    try {
      await api(`/api/targets/${encodeURIComponent(id)}/sync`, { method: "POST", body: "{}" });
      await loadState();
      toast(`Cible '${id}' synchronisée`, "ok");
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const pauseBtn = e.target.closest("[data-pause]");
  if (pauseBtn) {
    const id = pauseBtn.dataset.pause;
    const paused = pauseBtn.dataset.nextPaused === "1";
    try {
      await api(`/api/targets/${encodeURIComponent(id)}/pause`, { method: "POST", body: JSON.stringify({ paused }) });
      await loadState();
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const editBtn = e.target.closest("[data-edit]");
  if (editBtn) { loadTargetIntoForm(editBtn.dataset.edit); return; }

  const openBtn = e.target.closest("[data-open-dir]");
  if (openBtn) {
    api(`/api/targets/${encodeURIComponent(openBtn.dataset.openDir)}/open`, { method: "POST", body: "{}" })
      .catch(err => toast(err.message, "err"));
    return;
  }

  const logBtn = e.target.closest("[data-logs]");
  if (logBtn) { openLogsModal(logBtn.dataset.logs); return; }

  const delBtn = e.target.closest("[data-del]");
  if (delBtn) {
    const id = delBtn.dataset.del;
    if (!window.confirm(`Retirer '${id}' de Trimtab Sync ? (Aucun fichier disque ni dépôt Git ne sera supprimé.)`)) return;
    try {
      await api(`/api/targets/${encodeURIComponent(id)}`, { method: "DELETE" });
      await loadState();
      toast(`Cible '${id}' retirée`, "ok");
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const delRem = e.target.closest("[data-del-remote]");
  if (delRem) {
    try {
      await api(`/api/remotes/${encodeURIComponent(delRem.dataset.delRemote)}`, { method: "DELETE" });
      await loadState();
      toast("Serveur distant supprimé", "ok");
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const discRem = e.target.closest("[data-discover-remote]");
  if (discRem) {
    const id = discRem.dataset.discoverRemote;
    const box = $(`remoteProj-${id}`);
    if (box) box.innerHTML = '<span class="muted">Interrogation du serveur…</span>';
    try {
      const res = await api(`/api/remotes/${encodeURIComponent(id)}/discover`, { method: "POST", body: "{}" });
      const projs = res.projects || [];
      if (box) {
        box.innerHTML = projs.length
          ? `<div class="row">${projs.map(p => `<span class="badge ${p.is_default ? "gold" : "ok"}">${esc(p.name)} (${esc(p.project_id)})</span>`).join("")}</div>`
          : '<span class="muted">Aucun projet retourné.</span>';
      }
      toast(`${projs.length} projet(s) détecté(s)`, "ok");
    } catch (err) {
      if (box) box.innerHTML = `<span class="badge danger">${esc(err.message)}</span>`;
      toast(err.message, "err");
    }
    return;
  }

  const winImp = e.target.closest("[data-win-import]");
  if (winImp) {
    const taskName = winImp.dataset.winImport;
    const disable = winImp.dataset.disable === "1";
    try {
      await api("/api/windows/tasks/import", {
        method: "POST",
        body: JSON.stringify({ task_name: taskName, disable_after_import: disable })
      });
      await Promise.all([loadState(), loadWindowsPanel()]);
      toast(`Tâche '${taskName}' importée dans Trimtab Sync`, "ok");
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const winDis = e.target.closest("[data-win-disable]");
  if (winDis) {
    const taskName = winDis.dataset.winDisable;
    try {
      await api(`/api/windows/tasks/${encodeURIComponent(taskName)}/disable`, { method: "POST", body: "{}" });
      await loadWindowsPanel();
      toast(`Tâche '${taskName}' désactivée`, "ok");
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const winDel = e.target.closest("[data-win-delete]");
  if (winDel) {
    const taskName = winDel.dataset.winDelete;
    if (!window.confirm(`Supprimer définitivement la tâche planifiée Windows '${taskName}' ?`)) return;
    try {
      await api(`/api/windows/tasks/${encodeURIComponent(taskName)}`, { method: "DELETE" });
      await loadWindowsPanel();
      toast(`Tâche Windows '${taskName}' supprimée`, "ok");
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const refFleet = e.target.closest("[data-refresh-fleet]");
  if (refFleet) {
    refreshFleetPanel(true, refFleet.dataset.refreshFleet).catch(err => toast(err.message, "err"));
    return;
  }

  const copyEnroll = e.target.closest("[data-copy-enroll]");
  if (copyEnroll) {
    const cmd = copyEnroll.dataset.copyEnroll || "";
    if (navigator.clipboard && cmd) {
      navigator.clipboard.writeText(cmd).then(
        () => toast("Commande copiée dans le presse-papiers", "ok"),
        () => toast("Copie indisponible : sélectionnez le texte manuellement", "err")
      );
    }
  }
});

/* Init */
try {
  const savedTheme = localStorage.getItem("trimtab-sync-theme");
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;
} catch {}
resetTargetForm();
loadState().then(() => {
  connectSse();
  if (state.data?.platform_windows) loadWindowsPanel().catch(() => {});
}).catch(e => toast(e.message, "err"));
