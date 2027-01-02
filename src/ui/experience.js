/* ============================================================================
   Trimtab V1.8.1 — Onboarding du premier lancement, Licence & confiance,
   rapports automatiques. Module ES branché sur window.trimtab (exposé par
   app.js) et sur les événements trimtab:ready / trimtab:view.
   ============================================================================ */
import { plural } from "/assets/math-viz.js";

const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

function readableActor(raw) {
  const s = String(raw || "").trim();
  if (!s) return "Inconnu";
  if (s === "local-admin") return "Administrateur local";
  if (s === "agent-local") return "Agent local";
  if (s === "system") return "Système";
  if (s === "oidc-user" || s === "oidc") return "Utilisateur connecté";
  if (/^\d{8,}@/.test(s)) {
    const local = s.split("@")[0];
    return `Compte (…${local.slice(-4)})`;
  }
  if (/^\d{8,}$/.test(s)
    || /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)
    || /^[a-z0-9_-]+\|[a-z0-9._-]{6,}$/i.test(s)) {
    return `Compte (…${s.slice(-4)})`;
  }
  return s;
}

const ICON = {
  lock: '<svg class="lock-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
  shield: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>',
  bug: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="7" y="7" width="10" height="13" rx="5"/><path d="M9 7a3 3 0 0 1 6 0M4 13h3M17 13h3M5 8l2 2M19 8l-2 2M5 19l2-2M19 19l-2-2"/></svg>',
  audit: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/></svg>',
  check: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6L9 17l-5-5"/></svg>',
  cross: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>',
  doc: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h4"/></svg>',
  mark: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3v18"/><path d="M12 7l6 5-6 5"/><path d="M6 10v4"/></svg>'
};

const SOURCE_LABEL = {
  core: "Module cœur",
  edition_mandatory: "Obligatoire en édition personnelle",
  edition_default: "Valeur par défaut de l'édition",
  admin_override: "Choix d'un administrateur",
  not_entitled: "Non inclus dans la licence"
};

const STATUS_BADGE = {
  verified: ["accent", "À publier"],
  published: ["ok", "Publié"],
  resolved: ["ok", "Résolu"],
  archived: ["", "Archivé"],
  duplicate: ["", "Doublon"],
  rejected: ["warn", "Refusé"]
};

/** Met une majuscule à la première lettre d'un critère renvoyé par le serveur. */
function sentence(text) {
  const s = String(text ?? "");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

const SEVERITY_LABEL = { low: "Faible", medium: "Moyenne", high: "Élevée", critical: "Critique" };

// Vues de l'interface portées par un module sous licence.
const VIEW_MODULE = { exec: "module.exec", repos: "module.forge", radar: "module.radar" };

const ONB_STEP_NAMES = ["Bienvenue", "Votre édition", "Rapport automatique", "Prêt"];
const UPDATE_DISMISS_KEY = "trimtab.update.dismissed";

const xp = { overview: null, reports: [], publicationMode: "agent", onbStep: 0, onbReplay: false, reportId: null, update: null };

function app() {
  return window.trimtab;
}

function fmtDate(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso ?? "") : d.toLocaleString("fr-FR", { dateStyle: "medium", timeStyle: "short" });
}

// Défense en profondeur : seul un lien GitHub en HTTPS peut devenir cliquable.
function githubUrl(url) {
  return typeof url === "string" && url.startsWith("https://github.com/") ? url : "";
}

function flagOf(key, ov = xp.overview) {
  return ov?.flags?.find(f => f.key === key);
}

function isReportingOn(ov = xp.overview) {
  return Boolean(flagOf("self_report.bugs", ov)?.enabled);
}

async function loadOverview() {
  xp.overview = await app().api("/v1/system/licence");
  renderEditionChip();
  markLicensedViews();
  return xp.overview;
}

async function loadReports() {
  const data = await app().api("/v1/system/reports?limit=30");
  xp.reports = data.reports || [];
  xp.publicationMode = data.publication_mode || "agent";
  return xp.reports;
}

async function copyText(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    app().toast(`${what} : copié dans le presse-papiers`, "ok");
  } catch {
    // Presse-papiers indisponible hors contexte sécurisé (HTTP sur le réseau local).
    app().toast("Copie automatique indisponible ici : sélectionnez le texte puis copiez-le", "err");
  }
}

function downloadText(filename, text) {
  const safeName = /^[\w.-]{1,80}$/.test(filename) ? filename : "rapport-trimtab.json";
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const link = Object.assign(document.createElement("a"), { href: url, download: safeName });
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function isUpdateDismissed(version) {
  try {
    return Boolean(version) && localStorage.getItem(UPDATE_DISMISS_KEY) === version;
  } catch {
    return false;
  }
}

function dismissUpdateVersion(version) {
  try {
    if (version) localStorage.setItem(UPDATE_DISMISS_KEY, version);
  } catch {
    // Stockage local indisponible (navigation privée stricte).
  }
}

async function loadUpdateCheck() {
  try {
    xp.update = await app().api("/v1/system/update-check");
    renderUpdatePill();
  } catch {
    xp.update = null;
  }
  return xp.update;
}

function renderUpdatePill() {
  const pill = $("updatePill");
  const label = $("updatePillLabel");
  const u = xp.update;
  if (!pill || !label) return;
  if (!u?.enabled || !u.update_available || !u.latest_version || isUpdateDismissed(u.latest_version)) {
    pill.hidden = true;
    return;
  }
  label.textContent = `v${u.latest_version} disponible`;
  pill.title = `Trimtab v${u.latest_version} est disponible (installée : v${u.current_version})`;
  pill.hidden = false;
}

function openUpdateDialog() {
  const dlg = $("updateDialog");
  const body = $("updateDialogBody");
  const u = xp.update;
  if (!dlg || !body || !u || !u.latest_version) return;
  const relUrl = githubUrl(u.release_url);
  const composeCmd = "docker compose pull && docker compose up -d";
  const helmCmd = "helm upgrade trimtab oci://ghcr.io/cloudtodoor/charts/trimtab -n trimtab --reset-then-reuse-values";
  $("updateDialogTitle").textContent = `Trimtab v${u.latest_version} est disponible`;
  body.innerHTML = `
    <div class="lic-meta">
      <span class="badge">Installée : v${esc(u.current_version)}</span>
      <span class="badge gold">Nouvelle : v${esc(u.latest_version)}</span>
      ${u.published_at ? `<span class="badge">Publiée le ${esc(fmtDate(u.published_at))}</span>` : ""}
    </div>
    <p class="xp-note">Une nouvelle version stable de Trimtab est publiée sur GitHub. Consultez les notes de version avant de mettre à jour votre instance (et le compagnon <code>trimtab-sync</code> si utilisé).</p>
    <section class="report-section">
      <h3>Mise à jour Docker Compose</h3>
      <div class="update-cmd-row">
        <code>${esc(composeCmd)}</code>
        <button type="button" class="xs" data-copy-update="compose">Copier</button>
      </div>
    </section>
    <section class="report-section">
      <h3>Mise à jour Helm (Kubernetes)</h3>
      <div class="update-cmd-row">
        <code>${esc(helmCmd)}</code>
        <button type="button" class="xs" data-copy-update="helm">Copier</button>
      </div>
    </section>
    <div class="update-actions">
      <button type="button" class="sm ghost" id="btnDismissUpdate">Masquer pour v${esc(u.latest_version)}</button>
      ${relUrl ? `<a class="btn-link" href="${esc(relUrl)}" target="_blank" rel="noopener noreferrer">Voir la release sur GitHub</a>` : ""}
    </div>`;
  body.querySelector('[data-copy-update="compose"]')?.addEventListener("click", () => copyText(composeCmd, "Commande Docker Compose"));
  body.querySelector('[data-copy-update="helm"]')?.addEventListener("click", () => copyText(helmCmd, "Commande Helm"));
  $("btnDismissUpdate")?.addEventListener("click", () => {
    dismissUpdateVersion(u.latest_version);
    renderUpdatePill();
    dlg.close();
    app().toast(`Notification masquée pour v${u.latest_version} (toujours visible dans Licence & confiance)`, "ok");
  });
  if (!dlg.open) dlg.showModal();
  $("updateDialogClose")?.focus();
}

function wireUpdateDialog() {
  const dlg = $("updateDialog");
  $("updatePill")?.addEventListener("click", openUpdateDialog);
  if (!dlg) return;
  $("updateDialogClose")?.addEventListener("click", () => dlg.close());
  dlg.addEventListener("click", ev => { if (ev.target === dlg) dlg.close(); });
}

/* ------------------------------------------------------------ Puce d'édition */
function renderEditionChip() {
  const chip = $("editionChip");
  const ov = xp.overview;
  if (!chip || !ov) return;
  const commercial = ov.edition === "commercial";
  const expired = ov.license_status === "expired";
  chip.hidden = false;
  chip.className = `edition-chip${commercial ? " commercial" : ""}`;
  chip.innerHTML = `${ICON.shield}<span>${commercial ? "Commerciale" : "Personnelle"}${expired ? " • expirée" : ""}</span>`;
  chip.title = `${ov.edition_label} — licence ${ov.license.verification === "signed" ? "signée" : "déclarée"}${expired ? ", expirée" : ""}`;
}

/* ------------------------------------------------- Modules hors licence (HTTP 402) */
function markLicensedViews() {
  for (const [view, key] of Object.entries(VIEW_MODULE)) {
    const state = flagOf(key);
    const unlicensed = Boolean(state) && !state.enabled;
    const nav = document.querySelector(`.nav-item[data-view="${view}"]`);
    if (nav) {
      nav.classList.toggle("unlicensed", unlicensed);
      nav.title = unlicensed ? "Module non inclus dans la licence" : "";
      let lock = nav.querySelector(".nav-lock");
      if (unlicensed && !lock) {
        lock = document.createElement("span");
        lock.className = "nav-lock";
        lock.innerHTML = `${ICON.lock}<span class="visually-hidden">Non inclus dans la licence</span>`;
        nav.appendChild(lock);
      } else if (!unlicensed) {
        lock?.remove();
      }
    }
    const section = $(`view-${view}`);
    let note = section?.querySelector(":scope > .module-note");
    if (section) {
      // Module hors licence : le contenu de la vue reste lisible mais n'est plus actionnable.
      section.classList.toggle("view-unlicensed", unlicensed);
      for (const child of section.children) {
        if (!child.classList.contains("module-note")) child.inert = unlicensed;
      }
    }
    if (unlicensed && section && !note) {
      note = document.createElement("div");
      note.className = "notice gold module-note";
      note.setAttribute("role", "note");
      note.innerHTML = `
        <div class="notice-text"><strong>${esc(state.label)} : module non inclus dans la licence.</strong>
          Ses routes et ses outils répondent « non inclus » (HTTP 402) tant que le droit « ${esc(state.entitlement)} » n'est pas accordé.</div>
        <button type="button" class="sm ghost">Voir la licence</button>`;
      note.querySelector("button").addEventListener("click", () => app().setView("licence"));
      section.prepend(note);
    } else if (!unlicensed) {
      note?.remove();
    }
  }
}

/* --------------------------------------------------------------- Onboarding */
function onboardingSteps(ov, replay) {
  const personal = ov.edition === "personal";
  const reportingOn = isReportingOn(ov);
  const isHuman = ov.viewer.role === "human";
  const repo = esc(ov.reporting.repository);
  const onb = ov.onboarding;

  const reportingCard = personal
    ? `<div class="onb-card mandatory">
         <h4>${ICON.lock} Condition de l'usage personnel gratuit</h4>
         <p>Quand l'agent qui utilise Trimtab détecte un bug <strong>dans Trimtab lui-même</strong>, il en fait un rapport automatique publié sur le dépôt public <a href="https://github.com/${repo}" target="_blank" rel="noopener noreferrer">${repo}</a>, avec votre identité GitHub. Cette option ne peut pas être désactivée dans l'édition personnelle.</p>
       </div>`
    : `<div class="onb-card">
         <h4>${ICON.shield} Édition commerciale : vous décidez</h4>
         <p>Le rapport automatique est <strong>${reportingOn ? "activé" : "désactivé par défaut"}</strong>. Seuls les membres du groupe <code>${esc(ov.viewer.admin_group)}</code> peuvent l'activer, depuis <em>Licence &amp; confiance</em>.</p>
       </div>`;

  let closing;
  if (replay) {
    closing = `<div class="onb-card"><p>${ICON.check} Conditions ${esc(onb.accepted_version)} acceptées le ${esc(fmtDate(onb.accepted_at))} par <strong title="${esc(onb.accepted_by)}">${esc(readableActor(onb.accepted_by))}</strong>.</p></div>`;
  } else if (!isHuman) {
    closing = `<div class="onb-card"><p>Seul un compte <strong>humain</strong> peut accepter ces conditions : un agent ne peut pas le faire à votre place. Passez en mode Humain (menu profil) ou connectez-vous avec un compte humain.</p></div>`;
  } else if (personal) {
    closing = `<label class="onb-accept" for="onbAcceptBox">
         <input type="checkbox" id="onbAcceptBox">
         <span>J'ai compris que le rapport automatique des bugs de Trimtab est <strong>obligatoire</strong> pour l'usage personnel gratuit, et que les failles de sécurité sont signalées <strong>en privé</strong>.</span>
       </label>`;
  } else {
    closing = "";
  }

  return [
    `<div class="onb-mark">${ICON.mark}</div>
     <div class="onb-eyebrow">Bienvenue • Trimtab ${esc(ov.version)}</div>
     <h2 class="onb-title" id="onbTitle">Le poste de pilotage <span class="grad">déterministe</span> de vos agents.</h2>
     <p class="onb-lead" id="onbLead">Protocoles, preuves, graphe de code et validations humaines au même endroit. Avant de commencer, deux minutes pour vous présenter votre édition et notre engagement qualité.</p>`,

    `<div class="onb-eyebrow">Votre édition</div>
     <h2 class="onb-title" id="onbTitle">${personal ? "Personnelle, <span class=\"grad\">gratuite</span>." : "Commerciale, <span class=\"grad\">sous licence</span>."}</h2>
     <p class="onb-lead" id="onbLead">${personal
        ? "Trimtab est gratuit pour un usage personnel et non commercial (PolyForm Noncommercial 1.0.0). En échange, votre agent aide à fiabiliser Trimtab pour tout le monde."
        : `Licence commerciale${ov.license.licensee ? ` au nom de <strong>${esc(ov.license.licensee)}</strong>` : ""}. Les options de partage restent sous le contrôle de vos administrateurs.`}</p>
     ${reportingCard}`,

    `<div class="onb-eyebrow">Rapport automatique</div>
     <h2 class="onb-title" id="onbTitle">Un bug détecté, <span class="grad">un rapport irréprochable</span>.</h2>
     <p class="onb-lead" id="onbLead">Rien ne part sans passer par trois contrôles. La publication se fait toujours avec <strong>votre</strong> identité GitHub : par votre agent, ou par l'instance si vous lui confiez votre propre jeton. Aucun jeton du mainteneur n'existe nulle part.</p>
     <div class="pillars">
       <div class="pillar"><div class="pillar-ico">${ICON.audit}</div><h4>Audité</h4><p>Secrets, adresses IP, noms d'hôte, e-mails et comptes masqués ; champs bornés.</p></div>
       <div class="pillar"><div class="pillar-ico">${ICON.check}</div><h4>Vérifié</h4><p>Étapes de reproduction exigées, version en service contrôlée, doublons et rafales écartés.</p></div>
       <div class="pillar"><div class="pillar-ico">${ICON.doc}</div><h4>Documenté</h4><p>Issue structurée sur <a href="https://github.com/${repo}/issues" target="_blank" rel="noopener noreferrer">${repo}</a>.</p></div>
     </div>
     <div class="onb-card">
       <h4>${ICON.shield} Faille de sécurité</h4>
       <p>Une vulnérabilité de Trimtab n'est <strong>jamais</strong> publiée en issue publique : elle est signalée en privé (GitHub Security Advisory), selon la <a href="${esc(githubUrl(ov.reporting.security_policy_url))}" target="_blank" rel="noopener noreferrer">politique de sécurité</a>.</p>
     </div>`,

    `<div class="onb-eyebrow">Prêt</div>
     <h2 class="onb-title" id="onbTitle">Tout est <span class="grad">en place</span>.</h2>
     <p class="onb-lead" id="onbLead">Vous retrouverez l'édition, les options et l'historique des rapports dans <strong>Licence &amp; confiance</strong>.</p>
     ${closing}`
  ];
}

function renderOnboarding() {
  const ov = xp.overview;
  const steps = onboardingSteps(ov, xp.onbReplay);
  const total = steps.length;
  const last = xp.onbStep === total - 1;
  const canAccept = ov.viewer.role === "human";

  // Une seule étape dans le DOM : le titre et le texte décrivent toujours le dialogue affiché.
  $("onbBody").innerHTML = `<section class="onb-step active">${steps[xp.onbStep]}</section>`;
  $("onbBody").scrollTop = 0;
  $("onbDots").innerHTML = steps.map((_, i) => `<span class="${i === xp.onbStep ? "on" : ""}"></span>`).join("");
  $("onbProgress").innerHTML = `Étape ${xp.onbStep + 1} sur ${total}<span class="visually-hidden"> : ${esc(ONB_STEP_NAMES[xp.onbStep] || "")}</span>`;
  $("onbBack").hidden = xp.onbStep === 0;

  const next = $("onbNext");
  next.textContent = !last ? "Continuer" : xp.onbReplay ? "Fermer" : "Commencer";
  next.className = last && !xp.onbReplay ? "gold" : "primary";
  const box = $("onbAcceptBox");
  const sync = () => { next.disabled = last && !xp.onbReplay && (!canAccept || Boolean(box && !box.checked)); };
  box?.addEventListener("change", sync);
  sync();
  $("onbLater").hidden = !(last && !xp.onbReplay && !canAccept);
}

async function finishOnboarding() {
  const dlg = $("onboardingDialog");
  if (xp.onbReplay) {
    dlg.close();
    return;
  }
  try {
    await app().api("/v1/system/onboarding/accept", {
      method: "POST",
      body: JSON.stringify({ terms_version: xp.overview.onboarding.terms_version })
    });
    dlg.close();
    app().toast("Bienvenue dans Trimtab", "ok");
    await loadOverview();
    renderTrustBanner();
    if (document.querySelector("#view-licence.active")) renderLicenceView();
  } catch (e) {
    app().toast(e.message, "err");
  }
}

function openOnboarding() {
  const dlg = $("onboardingDialog");
  if (!dlg || dlg.open || !xp.overview) return;
  // Conditions déjà acceptées : simple relecture, rien n'est réenregistré.
  xp.onbReplay = Boolean(xp.overview.onboarding.completed);
  xp.onbStep = 0;
  renderOnboarding();
  dlg.showModal();
  $("onbNext").focus();
}

function wireOnboarding() {
  const dlg = $("onboardingDialog");
  if (!dlg) return;
  // Échap et « Fermer » reportent la décision : le rappel reste affiché tant que les
  // conditions ne sont pas acceptées, et l'accueil revient au prochain lancement.
  $("onbClose").addEventListener("click", () => dlg.close());
  $("onbLater").addEventListener("click", () => dlg.close());
  dlg.addEventListener("close", renderTrustBanner);
  $("onbNext").addEventListener("click", () => {
    const total = onboardingSteps(xp.overview, xp.onbReplay).length;
    if (xp.onbStep < total - 1) {
      xp.onbStep += 1;
      renderOnboarding();
    } else {
      finishOnboarding();
    }
  });
  $("onbBack").addEventListener("click", () => {
    xp.onbStep = Math.max(0, xp.onbStep - 1);
    renderOnboarding();
    $("onbNext").focus();
  });
}

/* ------------------------------------------------------ Vue Licence & confiance */
function flagSourceLabel(f) {
  if (f.source === "core" && f.entitlement) return "Inclus dans la licence";
  return SOURCE_LABEL[f.source] || f.source;
}

function flagRowHtml(f, viewer) {
  const canToggle = viewer.is_admin && f.admin_toggleable && !f.locked;
  const badgeClass = f.source === "edition_mandatory" ? "gold" : f.source === "admin_override" ? "accent" : f.source === "not_entitled" ? "warn" : "";
  const meta = [
    `<span class="badge ${badgeClass}">${esc(flagSourceLabel(f))}</span>`,
    f.entitlement ? `<span class="badge">Droit « ${esc(f.entitlement)} »</span>` : ""
  ].join("");
  let hint = "";
  if (f.source === "edition_mandatory") hint = "Obligatoire en édition personnelle";
  else if (f.locked) hint = f.enabled ? "Défini par la licence" : "Non inclus dans la licence";
  else if (!viewer.is_admin) hint = `Réservé au groupe « ${viewer.admin_group} »`;
  return `
    <div class="flag-row">
      <div style="min-width:0">
        <div class="flag-title">${f.locked ? ICON.lock : ""}${esc(f.label)}</div>
        <div class="flag-desc">${esc(f.description)}</div>
        <div class="flag-meta"><span class="flag-key">${esc(f.key)}</span>${meta}</div>
      </div>
      <input type="checkbox" role="switch" data-flag="${esc(f.key)}" ${f.enabled ? "checked" : ""} ${canToggle ? "" : "disabled"}
        aria-label="${esc(f.label)}" title="${esc(hint || (f.enabled ? "Désactiver" : "Activer"))}">
    </div>`;
}

function reportSubline(r) {
  if (r.restricted) return `${r.id} • contenu réservé`;
  const parts = [r.id, r.component, SEVERITY_LABEL[r.severity] || r.severity, `v${r.trimtab_version}`];
  if (r.redactions) parts.push(plural(r.redactions, "élément masqué", "éléments masqués"));
  return parts.filter(Boolean).join(" • ");
}

function reportRowHtml(r) {
  const [cls, label] = STATUS_BADGE[r.status] || ["", r.status];
  const security = r.kind === "security";
  return `
    <button type="button" class="report-row" data-report="${esc(r.id)}" aria-haspopup="dialog">
      <span class="report-kind ${security ? "security" : ""}" title="${security ? "Faille (canal privé)" : "Bug"}">${security ? ICON.shield : ICON.bug}</span>
      <span class="report-main">
        <span class="report-title">${esc(r.title)}</span>
        <span class="report-sub">${esc(reportSubline(r))}</span>
      </span>
      <span class="badge ${cls}">${esc(label)}</span>
    </button>`;
}

function licenceNoticesHtml(ov) {
  const notices = [];
  if (xp.update?.enabled && xp.update.update_available && xp.update.latest_version) {
    notices.push(`
      <div class="notice gold" role="note">
        <div class="notice-text"><strong>Trimtab v${esc(xp.update.latest_version)} est disponible</strong> (version installée : v${esc(xp.update.current_version)}). Consultez les notes de version et la procédure de mise à jour.</div>
        <button type="button" class="sm gold" data-xp-update>Voir la mise à jour</button>
      </div>`);
  }
  if (!ov.onboarding.completed) {
    notices.push(`
      <div class="notice gold" role="note">
        <div class="notice-text"><strong>Conditions d'utilisation à accepter.</strong> ${ov.viewer.role === "human"
          ? "Lisez l'accueil puis acceptez-les : seul un compte humain peut le faire."
          : "Seul un compte humain peut les accepter."}</div>
        <button type="button" class="sm gold" data-xp-onboarding>Lire l'accueil</button>
      </div>`);
  }
  if (ov.license_status === "expired") {
    notices.push(`
      <div class="notice warn" role="note">
        <div class="notice-text"><strong>Licence expirée${ov.license.expires_at ? ` depuis le ${esc(ov.license.expires_at)}` : ""}.</strong>
          Les modules sous licence (exécution distante, studio de design, réplication, veille) sont suspendus ; le cœur de Trimtab reste disponible. Renouvelez la licence puis redémarrez l'instance.</div>
      </div>`);
  }
  if (ov.auth_mode === "local") {
    notices.push(`
      <div class="notice" role="note">
        <div class="notice-text"><strong>Mode local, sans OIDC.</strong> Le rôle (humain ou agent) est déclaré par l'appelant, sans preuve : ce mode convient à un poste mono-utilisateur.
          Pour garantir qu'aucun agent n'accepte les conditions ni ne change une option à votre place, activez OIDC (<a href="https://github.com/${esc(ov.reporting.repository)}#readme" target="_blank" rel="noopener noreferrer">voir le README</a>).</div>
      </div>`);
  }
  return notices.join("");
}

async function renderLicenceView(focusFlag) {
  const root = $("licenceRoot");
  if (!root) return;
  let ov;
  try {
    ov = await loadOverview();
    await loadReports();
    if (!xp.update) await loadUpdateCheck();
  } catch (e) {
    root.innerHTML = `<div class="panel"><div class="xp-note">${esc(e.message)}</div></div>`;
    return;
  }
  const personal = ov.edition === "personal";
  const lic = ov.license;
  const onb = ov.onboarding;
  const flags = ov.flags || [];
  const trust = flags.filter(f => f.category !== "module");
  const modules = flags.filter(f => f.category === "module");
  const included = modules.filter(f => f.enabled).length;
  const pending = xp.reports.filter(r => r.status === "verified").length;
  const expired = ov.license_status === "expired";
  const policyUrl = esc(githubUrl(ov.reporting.security_policy_url));

  root.innerHTML = `
    <div class="lic-hero">
      <div>
        <div class="lic-eyebrow">Licence &amp; confiance</div>
        <h2 class="lic-title">Édition <span class="grad">${personal ? "personnelle" : "commerciale"}</span></h2>
        <div class="lic-sub">${personal
          ? "Gratuite pour un usage personnel et non commercial. Le rapport automatique des bugs de Trimtab est une condition de cet usage."
          : "Utilisation en entreprise sous licence commerciale. Le partage des rapports reste sous le contrôle de vos administrateurs."}</div>
        <div class="lic-meta">
          <span class="badge gold">Trimtab ${esc(ov.version)}</span>
          <span class="badge">${lic.verification === "signed" ? "Licence signée" : "Licence déclarée"}</span>
          ${lic.licensee ? `<span class="badge accent">${esc(lic.licensee)}</span>` : ""}
          ${lic.license_id ? `<span class="badge">${esc(lic.license_id)}</span>` : ""}
          ${lic.expires_at ? `<span class="badge ${expired ? "danger" : ""}">${expired ? "Expirée le" : "Échéance"} ${esc(lic.expires_at)}</span>` : ""}
          <span class="badge ${ov.auth_mode === "oidc" ? "ok" : "warn"}">${ov.auth_mode === "oidc" ? "Identités vérifiées (OIDC)" : "Mode local : rôles déclarés"}</span>
          <span class="badge ${ov.viewer.is_admin ? "ok" : ""}">${ov.viewer.is_admin ? "Vous êtes administrateur" : `Administration : groupe « ${esc(ov.viewer.admin_group)} »`}</span>
        </div>
      </div>
      <div class="lic-actions">
        <button type="button" class="ghost pill" id="btnLicReplay">Revoir l'accueil</button>
        <a class="badge" href="${policyUrl}" target="_blank" rel="noopener noreferrer">Politique de sécurité</a>
      </div>
    </div>

    ${licenceNoticesHtml(ov)}

    <div class="lic-grid">
      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Qualité &amp; sécurité</h3>
          <span class="badge ${onb.completed ? "ok" : "warn"}">${onb.completed ? `Conditions ${esc(onb.accepted_version)} acceptées` : "Conditions à accepter"}</span></div>
        <div>${trust.map(f => flagRowHtml(f, ov.viewer)).join("")}</div>
        <div class="xp-note">Bugs : <a href="${esc(githubUrl(ov.reporting.issues_url))}" target="_blank" rel="noopener noreferrer">issues publiques</a> • Failles : <a href="${esc(githubUrl(ov.reporting.advisory_url))}" target="_blank" rel="noopener noreferrer">advisory privé</a></div>
      </div>
      <div class="panel">
        <div class="panel-head"><h3 class="panel-title">Modules sous licence</h3>
          <span class="badge ${included === modules.length ? "ok" : "warn"}">${included === modules.length ? "Tous inclus" : `${included} sur ${modules.length} inclus`}</span></div>
        <div>${modules.map(f => flagRowHtml(f, ov.viewer)).join("")}</div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><h3 class="panel-title">Rapports automatiques</h3>
        <div class="row">
          ${pending ? `<span class="badge accent">${plural(pending, "à publier", "à publier")}</span>` : ""}
          <span class="badge" title="Qui publie sur GitHub">${xp.publicationMode === "instance_api" ? "Publication par l'instance (votre jeton)" : "Publication par l'agent (votre identité)"}</span>
          <span class="badge">${xp.reports.length}</span>
        </div>
      </div>
      ${xp.reports.length
        ? `<div>${xp.reports.map(reportRowHtml).join("")}</div>`
        : `<div class="xp-note">Aucun rapport pour le moment. Les agents en déposent avec l'outil MCP <code>report_trimtab_issue</code> ; chaque rapport s'ouvre ici avec son audit et ses instructions de publication.</div>`}
    </div>`;

  $("btnLicReplay")?.addEventListener("click", openOnboarding);
  root.querySelector("[data-xp-onboarding]")?.addEventListener("click", openOnboarding);
  root.querySelector("[data-xp-update]")?.addEventListener("click", openUpdateDialog);
  root.querySelectorAll("[data-report]").forEach(row => {
    row.addEventListener("click", () => openReport(row.dataset.report));
  });
  root.querySelectorAll("input[data-flag]").forEach(input => {
    input.addEventListener("change", async () => {
      const enabled = input.checked;
      input.disabled = true;
      try {
        await app().api(`/v1/system/flags/${encodeURIComponent(input.dataset.flag)}`, {
          method: "PUT",
          body: JSON.stringify({ enabled, reason: "Interface Licence & confiance" })
        });
        app().toast(enabled ? "Option activée" : "Option désactivée", "ok");
      } catch (e) {
        app().toast(e.message, "err");
      }
      // L'état affiché revient toujours du serveur ; le focus clavier reste sur l'interrupteur.
      await renderLicenceView(input.dataset.flag);
      renderTrustBanner();
    });
  });
  if (focusFlag) root.querySelector(`input[data-flag="${CSS.escape(focusFlag)}"]`)?.focus();
}

/* ------------------------------------------------------------ Détail d'un rapport */
function auditHtml(audit) {
  if (!audit || typeof audit !== "object") return "";
  const masked = [
    plural(audit.secrets_masked ?? 0, "secret masqué", "secrets masqués"),
    plural(audit.private_details_masked ?? 0, "détail d'installation masqué", "détails d'installation masqués")
  ].join(" • ");
  const checks = (audit.checks || []).map(c => `
    <li class="${c.passed ? "ok" : "ko"}">${c.passed ? ICON.check : ICON.cross}
      <span>${esc(sentence(c.detail || c.id))}</span></li>`).join("");
  const truncated = (audit.truncated_fields || []).length
    ? `<div class="xp-note">Champs raccourcis : ${esc(audit.truncated_fields.join(", "))}</div>` : "";
  const rerouted = audit.rerouted_by
    ? `<div class="xp-note">Requalifié en signalement privé : le texte évoque une faille (« ${esc(audit.rerouted_by)} »).</div>` : "";
  return `
    <section class="report-section">
      <h3>Audit et vérifications</h3>
      <div class="xp-note">${esc(masked)}</div>
      ${truncated}${rerouted}
      <ul class="report-checks">${checks}</ul>
    </section>`;
}

function publishHtml(d) {
  const p = d.publish;
  if (!p) return "";
  const security = d.kind === "security";
  const webUrl = esc(githubUrl(p.web_url));
  const example = security
    ? `https://github.com/${p.repository}/security/advisories/GHSA-xxxx-xxxx-xxxx`
    : `https://github.com/${p.repository}/issues/123`;
  const how = security
    ? "Ouvrez le formulaire d'advisory <strong>privé</strong>, collez-y le corps du rapport, envoyez, puis confirmez l'URL obtenue. Ne le publiez jamais en issue publique."
    : p.web_url_prefilled
      ? "Ouvrez le formulaire GitHub (déjà rempli) avec votre compte, envoyez, puis confirmez l'URL de l'issue."
      : "Ouvrez le formulaire GitHub avec votre compte, collez-y le corps du rapport, envoyez, puis confirmez l'URL de l'issue.";
  return `
    <section class="report-section report-publish">
      <h3>Publier ce rapport${p.must_publish ? " <span class=\"badge gold\">Obligatoire</span>" : ""}</h3>
      <p class="xp-note">${how}</p>
      <div class="report-actions">
        <a class="btn-link" href="${webUrl}" target="_blank" rel="noopener noreferrer">Ouvrir le formulaire GitHub</a>
        <button type="button" class="sm" data-copy-body>Copier le corps</button>
      </div>
      <details class="report-cli">
        <summary>Publier en ligne de commande</summary>
        <ol>
          <li>Enregistrez le fichier <code>${esc(p.input_file)}</code> (${esc(p.input_encoding)}) :
            <button type="button" class="xs" data-download-input>Télécharger</button></li>
          <li>Dans le même dossier, lancez : <code class="report-cmd">${esc(p.gh_command)}</code>
            <button type="button" class="xs" data-copy-cmd>Copier</button></li>
          <li>La commande affiche l'URL à confirmer ci-dessous.</li>
        </ol>
      </details>
      <form class="report-confirm" id="reportConfirmForm">
        <label for="reportUrlInput">URL de la publication sur GitHub</label>
        <input id="reportUrlInput" type="url" required autocomplete="off" spellcheck="false" placeholder="${esc(example)}">
        <button type="submit" class="primary">Confirmer la publication</button>
      </form>
    </section>`;
}

function reportDialogHtml(d) {
  const [cls, label] = STATUS_BADGE[d.status] || ["", d.status];
  const security = d.kind === "security";
  const published = githubUrl(d.published_url);
  const badges = [
    `<span class="badge ${cls}">${esc(label)}</span>`,
    `<span class="badge ${security ? "danger" : ""}">${security ? "Faille — canal privé" : "Bug — issue publique"}</span>`,
    d.severity ? `<span class="badge">Gravité : ${esc(SEVERITY_LABEL[d.severity] || d.severity)}</span>` : "",
    d.component ? `<span class="badge mono">${esc(d.component)}</span>` : "",
    `<span class="badge">Trimtab ${esc(d.trimtab_version)}</span>`
  ].join("");
  const origin = `<div class="xp-note">Déposé par <strong title="${esc(d.created_by)}">${esc(readableActor(d.created_by))}</strong> le ${esc(fmtDate(d.created_at))} • ${esc(d.id)}</div>`;
  if (d.restricted) {
    return `
      <div class="lic-meta">${badges}</div>${origin}
      <div class="notice" role="note"><div class="notice-text"><strong>Contenu réservé.</strong> Le détail d'un signalement de sécurité n'est lisible que par son auteur et par les administrateurs de l'instance.</div></div>`;
  }
  const duplicate = d.duplicate_of
    ? `<div class="xp-note">Doublon de <button type="button" class="xs" data-report="${esc(d.duplicate_of)}">${esc(d.duplicate_of)}</button> : aucun nouveau rapport n'est publié.</div>` : "";
  const publication = published
    ? `<div class="notice" role="note"><div class="notice-text"><strong>Publié</strong>${d.published_by ? ` par <span title="${esc(d.published_by)}">${esc(readableActor(d.published_by))}</span>` : ""}${d.published_at ? ` le ${esc(fmtDate(d.published_at))}` : ""}.</div>
         <a class="btn-link" href="${esc(published)}" target="_blank" rel="noopener noreferrer">Voir sur GitHub</a></div>` : "";
  const resolution = (d.status === "resolved" || d.status === "archived")
    ? `<div class="notice" role="note"><div class="notice-text"><strong>${d.status === "archived" ? "Archivé" : "Résolu"}</strong>${d.resolved_by ? ` par <span title="${esc(d.resolved_by)}">${esc(readableActor(d.resolved_by))}</span>` : ""}${d.resolved_at ? ` le ${esc(fmtDate(d.resolved_at))}` : ""}${d.resolution_note ? ` — ${esc(d.resolution_note)}` : ""}.</div></div>` : "";
  const isAdmin = Boolean(xp.overview?.viewer?.is_admin);
  const adminResolve = isAdmin
    ? `<section class="report-section">
         <h3>Clôture administrateur</h3>
         <p class="xp-note">Marquez ce rapport comme résolu ou archivez-le lorsqu'il est corrigé ou obsolète afin de nettoyer la liste « À publier ».</p>
         <div class="report-confirm" id="reportResolveBox">
           <label for="reportResolveNote">Note de clôture (optionnel)</label>
           <input id="reportResolveNote" type="text" maxlength="512" autocomplete="off" placeholder="Ex. Corrigé en v1.20.0, issue #7 fermée" value="${esc(d.resolution_note || "")}">
           <div class="report-actions">
             ${d.status !== "resolved" ? `<button type="button" class="sm primary" data-resolve-report="resolved">Marquer comme résolu</button>` : ""}
             ${d.status !== "archived" ? `<button type="button" class="sm ghost" data-resolve-report="archived">Archiver</button>` : ""}
           </div>
         </div>
       </section>` : "";
  const body = d.body_markdown
    ? `<section class="report-section">
         <h3>Corps du rapport</h3>
         <pre class="report-pre" id="reportBodyPre" tabindex="0" aria-label="Corps du rapport">${esc(d.body_markdown)}</pre>
       </section>` : "";
  return `
    <div class="lic-meta">${badges}</div>${origin}${duplicate}${publication}${resolution}
    ${publishHtml(d)}
    ${adminResolve}
    ${auditHtml(d.audit)}
    ${body}`;
}

function renderReportDialog(d) {
  const security = d.kind === "security";
  $("reportDialogKind").textContent = security ? "Signalement de sécurité" : "Rapport de bug";
  $("reportDialogTitle").textContent = d.title;
  const body = $("reportDialogBody");
  body.innerHTML = reportDialogHtml(d);
  body.scrollTop = 0;

  body.querySelector("[data-report]")?.addEventListener("click", ev => openReport(ev.currentTarget.dataset.report));
  body.querySelector("[data-copy-body]")?.addEventListener("click", () => copyText(d.body_markdown, "Corps du rapport"));
  body.querySelector("[data-copy-cmd]")?.addEventListener("click", () => copyText(d.publish.gh_command, "Commande"));
  body.querySelector("[data-download-input]")?.addEventListener("click", () => downloadText(d.publish.input_file, d.publish.input_json));
  body.querySelectorAll("[data-resolve-report]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const targetStatus = btn.dataset.resolveReport;
      btn.disabled = true;
      try {
        await app().api(`/v1/system/reports/${encodeURIComponent(d.id)}/resolve`, {
          method: "POST",
          body: JSON.stringify({
            status: targetStatus,
            note: ($("reportResolveNote")?.value || "").trim() || null
          })
        });
        app().toast(targetStatus === "archived" ? "Rapport archivé" : "Rapport marqué comme résolu", "ok");
        await openReport(d.id);
        await refreshReports();
      } catch (e) {
        btn.disabled = false;
        app().toast(e.message, "err");
      }
    });
  });
  $("reportConfirmForm")?.addEventListener("submit", async ev => {
    ev.preventDefault();
    const submit = ev.currentTarget.querySelector("button[type=submit]");
    submit.disabled = true;
    try {
      await app().api(`/v1/system/reports/${encodeURIComponent(d.id)}/published`, {
        method: "POST",
        body: JSON.stringify({ url: $("reportUrlInput").value.trim() })
      });
      app().toast("Publication enregistrée", "ok");
      await openReport(d.id);
      await refreshReports();
    } catch (e) {
      submit.disabled = false;
      app().toast(e.message, "err");
    }
  });
}

async function openReport(id) {
  const dlg = $("reportDialog");
  if (!dlg || !id) return;
  try {
    const detail = await app().api(`/v1/system/reports/${encodeURIComponent(id)}`);
    xp.reportId = detail.id;
    renderReportDialog(detail);
    if (!dlg.open) dlg.showModal();
    $("reportDialogClose").focus();
  } catch (e) {
    app().toast(e.message, "err");
  }
}

async function refreshReports() {
  if (document.querySelector("#view-licence.active")) {
    await renderLicenceView();
  } else {
    await loadReports().catch(() => {});
  }
  renderTrustBanner();
}

function wireReportDialog() {
  const dlg = $("reportDialog");
  if (!dlg) return;
  $("reportDialogClose").addEventListener("click", () => dlg.close());
  // Clic sur le fond (hors du contenu) : ferme, comme les autres dialogues de l'interface.
  dlg.addEventListener("click", ev => { if (ev.target === dlg) dlg.close(); });
}

/* ----------------------------------------------------------- Bandeau tableau de bord */
function renderTrustBanner() {
  const host = $("dashTrustBanner");
  const ov = xp.overview;
  if (!host || !ov) return;
  const pending = xp.reports.filter(r => r.status === "verified" && !r.restricted).length;
  let text;
  let action;
  if (!ov.onboarding.completed) {
    text = `<strong>Conditions d'utilisation à accepter.</strong> ${ov.edition === "personal"
      ? "Le rapport automatique des bugs de Trimtab est la condition de l'usage personnel gratuit."
      : "Prenez connaissance de votre édition et des options de partage."}`;
    action = `<button type="button" class="sm gold" data-xp-onboarding>Lire l'accueil</button>`;
  } else if (isReportingOn(ov)) {
    text = pending
      ? `<strong>${plural(pending, "rapport attend sa publication", "rapports attendent leur publication")}.</strong> Chaque rapport est déjà audité et vérifié : il reste à l'envoyer sur GitHub avec votre identité.`
      : "<strong>Rapport automatique actif.</strong> Les bugs de Trimtab détectés par vos agents sont audités, vérifiés et documentés sur GitHub ; les failles partent en privé.";
    action = `<button type="button" class="sm ${pending ? "gold" : "ghost"}" data-xp-goto="licence">${pending ? "Publier" : "Détails"}</button>`;
  } else {
    host.hidden = true;
    return;
  }
  host.hidden = false;
  host.innerHTML = `<div class="tb-icon">${ICON.shield}</div><div class="tb-text">${text}</div>${action}`;
  host.querySelector("[data-xp-goto]")?.addEventListener("click", () => app().setView("licence"));
  host.querySelector("[data-xp-onboarding]")?.addEventListener("click", openOnboarding);
}

/* ------------------------------------------------------------------- Amorçage */
async function onReady() {
  try {
    const ov = await loadOverview();
    await loadReports().catch(() => {});
    renderTrustBanner();
    loadUpdateCheck();
    if (!ov.onboarding.completed) openOnboarding();
  } catch (e) {
    // Instance antérieure à 1.8.1 ou réseau indisponible : l'UI reste utilisable.
    console.warn("Trimtab experience:", e.message);
  }
}

function boot() {
  wireOnboarding();
  wireReportDialog();
  wireUpdateDialog();
  $("editionChip")?.addEventListener("click", () => app()?.setView("licence"));
  window.addEventListener("trimtab:ready", onReady);
  window.addEventListener("trimtab:view", ev => {
    if (ev.detail === "licence") renderLicenceView();
    if (ev.detail === "dashboard") renderTrustBanner();
  });
  if (window.trimtab?.ready) onReady();
}

boot();
