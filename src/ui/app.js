/* ============================================================================
   Trimtab V1.9.0 — Application Web Modulaire (ES Module, zéro CDN)
   Top Layer natif (<dialog> + [popover]), Responsive fluide & OIDC profils
   ============================================================================ */
import { ObsidianGraphExplorer } from "/assets/graph-explorer.js";
import { VectorMapExplorer } from "/assets/vector-map.js";
import { fmtNum, fmtScore, plural } from "/assets/math-viz.js";

const $ = id => document.getElementById(id);

const state = {
  // Modules hors licence (clés de flag) : leurs routes ne sont pas appelées.
  unlicensed: new Set(),
  project: "default",
  view: "dashboard",
  taskDisplayMode: "board",
  taskSort: { key: "id", dir: "desc" },
  graphSubTab: "network",
  adminPackTab: "protocol",
  projects: [],
  tasks: [],
  waits: [],
  execRuns: [],
  execMeta: { enabled: false, targets: [] },
  inbox: [],
  audit: [],
  reposStatus: { sync_states: [], jobs: [] },
  overview: null,
  packDetail: null,
  bootstrapKit: null,
  selectedTaskId: null,
  selectedTaskJit: null,
  graphSymbols: [],
  selectedSymbol: null,
  resourcesData: { categories: [], resources: [] },
  radarFindings: [],
  wizStep: 1,
  wizEditMode: false,
  wizRules: [],
  wizRepos: [],
  wizVaults: [],
  wizResources: [],
  oidcEnabled: false,
  authConfig: null,
  oidcToken: "",
  oidcIdToken: "",
  oidcIdentity: null,
  sse: null,
  sseProject: "",
  sseDebounceTimer: null,
  sseReconnectTimer: null,
  sseReconnectDelay: 1000,
  sseRefreshing: false,
  ssePendingRefresh: false,
  ssePendingPacksReload: false,
  spotlightItems: [],
  spotlightIdx: 0,
  lastFocusMap: new WeakMap()
};

const VIEW_TITLES = {
  dashboard: "Vue d'ensemble",
  tasks: "Tâches",
  waits: "Attentes & Inbox",
  exec: "Exécutions",
  graph: "Graphe & Vecteurs",
  repos: "Dépôts",
  advisor: "Conseiller IA",
  radar: "Veille & Outils",
  projects: "Projets & Setup",
  licence: "Licence & confiance",
  audit: "Journal d'audit",
  admin: "Système"
};

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" }[c]));
}

function safeHttpUrl(raw) {
  try {
    const u = new URL(String(raw ?? "").trim());
    if (u.protocol === "https:" || u.protocol === "http:") return u.href;
  } catch {}
  return "#";
}

function fmtBytes(b) {
  const n = Number(b || 0);
  if (n < 1024) return `${fmtNum(n)} o`;
  if (n < 1048576) return `${fmtNum(n / 1024, 1)} Ko`;
  if (n < 1073741824) return `${fmtNum(n / 1048576, 1)} Mo`;
  return `${fmtNum(n / 1073741824, 2)} Go`;
}

// Horodatages du serveur (ISO 8601, UTC) rendus à l'heure du navigateur ; la valeur exacte reste
// dans l'infobulle de l'élément.
function fmtClock(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtDateTime(iso) {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso ?? "") : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" });
}

function fmtUptime(s) {
  const n = Number(s || 0);
  const d = Math.floor(n / 86400), h = Math.floor((n % 86400) / 3600), m = Math.floor((n % 3600) / 60), sec = n % 60;
  if (d) return `${d} j ${h} h`;
  return h ? `${h} h ${String(m).padStart(2, "0")}` : m ? `${m} min ${sec} s` : `${sec} s`;
}

const PROFILE_LABEL = {
  leger: "léger",
  standard: "standard",
  critique: "critique",
  doc: "doc",
  pilotage: "pilotage"
};
const ROLE_LABEL = { human: "humain", agent: "agent", viewer: "lecture seule" };
const GATE_STATUS_LABEL = { passed: "validée", failed: "en échec", pending: "en attente" };

/** Libellé affiché d'un profil de rigueur (l'identifiant du protocole reste `leger`). */
function profileLabel(profile) {
  return PROFILE_LABEL[profile] || String(profile ?? "");
}

function roleLabel(role) {
  return ROLE_LABEL[role] || String(role ?? "");
}

/** Extrait Markdown ramené à du texte courant : titres, puces, emphase et code retirés,
 *  liens et liens wiki réduits à leur libellé. */
function plainExcerpt(md) {
  return String(md ?? "")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/!?\[\[[^\]|]*\|([^\]]+)\]\]/g, "$1")
    .replace(/!?\[\[([^\]]+)\]\]/g, "$1")
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/^[\s|:-]+$/gm, " ")
    .replace(/^\s{0,3}(#{1,6}|[-*+>])\s+/gm, "")
    .replace(/[*`]/g, "")
    .replace(/\s*\|\s*/g, " · ")
    .replace(/\s+/g, " ")
    .replace(/(?: ?· ?)+/g, " · ")
    .replace(/^ · | · $/g, "")
    .trim();
}

function toast(msg, type = "info") {
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.innerHTML = `<span class="toast-dot"></span><span>${esc(msg)}</span>`;
  $("toasts").appendChild(el);
  // Un message long (erreur détaillée) reste affiché assez longtemps pour être lu.
  const duration = Math.min(12000, 3800 + Math.max(0, String(msg).length - 60) * 50);
  setTimeout(() => el.remove(), duration);
}

/* ---------------- Top Layer <dialog> helpers (focus trap & retour focus) ---------------- */
function openDialog(dlg) {
  if (!dlg || dlg.open) return;
  const active = document.activeElement;
  if (active instanceof HTMLElement) state.lastFocusMap.set(dlg, active);
  if (typeof dlg.showModal === "function") dlg.showModal();
  else dlg.setAttribute("open", "");
}

function closeDialog(dlg) {
  if (!dlg || !dlg.open) return;
  if (typeof dlg.close === "function") dlg.close();
  else dlg.removeAttribute("open");
}

function bindDialogBehaviors(dlg, onAfterClose = null) {
  if (!dlg) return;
  dlg.addEventListener("click", e => {
    if (e.target === dlg) closeDialog(dlg);
  });
  dlg.addEventListener("close", () => {
    if (onAfterClose) onAfterClose();
    const prev = state.lastFocusMap.get(dlg);
    if (prev && prev.isConnected && typeof prev.focus === "function") {
      try { prev.focus(); } catch {}
    }
  });
}

/* ---------------- Combobox filtrable accessible (0 dépendance) ---------------- */
class FilterableCombobox {
  constructor(selectEl) {
    this.select = selectEl;
    this.idBase = `${selectEl.id}-combo`;
    this.placeholder = selectEl.dataset.combobox || "Filtrer…";
    this.openState = false;
    this.highlightIdx = 0;
    this.filtered = [];

    this.wrap = document.createElement("div");
    this.wrap.className = "tt-combo";
    if (selectEl.dataset.comboWidth) this.wrap.style.width = selectEl.dataset.comboWidth;

    this.input = document.createElement("input");
    this.input.type = "text";
    this.input.className = "tt-combo-input";
    this.input.placeholder = this.placeholder;
    this.input.autocomplete = "off";
    this.input.setAttribute("role", "combobox");
    this.input.setAttribute("aria-autocomplete", "list");
    this.input.setAttribute("aria-expanded", "false");
    this.input.setAttribute("aria-controls", `${this.idBase}-list`);
    if (selectEl.getAttribute("aria-label")) {
      this.input.setAttribute("aria-label", selectEl.getAttribute("aria-label"));
    }

    this.caret = document.createElement("button");
    this.caret.type = "button";
    this.caret.className = "tt-combo-caret";
    this.caret.tabIndex = -1;
    this.caret.setAttribute("aria-label", "Ouvrir la liste");
    this.caret.innerHTML = '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><polyline points="6 9 12 15 18 9"/></svg>';

    this.list = document.createElement("div");
    this.list.className = "tt-combo-list";
    this.list.id = `${this.idBase}-list`;
    this.list.setAttribute("role", "listbox");

    this.wrap.append(this.input, this.caret, this.list);
    selectEl.insertAdjacentElement("afterend", this.wrap);

    this.bindEvents();
    this.observer = new MutationObserver(() => this.syncFromSelect());
    this.observer.observe(selectEl, { childList: true, subtree: true, attributes: true });
    this.syncFromSelect();
  }

  getOptions() {
    return Array.from(this.select.options).map(o => ({ value: o.value, label: o.textContent || o.value }));
  }

  syncFromSelect() {
    const opts = this.getOptions();
    const cur = opts.find(o => o.value === this.select.value) || opts[0];
    if (!this.openState) this.input.value = cur ? cur.label : "";
    else this.renderList(this.input.value);
  }

  open(showAll = true) {
    this.openState = true;
    this.wrap.classList.add("open");
    this.input.setAttribute("aria-expanded", "true");
    this.highlightIdx = 0;
    this.renderList(showAll ? "" : this.input.value);
  }

  close(restoreLabel = true) {
    this.openState = false;
    this.wrap.classList.remove("open");
    this.input.setAttribute("aria-expanded", "false");
    this.input.removeAttribute("aria-activedescendant");
    if (restoreLabel) this.syncFromSelect();
  }

  renderList(query) {
    const q = (query || "").trim().toLowerCase();
    const opts = this.getOptions();
    this.filtered = q ? opts.filter(o => o.label.toLowerCase().includes(q) || o.value.toLowerCase().includes(q)) : opts;
    if (!this.filtered.length) {
      this.list.innerHTML = '<div class="tt-combo-empty">Aucun résultat</div>';
      return;
    }
    this.highlightIdx = Math.max(0, Math.min(this.highlightIdx, this.filtered.length - 1));
    this.list.innerHTML = this.filtered.map((o, idx) => {
      const oid = `${this.idBase}-opt-${idx}`;
      const sel = o.value === this.select.value;
      const hi = idx === this.highlightIdx;
      return `<div class="tt-combo-opt ${hi ? "highlighted" : ""}" id="${oid}" role="option" aria-selected="${sel}" data-cidx="${idx}">${esc(o.label)}</div>`;
    }).join("");
    this.input.setAttribute("aria-activedescendant", `${this.idBase}-opt-${this.highlightIdx}`);
  }

  commit(idx) {
    const chosen = this.filtered[idx];
    if (!chosen) return;
    const changed = this.select.value !== chosen.value;
    this.select.value = chosen.value;
    this.input.value = chosen.label;
    this.close(false);
    if (changed) this.select.dispatchEvent(new Event("change", { bubbles: true }));
  }

  bindEvents() {
    this.input.addEventListener("focus", () => {
      this.input.select();
      this.open(true);
    });
    this.input.addEventListener("input", () => {
      if (!this.openState) this.open(false);
      this.highlightIdx = 0;
      this.renderList(this.input.value);
    });
    this.input.addEventListener("keydown", e => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        if (!this.openState) { this.open(true); return; }
        this.highlightIdx = Math.min(this.filtered.length - 1, this.highlightIdx + 1);
        this.renderList(this.input.value);
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        if (!this.openState) { this.open(true); return; }
        this.highlightIdx = Math.max(0, this.highlightIdx - 1);
        this.renderList(this.input.value);
      } else if (e.key === "Enter" && this.openState) {
        e.preventDefault();
        this.commit(this.highlightIdx);
      } else if (e.key === "Escape") {
        if (this.openState) { e.stopPropagation(); this.close(true); }
      }
    });
    this.caret.addEventListener("mousedown", e => {
      e.preventDefault();
      if (this.openState) this.close(true);
      else { this.input.focus(); this.open(true); }
    });
    this.list.addEventListener("mousedown", e => {
      const opt = e.target.closest("[data-cidx]");
      if (opt) { e.preventDefault(); this.commit(Number(opt.dataset.cidx)); }
    });
    document.addEventListener("mousedown", e => {
      if (this.openState && !this.wrap.contains(e.target)) this.close(true);
    });
    this.select.addEventListener("change", () => this.syncFromSelect());
  }
}

const comboboxes = new Map();
function initComboboxes() {
  document.querySelectorAll("select[data-combobox]").forEach(sel => {
    comboboxes.set(sel.id, new FilterableCombobox(sel));
  });
}

/* ---------------- Profil, Thème & Champ secret anti-Bitwarden ---------------- */
function syncProfileBadge() {
  const actor = ($("actorInput")?.value || "local-admin").trim() || "local-admin";
  const label = formatActorLabel(actor);
  const role = $("roleSelect")?.value || "human";
  const initial = label.slice(0, 1).toUpperCase() || "A";
  if ($("profileAvatar")) $("profileAvatar").textContent = initial;
  if ($("profileAvatarPop")) $("profileAvatarPop").textContent = initial;
  if ($("profileLabel")) $("profileLabel").textContent = label;
  if ($("profilePopName")) $("profilePopName").textContent = label;
  if ($("profilePopRole")) $("profilePopRole").textContent = `Session locale • ${role === "human" ? "Humain" : "Agent IA"}`;
  if ($("profileRoleDot")) $("profileRoleDot").className = `profile-role-dot ${role === "agent" ? "agent" : ""}`;
}

function syncThemeIcon() {
  const isDark = document.documentElement.dataset.theme !== "light";
  const svg = $("themeIconSvg");
  if (!svg) return;
  svg.innerHTML = isDark
    ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/>'
    : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
}

function setupSecretMaskToggle() {
  const inp = $("bearerInput");
  const btn = $("btnToggleBearerEye");
  if (!inp || !btn) return;
  const hasWebkitSec = typeof CSS !== "undefined" && CSS.supports && CSS.supports("-webkit-text-security", "disc");
  let revealed = false;

  const applyMask = () => {
    btn.setAttribute("aria-pressed", String(revealed));
    if (hasWebkitSec) {
      inp.type = "text";
      inp.classList.toggle("masked", !revealed);
    } else {
      inp.classList.remove("masked");
      inp.type = revealed ? "text" : "password";
    }
    btn.innerHTML = revealed
      ? '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.94 10.94 0 0 1 12 19c-7 0-11-7-11-7a21.8 21.8 0 0 1 5.06-5.94"/><path d="M1 1l22 22"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 7 11 7a21.74 21.74 0 0 1-3.17 4.49"/></svg>'
      : '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z"/><circle cx="12" cy="12" r="3"/></svg>';
  };

  btn.addEventListener("click", () => {
    revealed = !revealed;
    applyMask();
    inp.focus();
  });
  applyMask();
}

/* ---------------- OIDC PKCE (D010) ---------------- */
const OIDC_KEYS = {
  token: "trimtab.oidc.token",
  idToken: "trimtab.oidc.id_token",
  verifier: "trimtab.oidc.pkce_verifier",
  state: "trimtab.oidc.pkce_state",
  tokenEndpoint: "trimtab.oidc.token_endpoint"
};

function base64UrlEncode(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function randomUrlSafe(byteLen = 32) {
  const arr = new Uint8Array(byteLen);
  crypto.getRandomValues(arr);
  return base64UrlEncode(arr);
}

function sha256FallbackBytes(str) {
  const bytes = new TextEncoder().encode(str);
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const l = bytes.length * 8;
  const padLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, Math.floor(l / 4294967296), false);
  dv.setUint32(padLen - 4, l >>> 0, false);
  const W = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let i = 0; i < padLen; i += 64) {
    for (let t = 0; t < 16; t++) W[t] = dv.getUint32(i + t * 4, false);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(W[t-15], 7) ^ rotr(W[t-15], 18) ^ (W[t-15] >>> 3);
      const s1 = rotr(W[t-2], 17) ^ rotr(W[t-2], 19) ^ (W[t-2] >>> 10);
      W[t] = (W[t-16] + s0 + W[t-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,h] = H;
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
    H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i], false);
  return out;
}

async function sha256Base64Url(input) {
  if (window.crypto && window.crypto.subtle) {
    const digest = await window.crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
    return base64UrlEncode(new Uint8Array(digest));
  }
  return base64UrlEncode(sha256FallbackBytes(input));
}

function parseJwtPayload(token) {
  try {
    const parts = String(token || "").split(".");
    if (parts.length !== 3) return null;
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return JSON.parse(new TextDecoder("utf-8").decode(bytes));
  } catch { return null; }
}

function isOpaqueIdentifier(val) {
  const s = String(val || "").trim();
  if (!s) return true;
  if (/^\d{8,}$/.test(s)) return true;
  if (/^\d{8,}@/.test(s)) return true;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return true;
  if (/^[a-z0-9_-]+\|[a-z0-9._-]{6,}$/i.test(s)) return true;
  return false;
}

const LAST_PROJECT_STORAGE_KEY = "trimtab-last-project";
const OIDC_RETURN_PROJECT_KEY = "trimtab_oidc_return_project";

function persistLastProject(projectId) {
  if (!projectId) return;
  try { localStorage.setItem(LAST_PROJECT_STORAGE_KEY, projectId); } catch {}
}

function readLastProject() {
  try { return (localStorage.getItem(LAST_PROJECT_STORAGE_KEY) || "").trim(); } catch { return ""; }
}

function projectDisplayName(projectId) {
  const pid = String(projectId || "").trim();
  if (!pid) return "";
  const hit = (state.projects || []).find(p => p.project_id === pid)
    || (state.overview?.projects || []).find(p => p.project_id === pid);
  const name = hit?.name && String(hit.name).trim();
  return name || pid;
}

function opaqueTail(val) {
  const s = String(val || "").trim();
  if (/^\d{8,}@/.test(s)) return s.split("@")[0].slice(-4);
  return s.slice(-4);
}

function formatActorLabel(rawActor) {
  const s = String(rawActor || "").trim();
  if (!s) return "Inconnu";
  const known = {
    "local-admin": "Administrateur local",
    "agent-local": "Agent local",
    "system": "Système",
    "oidc-user": "Utilisateur connecté",
    "oidc": "Utilisateur connecté"
  };
  if (known[s]) return known[s];
  const ident = state.oidcIdentity;
  if (ident && (s === ident.subject || s === ident.actor) && ident.displayName && !isOpaqueIdentifier(ident.displayName)) {
    return ident.displayName;
  }
  if (isOpaqueIdentifier(s)) {
    return `Compte (…${opaqueTail(s)})`;
  }
  return s;
}

function formatSessionLabel(rawSession) {
  const s = String(rawSession || "").trim();
  if (!s) return "—";
  const viewer = typeof getCurrentViewer === "function" ? getCurrentViewer() : null;
  if (viewer && s === viewer.sessionId) return "Votre session";
  if (s.startsWith("ui-")) {
    const inner = s.slice(3).trim();
    return inner ? `Interface (${formatActorLabel(inner)})` : "Interface";
  }
  if (isOpaqueIdentifier(s)) {
    return `Session (…${opaqueTail(s)})`;
  }
  const prefixes = [
    ["claude-code", "Claude Code"],
    ["claude", "Claude"],
    ["antigravity", "Antigravity"],
    ["codex", "Codex"],
    ["cursor", "Cursor"],
    ["tron", "Tron"],
    ["agent", "Agent"],
    ["cli", "CLI"]
  ];
  const lower = s.toLowerCase();
  for (const [pfx, label] of prefixes) {
    if (lower === pfx) return label;
    if (lower.startsWith(`${pfx}-`) || lower.startsWith(`${pfx}_`)) {
      const rest = s.slice(pfx.length + 1).trim();
      if (!rest || isOpaqueIdentifier(rest)) return label;
      const shortRest = rest.length > 18 ? `${rest.slice(0, 16)}…` : rest;
      return `${label} (${shortRest})`;
    }
  }
  return s;
}

function cleanClaim(obj, key) {
  if (!obj || typeof obj !== "object") return "";
  const v = obj[key];
  return typeof v === "string" ? v.trim() : "";
}

function pickReadableClaim(sources, keys, subject) {
  let opaqueFallback = "";
  for (const key of keys) {
    for (const src of sources) {
      const val = cleanClaim(src, key);
      if (!val) continue;
      const redundantOpaque = (subject && val === subject && isOpaqueIdentifier(val)) || isOpaqueIdentifier(val);
      if (!redundantOpaque) return val;
      if (!opaqueFallback) opaqueFallback = val;
    }
  }
  return opaqueFallback;
}

function formatGreetingName(raw) {
  const s = String(raw || "").trim();
  if (!s || isOpaqueIdentifier(s)) return "";
  const local = s.includes("@") ? s.split("@")[0] : s;
  const first = local.split(/[\s._-]+/).filter(Boolean)[0] || local;
  if (!first || isOpaqueIdentifier(first)) return "";
  return first.charAt(0).toUpperCase() + first.slice(1);
}

function resolveOidcIdentity(accessClaims, idClaims, viewer) {
  const subject = cleanClaim(accessClaims, "sub") || cleanClaim(idClaims, "sub");
  const sources = [idClaims, accessClaims];
  const viewerActor = typeof viewer?.actor === "string" ? viewer.actor.trim() : "";

  const claimActor = pickReadableClaim(
    sources,
    ["name", "preferred_username", "nickname", "given_name", "email", "username"],
    subject
  );
  const fullName = pickReadableClaim(sources, ["name", "given_name"], subject);
  const givenName = pickReadableClaim(sources, ["given_name", "nickname"], subject);
  const email = pickReadableClaim(sources, ["email"], subject);

  const actor = (viewerActor && !isOpaqueIdentifier(viewerActor))
    ? viewerActor
    : (claimActor && !isOpaqueIdentifier(claimActor))
      ? claimActor
      : (viewerActor || claimActor || subject || "oidc");

  const displayName = (viewerActor && !isOpaqueIdentifier(viewerActor))
    ? viewerActor
    : (claimActor && !isOpaqueIdentifier(claimActor))
      ? claimActor
      : (fullName || email || actor);

  const greetingRaw = givenName || (fullName ? fullName.split(/\s+/)[0] : "") || displayName;
  const greetingName = formatGreetingName(greetingRaw);
  const role = viewer?.role || extractRolePreview(accessClaims || idClaims, state.authConfig);

  return { actor, displayName, greetingName, fullName, email, subject, role };
}

function extractRolePreview(claims, cfg) {
  if (!claims || !cfg) return "agent";
  const path = cfg.role_claim || "roles";
  let val = claims[path];
  if (val === undefined && path.includes(".")) {
    val = path.split(".").reduce((acc, seg) => (acc && typeof acc === "object" ? acc[seg] : undefined), claims);
  }
  const has = target => {
    const t = String(target || "").toLowerCase();
    if (typeof val === "string") return val.trim().toLowerCase() === t;
    if (Array.isArray(val)) return val.some(v => String(v).trim().toLowerCase() === t);
    if (val && typeof val === "object") return Object.keys(val).some(k => k.trim().toLowerCase() === t);
    return false;
  };
  const viewerRole = String(cfg.viewer_role_value || "viewer").trim();
  if (viewerRole && has(viewerRole)) return "viewer";
  return has(cfg.human_role_value || "human") && !has(cfg.agent_role_value || "agent") ? "human" : "agent";
}

function oidcRedirectUri() {
  const p = state.authConfig?.redirect_uri_path || "/auth/callback";
  return `${window.location.origin}${p}`;
}

async function resolveOidcEndpoints() {
  const cfg = state.authConfig || {};
  let authorizationEndpoint = cfg.authorization_endpoint || "";
  let tokenEndpoint = cfg.token_endpoint || "";
  let endSessionEndpoint = cfg.end_session_endpoint || "";
  if ((!authorizationEndpoint || !tokenEndpoint) && cfg.issuer_url) {
    const discUrl = `${cfg.issuer_url.replace(/\/+$/, "")}/.well-known/openid-configuration`;
    const resp = await fetch(discUrl);
    if (!resp.ok) throw new Error(`Service de connexion inaccessible (code ${resp.status})`);
    const doc = await resp.json();
    authorizationEndpoint = authorizationEndpoint || doc.authorization_endpoint || "";
    tokenEndpoint = tokenEndpoint || doc.token_endpoint || "";
    endSessionEndpoint = endSessionEndpoint || doc.end_session_endpoint || "";
  }
  if (!authorizationEndpoint || !tokenEndpoint) throw new Error("Configuration du fournisseur d'identité incomplète");
  return { authorizationEndpoint, tokenEndpoint, endSessionEndpoint };
}

function setOidcGateError(msg) {
  const el = $("oidcGateErr");
  if (!msg) { el.textContent = ""; el.classList.remove("open"); }
  else { el.textContent = msg; el.classList.add("open"); }
}

function updateOidcUiState(reasonMsg = "") {
  if (!state.oidcEnabled) {
    document.body.classList.remove("oidc-locked");
    $("oidcGate").classList.remove("open");
    $("oidcUserBadge").style.display = "none";
    $("btnOidcLoginTop").style.display = "none";
    $("btnOidcLogout").style.display = "none";
    if ($("localProfileWrap")) $("localProfileWrap").style.display = "block";
    syncProfileBadge();
    return;
  }

  if ($("localProfileWrap")) $("localProfileWrap").style.display = "none";
  const hasToken = Boolean(state.oidcToken);
  if (!hasToken) {
    document.body.classList.add("oidc-locked");
    $("oidcGate").classList.add("open");
    $("oidcUserBadge").style.display = "none";
    $("btnOidcLogout").style.display = "none";
    $("btnOidcLoginTop").style.display = "inline-flex";
    const cfg = state.authConfig || {};
    let issuerHost = "";
    try { if (cfg.issuer_url) issuerHost = new URL(cfg.issuer_url).host; } catch {}
    $("oidcGateSub").textContent = issuerHost
      ? `Connectez-vous avec votre compte d'organisation (${issuerHost}).`
      : "Connectez-vous avec votre compte d'organisation pour accéder à Trimtab.";
    $("oidcGateMeta").innerHTML = `<span class="badge">Connexion sécurisée</span>${issuerHost ? `<span class="badge">${esc(issuerHost)}</span>` : ""}`;
    const canPkce = Boolean(cfg.client_id && cfg.issuer_url);
    $("btnOidcLogin").disabled = !canPkce;
    $("btnOidcLoginTop").disabled = !canPkce;
    if (!canPkce && !reasonMsg) {
      setOidcGateError("La connexion automatique n'est pas encore configurée sur ce serveur. Utilisez la connexion par jeton d'accès ci-dessous.");
    } else {
      setOidcGateError(reasonMsg);
    }
    return;
  }

  document.body.classList.remove("oidc-locked");
  $("oidcGate").classList.remove("open");
  setOidcGateError("");
  $("btnOidcLoginTop").style.display = "none";
  $("btnOidcLogout").style.display = "inline-flex";
  const accessClaims = parseJwtPayload(state.oidcToken);
  const idClaims = parseJwtPayload(state.oidcIdToken || sessionStorage.getItem(OIDC_KEYS.idToken) || "");
  const viewer = state.overview?.viewer;
  const ident = resolveOidcIdentity(accessClaims, idClaims, viewer);
  state.oidcIdentity = ident;
  const badge = $("oidcUserBadge");
  const readableName = formatActorLabel(ident.displayName);
  badge.textContent = `${readableName} • ${roleLabel(ident.role)}`;
  const tipParts = [ident.fullName || readableName];
  if (ident.email && ident.email !== readableName) tipParts.push(ident.email);
  tipParts.push(`Rôle : ${roleLabel(ident.role)}`);
  badge.title = tipParts.filter(Boolean).join(" • ");
  badge.className = ident.role === "human"
    ? "badge ok oidc-user-badge"
    : ident.role === "viewer"
      ? "badge oidc-user-badge"
      : "badge accent oidc-user-badge";
  document.body.classList.toggle("role-viewer", ident.role === "viewer");
  badge.style.display = "inline-block";
}

function clearOidcSession(reasonMsg = "") {
  disconnectLiveEvents("Auth requise");
  state.oidcToken = "";
  state.oidcIdToken = "";
  state.oidcIdentity = null;
  document.body.classList.remove("role-viewer");
  Object.values(OIDC_KEYS).forEach(k => sessionStorage.removeItem(k));
  if ($("bearerInput")) $("bearerInput").value = "";
  updateOidcUiState(reasonMsg);
}

async function startOidcLogin() {
  const cfg = state.authConfig || {};
  if (!cfg.client_id) { setOidcGateError("Connexion automatique non configurée par l'administrateur."); return; }
  try {
    setOidcGateError("");
    const urlProj = new URLSearchParams(window.location.search).get("project");
    if (urlProj) sessionStorage.setItem(OIDC_RETURN_PROJECT_KEY, urlProj);
    const { authorizationEndpoint, tokenEndpoint } = await resolveOidcEndpoints();
    const verifier = randomUrlSafe(48);
    const challenge = await sha256Base64Url(verifier);
    const oauthState = randomUrlSafe(24);
    sessionStorage.setItem(OIDC_KEYS.verifier, verifier);
    sessionStorage.setItem(OIDC_KEYS.state, oauthState);
    sessionStorage.setItem(OIDC_KEYS.tokenEndpoint, tokenEndpoint);

    const params = new URLSearchParams({
      response_type: "code",
      client_id: cfg.client_id,
      redirect_uri: oidcRedirectUri(),
      scope: cfg.scopes || "openid profile email",
      state: oauthState,
      code_challenge: challenge,
      code_challenge_method: "S256"
    });
    window.location.assign(`${authorizationEndpoint}?${params.toString()}`);
  } catch (err) {
    setOidcGateError(`Connexion impossible : ${err.message}`);
  }
}

async function handleOidcCallbackIfPresent() {
  const params = new URLSearchParams(window.location.search);
  const isCallback = window.location.pathname === "/auth/callback" || params.has("code") || params.has("error");
  if (!isCallback) return false;

  const oauthErr = params.get("error");
  if (oauthErr) {
    const desc = params.get("error_description") || oauthErr;
    history.replaceState({}, "", "/");
    clearOidcSession(`Connexion refusée : ${desc}`);
    return true;
  }

  const code = params.get("code");
  const returnedState = params.get("state");
  if (!code) return false;

  const expectedState = sessionStorage.getItem(OIDC_KEYS.state);
  const verifier = sessionStorage.getItem(OIDC_KEYS.verifier);
  const savedTokenEndpoint = sessionStorage.getItem(OIDC_KEYS.tokenEndpoint);
  sessionStorage.removeItem(OIDC_KEYS.state);
  sessionStorage.removeItem(OIDC_KEYS.verifier);
  sessionStorage.removeItem(OIDC_KEYS.tokenEndpoint);
  history.replaceState({}, "", "/");

  if (!expectedState || returnedState !== expectedState || !verifier) {
    clearOidcSession("Votre demande de connexion a expiré. Veuillez réessayer.");
    return true;
  }

  try {
    const endpoints = savedTokenEndpoint ? { tokenEndpoint: savedTokenEndpoint } : await resolveOidcEndpoints();
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: state.authConfig?.client_id || "",
      code,
      redirect_uri: oidcRedirectUri(),
      code_verifier: verifier
    });
    const resp = await fetch(endpoints.tokenEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: body.toString()
    });
    const tokData = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(tokData.error_description || tokData.error || `HTTP ${resp.status}`);
    const accessTok = typeof tokData.access_token === "string" ? tokData.access_token : "";
    const idTok = typeof tokData.id_token === "string" ? tokData.id_token : "";
    const chosen = accessTok.split(".").length === 3 ? accessTok : (idTok || accessTok);
    if (!chosen) throw new Error("Aucun jeton d'accès retourné par le fournisseur d'identité");

    state.oidcToken = chosen;
    state.oidcIdToken = idTok;
    sessionStorage.setItem(OIDC_KEYS.token, chosen);
    if (idTok) sessionStorage.setItem(OIDC_KEYS.idToken, idTok);
    updateOidcUiState();
    return true;
  } catch (err) {
    clearOidcSession(`Impossible de finaliser la connexion : ${err.message}`);
    return true;
  }
}

function authHeaders() {
  const h = { "Content-Type": "application/json" };
  const bearer = state.oidcToken || ($("bearerInput") ? $("bearerInput").value.trim() : "");
  if (bearer) {
    h["Authorization"] = `Bearer ${bearer}`;
  } else if (!state.oidcEnabled) {
    h["X-Trimtab-Actor"] = $("actorInput").value.trim() || "local-admin";
    h["X-Trimtab-Role"] = $("roleSelect").value || "human";
    h["X-Trimtab-Session"] = `ui-${h["X-Trimtab-Actor"]}`;
  }
  return h;
}

class OidcUnauthorizedError extends Error {
  constructor(msg) { super(msg); this.name = "OidcUnauthorizedError"; }
}

async function api(path, opts = {}) {
  const headers = Object.assign({}, authHeaders(), opts.headers || {});
  const res = await fetch(path, { ...opts, headers });
  let data = {};
  try { data = await res.json(); } catch {}
  if (res.status === 401 && state.oidcEnabled) {
    clearOidcSession("Votre session a expiré. Veuillez vous reconnecter.");
    throw new OidcUnauthorizedError(data.message || "Connexion requise");
  }
  if (!res.ok) {
    // Le statut et le code d'erreur suivent l'exception : l'appelant peut distinguer, par
    // exemple, un module hors licence (HTTP 402) d'une panne.
    const err = new Error(data.message || data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.code = data.error || "";
    throw err;
  }
  return data;
}

// Appel d'une route de module sous licence. Hors licence (HTTP 402), la route n'est plus
// appelée et l'appelant reçoit `fallback` : un module absent ne bloque jamais l'interface.
function moduleApi(flag, path, fallback) {
  if (state.unlicensed.has(flag)) return Promise.resolve(fallback);
  return api(path).catch(err => {
    if (err.status !== 402) throw err;
    state.unlicensed.add(flag);
    return fallback;
  });
}

async function loadLicensedModules() {
  try {
    const overview = await api("/v1/system/licence");
    state.unlicensed = new Set(
      (overview.flags || []).filter(f => f.category === "module" && !f.enabled).map(f => f.key)
    );
  } catch {
    // Vue indisponible : chaque module est alors découvert à son premier appel.
  }
}

/* ---------------- Modals, Sheet & Spotlight (Top Layer natif) ---------------- */
function openModal(title, html, onSubmit) {
  $("modalTitle").textContent = title;
  $("modalBody").innerHTML = html;
  openDialog($("modalBackdrop"));
  const form = $("modalBody").querySelector("form");
  if (form && onSubmit) {
    form.addEventListener("submit", async e => {
      e.preventDefault();
      try {
        await onSubmit(new FormData(form));
        closeModal();
      } catch (err) {
        toast(err.message, "err");
      }
    });
  }
}

function closeModal() {
  closeDialog($("modalBackdrop"));
}

function openTaskSheet() {
  openDialog($("taskInspectorPanel"));
}

function closeTaskSheet() {
  closeDialog($("taskInspectorPanel"));
}

function openSpotlight() {
  if (state.oidcEnabled && !state.oidcToken) return;
  openDialog($("spotlightBackdrop"));
  $("spotlightInput").value = "";
  state.spotlightIdx = 0;
  renderSpotlight("");
  setTimeout(() => $("spotlightInput").focus(), 20);
}

function closeSpotlight() {
  closeDialog($("spotlightBackdrop"));
}

function buildSpotlightCatalog(query) {
  const q = (query || "").trim().toLowerCase();
  const items = [];

  const actions = [
    { group: "Actions rapides", title: "Créer une nouvelle tâche", sub: `Dans ${projectDisplayName(state.project)}`, run: () => openCreateTaskModal() },
    { group: "Actions rapides", title: "Ouvrir une attente humaine", sub: "Demander une validation", run: () => openCreateWaitModal() },
    { group: "Actions rapides", title: "Nouveau projet (Step 0)", sub: "Assistant guidé sans YAML", run: () => { resetProjectWizard(); setView("projects"); } },
    { group: "Actions rapides", title: "Changer le thème Clair / Sombre", sub: "Apparence", run: () => $("btnTheme").click() },
    { group: "Actions rapides", title: "Actualiser les données", sub: "Synchroniser la vue", run: () => refreshAll().then(() => toast("Données actualisées", "ok")) }
  ];

  const navs = Object.entries(VIEW_TITLES).map(([v, label]) => ({
    group: "Navigation",
    title: label,
    sub: `Aller à ${label}`,
    run: () => setView(v)
  }));

  const taskHits = state.tasks.map(t => ({
    group: "Tâches du projet",
    title: `${t.id} — ${t.title}`,
    sub: `${t.state} • ${profileLabel(t.profile)}`,
    run: () => { setView("tasks"); inspectTask(t.id, false, true).catch(e => toast(e.message, "err")); }
  }));

  const projHits = state.projects.filter(p => p.project_id !== state.project).map(p => ({
    group: "Changer de projet",
    title: p.name?.trim() || p.project_id,
    sub: p.name?.trim() && p.name.trim() !== p.project_id ? `${p.project_id}${p.is_default ? " • par défaut" : ""}` : `Pack ${p.pack_id}`,
    run: () => {
      $("projectSelect").value = p.project_id;
      $("projectSelect").dispatchEvent(new Event("change"));
      toast(`Projet actif : ${p.name?.trim() || p.project_id}`, "ok");
    }
  }));

  for (const it of [...actions, ...taskHits, ...navs, ...projHits]) {
    if (!q || `${it.title} ${it.sub} ${it.group}`.toLowerCase().includes(q)) items.push(it);
  }
  return items.slice(0, 14);
}

function renderSpotlight(query) {
  state.spotlightItems = buildSpotlightCatalog(query);
  state.spotlightIdx = Math.min(state.spotlightIdx, Math.max(0, state.spotlightItems.length - 1));
  const box = $("spotlightResults");
  if (!state.spotlightItems.length) {
    box.innerHTML = '<div class="empty">Aucun résultat trouvé.</div>';
    return;
  }
  let html = "";
  let lastGroup = "";
  state.spotlightItems.forEach((it, idx) => {
    if (it.group !== lastGroup) {
      lastGroup = it.group;
      html += `<div class="spot-group">${esc(lastGroup)}</div>`;
    }
    html += `<div class="spot-item ${idx === state.spotlightIdx ? "active" : ""}" data-spot-idx="${idx}">
      <div class="spot-item-left"><span class="spot-item-title">${esc(it.title)}</span></div>
      <span class="spot-item-sub">${esc(it.sub)}</span>
    </div>`;
  });
  box.innerHTML = html;
}

/* ---------------- Navigation ---------------- */
function setGraphSubTab(tabName) {
  state.graphSubTab = tabName;
  document.querySelectorAll("#graphSubTabs .tab").forEach(t => t.classList.toggle("active", t.dataset.gtab === tabName));
  ["network", "vectors", "memory"].forEach(k => {
    const pane = $(`gtab-${k}`);
    if (pane) pane.style.display = k === tabName ? "block" : "none";
  });
  if (tabName === "network") {
    vectorMap?.stopLoop();
    graphExplorer?.load(false);
    setTimeout(() => graphExplorer?.resizeCanvas(), 20);
  } else if (tabName === "vectors") {
    graphExplorer?.stopLoop();
    vectorMap?.load(false);
    setTimeout(() => vectorMap?.resizeCanvas(), 20);
  } else {
    graphExplorer?.stopLoop();
    vectorMap?.stopLoop();
    if (!state.graphSymbols.length) runGraphSearch("").catch(() => {});
  }
}

function setView(viewName) {
  state.view = viewName;
  $("pageTitle").textContent = VIEW_TITLES[viewName] || "Trimtab";
  document.querySelectorAll(".view").forEach(v => v.classList.toggle("active", v.id === `view-${viewName}`));
  document.querySelectorAll(".nav-item").forEach(b => b.classList.toggle("active", b.dataset.view === viewName));
  closeSidebar();
  if (viewName !== "graph") {
    graphExplorer?.stopLoop();
    vectorMap?.stopLoop();
  }
  window.dispatchEvent(new CustomEvent("trimtab:view", { detail: viewName }));
  if (viewName === "admin") loadAdminData().catch(e => toast(e.message, "err"));
  if (viewName === "graph") setGraphSubTab(state.graphSubTab || "network");
  if (viewName === "radar") loadRadarAndResources().catch(e => toast(e.message, "err"));
  if (viewName === "projects") {
    renderProjectsManager();
    loadQuickBootstrap(state.project).catch(() => {});
    loadReindexAdmin().catch(() => {});
  }
}

/* ---------------- SSE Temps Réel ---------------- */
const SSE_DEBOUNCE_MS = 250;

function setLiveBadge(mode, label, title) {
  const badge = $("liveBadge"), dot = $("liveDot"), text = $("liveText");
  if (!badge || !dot || !text) return;
  badge.classList.remove("ok", "warn", "danger");
  dot.classList.remove("off", "warn");
  if (mode === "live") badge.classList.add("ok");
  else if (mode === "reconnecting") { badge.classList.add("warn"); dot.classList.add("warn"); }
  else dot.classList.add("off");
  text.textContent = label;
  if (title) badge.title = title;
}

function flashLiveBadge() {
  const badge = $("liveBadge");
  if (!badge) return;
  badge.classList.add("pulse");
  setTimeout(() => badge.classList.remove("pulse"), 360);
}

function disconnectLiveEvents(reason = "Hors ligne") {
  if (state.sseReconnectTimer) { clearTimeout(state.sseReconnectTimer); state.sseReconnectTimer = null; }
  if (state.sseDebounceTimer) { clearTimeout(state.sseDebounceTimer); state.sseDebounceTimer = null; }
  if (state.sse) { try { state.sse.close(); } catch {} state.sse = null; }
  state.sseProject = "";
  setLiveBadge("off", reason, "Flux temps réel SSE inactif");
}

function scheduleLiveRefresh(evPayload = null) {
  if (evPayload && (evPayload.kind === "packs" || evPayload.project_id === "*")) state.ssePendingPacksReload = true;
  if (state.sseDebounceTimer) clearTimeout(state.sseDebounceTimer);
  state.sseDebounceTimer = setTimeout(() => {
    state.sseDebounceTimer = null;
    runCoalescedLiveRefresh();
  }, SSE_DEBOUNCE_MS);
}

async function runCoalescedLiveRefresh() {
  if (state.oidcEnabled && !state.oidcToken) return;
  if (state.sseRefreshing) { state.ssePendingRefresh = true; return; }
  state.sseRefreshing = true;
  try {
    do {
      state.ssePendingRefresh = false;
      const reloadProjects = state.ssePendingPacksReload;
      state.ssePendingPacksReload = false;
      if (reloadProjects) await loadProjects(state.project);
      await refreshAll({ silent: true });
    } while (state.ssePendingRefresh);
  } catch (err) {
    if (!(err instanceof OidcUnauthorizedError)) console.warn("SSE refresh error:", err);
  } finally {
    state.sseRefreshing = false;
  }
}

async function connectLiveEvents() {
  if (state.oidcEnabled && !state.oidcToken) { disconnectLiveEvents("Auth requise"); return; }
  if (!state.project) return;
  if (typeof EventSource === "undefined") { setLiveBadge("off", "SSE indispo"); return; }

  disconnectLiveEvents("Connexion…");
  const targetProject = state.project;
  const p = encodeURIComponent(targetProject);
  let url = `/v1/projects/${p}/events`;

  state.sseProject = targetProject;
  const projLabel = projectDisplayName(targetProject);
  setLiveBadge("reconnecting", "Connexion…", `Connexion en direct : ${projLabel}`);

  if (state.oidcEnabled && state.oidcToken) {
    try {
      const issued = await api(`/v1/projects/${p}/events/ticket`, { method: "POST" });
      if (state.project !== targetProject) return;
      if (!issued?.ticket) throw new Error("ticket SSE vide");
      url += `?ticket=${encodeURIComponent(issued.ticket)}`;
    } catch {
      if (state.project !== targetProject) return;
      if (state.oidcEnabled && !state.oidcToken) { disconnectLiveEvents("Auth requise"); return; }
      setLiveBadge("reconnecting", "Reconnexion…", "Échec d'émission du ticket SSE");
      const delay = Math.min(state.sseReconnectDelay, 15000);
      state.sseReconnectDelay = Math.min(state.sseReconnectDelay * 2, 15000);
      if (state.sseReconnectTimer) { clearTimeout(state.sseReconnectTimer); state.sseReconnectTimer = null; }
      state.sseReconnectTimer = setTimeout(() => {
        state.sseReconnectTimer = null;
        if (!document.hidden) connectLiveEvents();
      }, delay);
      return;
    }
  }

  const es = new EventSource(url);
  state.sse = es;

  const markLive = () => {
    if (state.sse !== es) return;
    state.sseReconnectDelay = 1000;
    setLiveBadge("live", "En direct", `Synchronisation en direct active sur « ${projectDisplayName(state.project)} »`);
  };
  es.addEventListener("open", markLive);
  es.addEventListener("connected", markLive);
  es.addEventListener("mutation", e => {
    if (state.sse !== es) return;
    flashLiveBadge();
    let payload = null;
    try { payload = JSON.parse(e.data); } catch {}
    // Avancement de réindexation : mise à jour locale sans recharger les données (V1.9.0).
    if (payload?.action === "codegraph_reindex_progress") { reindexOnEvent(payload); return; }
    if (payload?.action === "codegraph_reindex_finished") reindexOnEvent(payload);
    scheduleLiveRefresh(payload);
  });
  es.addEventListener("resync", () => {
    if (state.sse !== es) return;
    flashLiveBadge();
    scheduleLiveRefresh({ kind: "resync" });
  });
  es.addEventListener("error", () => {
    if (state.sse !== es) return;
    try { es.close(); } catch {}
    state.sse = null;
    if (state.oidcEnabled && !state.oidcToken) { setLiveBadge("off", "Auth requise"); return; }
    if (document.hidden) { setLiveBadge("reconnecting", "En pause"); return; }
    const waitMs = state.sseReconnectDelay;
    state.sseReconnectDelay = Math.min(state.sseReconnectDelay * 2, 15000);
    setLiveBadge("reconnecting", "Reconnexion…", `Nouvelle tentative dans ${Math.round(waitMs / 1000)} s`);
    if (state.sseReconnectTimer) { clearTimeout(state.sseReconnectTimer); state.sseReconnectTimer = null; }
    state.sseReconnectTimer = setTimeout(() => {
      state.sseReconnectTimer = null;
      if (!document.hidden) connectLiveEvents();
    }, waitMs);
  });
}

/* ---------------- Data Loading & Rendering ---------------- */
async function loadProjects(keepProjectId = null) {
  const projects = await api("/v1/projects");
  state.projects = projects;
  const sel = $("projectSelect");
  sel.innerHTML = "";
  for (const p of projects) {
    const opt = document.createElement("option");
    opt.value = p.project_id;
    opt.textContent = (p.name && p.name.trim()) ? p.name.trim() : p.project_id;
    sel.appendChild(opt);
  }
  const urlProject = new URLSearchParams(window.location.search).get("project")
    || sessionStorage.getItem(OIDC_RETURN_PROJECT_KEY)
    || "";
  if (sessionStorage.getItem(OIDC_RETURN_PROJECT_KEY)) {
    sessionStorage.removeItem(OIDC_RETURN_PROJECT_KEY);
  }
  const lastProject = readLastProject();
  const preferred = (keepProjectId && projects.find(p => p.project_id === keepProjectId))
    || (urlProject && projects.find(p => p.project_id === urlProject))
    || (lastProject && projects.find(p => p.project_id === lastProject))
    || projects.find(p => p.is_default)
    || projects[0];
  if (preferred) {
    state.project = preferred.project_id;
    sel.value = state.project;
    persistLastProject(state.project);
  }
  comboboxes.get("projectSelect")?.syncFromSelect();
}

async function refreshAll(opts = {}) {
  const p = encodeURIComponent(state.project);
  try {
    const [tasksRes, waitsRes, inboxRes, reposRes, auditRes, overviewRes, packRes, execRes] = await Promise.all([
      api(`/v1/projects/${p}/tasks?limit=150`),
      api(`/v1/projects/${p}/waits?limit=80`),
      api(`/v1/projects/${p}/inbox?limit=80`),
      moduleApi("module.forge", `/v1/projects/${p}/repos/status?limit=40`, { sync_states: [], jobs: [] }),
      api(`/v1/projects/${p}/audit?limit=80`),
      api("/v1/admin/overview"),
      api(`/v1/admin/projects/${p}/pack`).catch(() => null),
      moduleApi("module.exec", `/v1/projects/${p}/exec?limit=80`, { enabled: false, targets: [], runs: [] })
        .catch(() => ({ enabled: false, targets: [], runs: [] }))
    ]);
    state.tasks = tasksRes.tasks || [];
    state.waits = waitsRes.waits || [];
    state.inbox = inboxRes.items || [];
    state.reposStatus = reposRes;
    state.audit = auditRes.events || [];
    state.overview = overviewRes;
    state.packDetail = packRes;
    state.execRuns = execRes.runs || [];
    state.execMeta = {
      enabled: Boolean(execRes.enabled),
      targets: execRes.targets || [],
      default_timeout_secs: execRes.default_timeout_secs,
      approval_ttl_secs: execRes.approval_ttl_secs
    };

    updateOidcUiState();
    renderAll();
    loadDesignSummary().catch(() => {});
    loadReindexJobs().catch(() => {});
    if (state.view === "projects") loadReindexAdmin().catch(() => {});
    if (state.view !== "radar") loadRadarBadge().catch(() => {});
    if (state.selectedTaskId && state.tasks.some(t => t.id === state.selectedTaskId)) {
      const sheetOpen = Boolean($("taskInspectorPanel")?.open);
      await inspectTask(state.selectedTaskId, false, sheetOpen);
    }
    if (state.view === "admin") await loadBootstrapKit();
  } catch (err) {
    if (!(err instanceof OidcUnauthorizedError) && !opts.silent) {
      toast(`Erreur de chargement : ${err.message}`, "err");
    }
  }
}

function renderAll() {
  const activeTasks = state.tasks.filter(t => !["suspendue", "clos", "annulee"].includes(t.state));
  const openInbox = state.inbox.filter(i => i.status === "new" || i.status === "triaged");
  const metrics = state.packDetail?.metrics || {};

  $("navTasksCount").textContent = activeTasks.length;
  $("navWaitsCount").textContent = state.waits.length;
  $("navWaitsCount").className = state.waits.length ? "nav-pill warn" : "nav-pill";
  const pendingExecCount = state.execRuns.filter(r => r.status === "pending_approval").length;
  if ($("navExecCount")) {
    $("navExecCount").textContent = pendingExecCount > 0 ? pendingExecCount : state.execRuns.length;
    $("navExecCount").className = pendingExecCount > 0 ? "nav-pill danger" : "nav-pill";
  }
  $("navSymbolsCount").textContent = fmtNum(metrics.code_symbols ?? 0);
  $("navReposCount").textContent = (state.packDetail?.repos?.repositories || []).length;
  $("graphStatsBadge").textContent = `${plural(metrics.code_symbols ?? 0, "symbole", "symboles")} • ${plural(metrics.code_edges ?? 0, "arête", "arêtes")}`;

  renderDashboard(metrics, activeTasks, openInbox);
  renderKanban();
  renderWaitsAndInbox(openInbox);
  renderExecView();
  renderRepos();
  renderAdvisorSelector();
  renderAudit();
  renderAdmin();
  renderProjectsManager();
  populateVaultSelector();
  if (state.view === "radar") loadRadarAndResources().catch(() => {});
  if (state.view === "projects") loadQuickBootstrap(state.project).catch(() => {});
}

function renderDashboard(m, activeTasks, openInbox) {
  const viewer = getCurrentViewer();
  const blocking = m.waits_blocking_open ?? state.waits.filter(w => w.blocking).length;
  const st = state.overview?.storage;
  const qOk = state.overview?.engine?.qdrant_reachable;
  const hour = new Date().getHours();
  const greet = hour < 18 ? "Bonjour" : "Bonsoir";
  const displayName = viewer.greetingName || "";

  const projLabel = projectDisplayName(state.project);
  $("dashHeroTitle").textContent = `${greet}${displayName ? ` ${displayName}` : ""}`;
  $("dashHeroSub").textContent = blocking > 0
    ? `${plural(blocking, "validation bloquante attend", "validations bloquantes attendent")} votre décision sur « ${projLabel} ».`
    : activeTasks.length > 0
      ? `Tout est fluide sur « ${projLabel} » — ${plural(activeTasks.length, "tâche", "tâches")} en cours et aucune attente bloquante.`
      : `Espace « ${projLabel} » prêt — lancez une tâche ou explorez le graphe de code.`;

  $("dashKpis").innerHTML = `
    <div class="kpi clickable ${blocking > 0 ? "warn" : ""}" data-goto="waits">
      <div class="kpi-top">
        <span class="kpi-label">Attentes bloquantes</span>
        <span class="kpi-icon ${blocking > 0 ? "warn" : "ok"}"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg></span>
      </div>
      <div class="kpi-val">${blocking}</div>
      <div class="kpi-sub">${plural(state.waits.length, "attente ouverte", "attentes ouvertes")}</div>
    </div>
    <div class="kpi clickable" data-goto="tasks">
      <div class="kpi-top">
        <span class="kpi-label">Tâches actives</span>
        <span class="kpi-icon"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg></span>
      </div>
      <div class="kpi-val">${activeTasks.length}</div>
      <div class="kpi-sub">${m.tasks_suspended ?? 0} en pause • ${plural(m.tasks_closed ?? 0, "close", "closes")}</div>
    </div>
    <div class="kpi clickable" data-goto="waits">
      <div class="kpi-top">
        <span class="kpi-label">Inbox ouverte</span>
        <span class="kpi-icon purple"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/></svg></span>
      </div>
      <div class="kpi-val">${openInbox.length}</div>
      <div class="kpi-sub">Idées à trier</div>
    </div>
    <div class="kpi clickable" data-goto="graph">
      <div class="kpi-top">
        <span class="kpi-label">Graphe de code</span>
        <span class="kpi-icon"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><circle cx="6" cy="6" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="12" cy="18" r="3"/><path d="M8.5 7.5L11 15.5M15.5 7.5L13 15.5"/></svg></span>
      </div>
      <div class="kpi-val">${fmtNum(m.code_symbols ?? 0)}</div>
      <div class="kpi-sub">${plural(m.code_files ?? 0, "fichier", "fichiers")} • ${plural(m.code_edges ?? 0, "lien", "liens")}</div>
    </div>
    <div class="kpi clickable" data-goto="admin">
      <div class="kpi-top">
        <span class="kpi-label">Base &amp; Vecteurs</span>
        <span class="kpi-icon ${qOk ? "ok" : "warn"}"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg></span>
      </div>
      <div class="kpi-val">${st ? fmtBytes(st.db_size_bytes) : "—"}</div>
      <div class="kpi-sub">Qdrant : ${qOk ? "Connecté" : "Hors ligne"}</div>
    </div>`;

  $("dashWaitsBadge").textContent = state.waits.length;
  $("dashWaitsList").innerHTML = state.waits.length
    ? state.waits.slice(0, 4).map(waitCardHtml).join("")
    : '<div class="empty">Aucune validation en attente — voie libre.</div>';

  const recentTasks = state.tasks.filter(t => !["clos", "annulee"].includes(t.state)).slice(0, 5);
  $("dashTasksList").innerHTML = recentTasks.length
    ? recentTasks.map(t => `
      <div class="item-card clickable" data-open-task="${esc(t.id)}">
        <div class="between">
          <div style="font-weight:600;font-size:13.5px">${esc(t.title)}</div>
          <span class="badge accent">${esc(t.state)}</span>
        </div>
        <div class="meta">
          <span class="mono">${esc(t.id)}</span>
          <span class="badge ${t.profile === "critique" ? "warn" : ""}">${esc(profileLabel(t.profile))}</span>
          ${t.next_action ? `<span>${esc(t.next_action)}</span>` : ""}
        </div>
      </div>`).join("")
    : '<div class="empty">Aucune tâche active dans ce projet.</div>';

  $("dashInboxList").innerHTML = openInbox.length
    ? openInbox.slice(0, 4).map(i => `
      <div class="item-card">
        <div class="between">
          <span style="font-weight:550">${esc(i.title)}</span>
          <button class="xs primary pill" data-promote-inbox="${esc(i.id)}">Promouvoir</button>
        </div>
      </div>`).join("")
    : '<div class="empty">Boîte de capture vide.</div>';

  $("dashAuditList").innerHTML = state.audit.length
    ? state.audit.slice(0, 6).map(e => `
      <div class="timeline-item">
        <span class="timeline-dot"></span>
        <div style="flex:1;min-width:0">
          <div class="between">
            <strong style="font-size:12.5px">${esc(e.action)}</strong>
            <span class="mono" style="font-size:11px;color:var(--soft)" title="${esc(e.created_at)}">${esc(fmtClock(e.created_at))}</span>
          </div>
          <div class="meta" style="font-size:11.5px">
            <span class="mono">${esc(e.entity_id)}</span>
            <span title="${esc(e.actor)}">par ${esc(formatActorLabel(e.actor))}</span>
          </div>
        </div>
      </div>`).join("")
    : '<div class="empty">Aucune activité récente.</div>';
}

const DESIGN_STATE_LABEL = { live: "en direct", headless: "headless", unreachable: "injoignable", disabled: "désactivé" };
const DESIGN_STATE_NOTE = {
  live: "Application OpenPencil connectée : les modifications s'affichent en direct.",
  headless: "Rendu à la demande, sans fenêtre : aucun port ouvert, rien ne tourne au repos."
};

async function loadDesignSummary() {
  const badge = $("dashDesignBadge");
  const body = $("dashDesignBody");
  if (!badge || !body || !state.project) return;
  const p = encodeURIComponent(state.project);
  try {
    const status = await moduleApi("module.design", `/v1/projects/${p}/design/status`, null);
    if (!status) {
      badge.textContent = "hors licence";
      badge.className = "badge warn";
      body.innerHTML = '<div class="empty">Studio de design non inclus dans la licence de cette instance.</div>';
      return;
    }
    const st = status.state || "disabled";
    badge.textContent = DESIGN_STATE_LABEL[st] || st;
    badge.className = st === "live" ? "badge ok" : st === "headless" ? "badge accent" : st === "unreachable" ? "badge warn" : "badge";
    if (!status.enabled) {
      body.innerHTML = '<div class="empty">OpenPencil désactivé (ajoutez <code>design.yaml</code> au pack pour l’activer).</div>';
      return;
    }
    const filesRes = await api(`/v1/projects/${p}/design/files?limit=6`);
    const files = filesRes.files || [];
    const modeTag = status.read_only ? "lecture seule" : "écriture active";
    const meta = `<div class="meta" style="margin-bottom:8px"><span class="badge">${esc(status.provider || "openpencil")}</span><span class="badge ${status.read_only ? "" : "accent"}">${esc(modeTag)}</span>${status.version ? `<span class="mono">v${esc(status.version)}</span>` : ""}</div>`;
    const note = DESIGN_STATE_NOTE[st] || status.detail || "";
    const noteHtml = note ? `<p class="xp-note" style="margin-bottom:10px" title="${esc(status.detail || "")}">${esc(note)}</p>` : "";
    const list = files.length
      ? files.map(f => `<div class="item-card"><div class="between"><span class="mono" style="font-size:12px">${esc(f.relative_path)}</span><span class="badge">${fmtBytes(f.size_bytes)}</span></div></div>`).join("")
      : '<div class="empty">Aucun fichier <code>.op</code> détecté dans les racines autorisées.</div>';
    body.innerHTML = meta + noteHtml + list;
  } catch {
    badge.textContent = "indisponible";
    badge.className = "badge";
    body.innerHTML = '<div class="empty">État du studio de design indisponible.</div>';
  }
}

/* ---------------- Kanban + Vue Liste triable (aria-sort) ---------------- */
const STATE_RANK = { triage: 1, plan: 2, execution: 3, verification: 4, en_attente_utilisateur: 5, suspendue: 6, clos: 7 };
const PROFILE_RANK = { leger: 1, standard: 2, critique: 3 };

function sortTasksForList(tasks) {
  const { key, dir } = state.taskSort;
  const mul = dir === "asc" ? 1 : -1;
  return tasks.slice().sort((a, b) => {
    if (key === "state") return ((STATE_RANK[a.state] || 99) - (STATE_RANK[b.state] || 99)) * mul;
    if (key === "profile") return ((PROFILE_RANK[a.profile] || 99) - (PROFILE_RANK[b.profile] || 99)) * mul;
    const va = String(a[key] ?? "");
    const vb = String(b[key] ?? "");
    return va.localeCompare(vb, "fr", { numeric: true, sensitivity: "base" }) * mul;
  });
}

function updateSortHeaders() {
  const row = $("taskListSortHead");
  if (!row) return;
  row.querySelectorAll("th[aria-sort]").forEach(th => {
    const btn = th.querySelector("[data-sort-key]");
    const ind = th.querySelector(".sort-ind");
    if (!btn) return;
    if (btn.dataset.sortKey === state.taskSort.key) {
      th.setAttribute("aria-sort", state.taskSort.dir === "asc" ? "ascending" : "descending");
      if (ind) ind.textContent = state.taskSort.dir === "asc" ? "↑" : "↓";
    } else {
      th.setAttribute("aria-sort", "none");
      if (ind) ind.textContent = "↕";
    }
  });
}

function renderKanban() {
  const cols = [
    ["triage", "Triage"],
    ["plan", "Plan"],
    ["execution", "Exécution"],
    ["verification", "Vérification"],
    ["suspendue", "En pause"],
    ["clos", "Clos"],
    ["annulee", "Annulée"]
  ];
  const prof = $("taskProfileFilter").value;
  const q = $("taskSearchInput").value.trim().toLowerCase();
  const filtered = state.tasks.filter(t => {
    if (prof && t.profile !== prof) return false;
    if (q && !`${t.id} ${t.title} ${t.description || ""} ${t.next_action || ""}`.toLowerCase().includes(q)) return false;
    return true;
  });

  $("kanbanBoard").innerHTML = cols.map(([key, label]) => {
    const list = filtered.filter(t => key === "suspendue"
      ? (t.state === "suspendue" || t.state === "en_attente_utilisateur")
      : t.state === key);
    return `<div class="col">
      <div class="col-head">
        <span class="col-head-left"><span class="stage-dot ${key}"></span>${esc(label)}</span>
        <span class="badge">${list.length}</span>
      </div>
      ${list.length ? list.map(t => {
        const cardCls = [
          "item-card clickable",
          state.selectedTaskId === t.id ? "selected" : "",
          t.state === "en_attente_utilisateur" ? "waiting" : t.profile === "critique" && t.state !== "clos" ? "critique" : ""
        ].filter(Boolean).join(" ");
        return `
        <div class="${cardCls}" data-select-task="${esc(t.id)}">
          <div class="between">
            <span class="mono" style="color:var(--muted);font-weight:600">${esc(t.id)}</span>
            <div class="row" style="gap:4px">
              ${t.state === "en_attente_utilisateur" ? '<span class="badge danger">attente</span>' : ""}
              <span class="badge ${t.profile === "critique" ? "warn" : t.profile === "leger" ? "ok" : ""}">${esc(profileLabel(t.profile))}</span>
            </div>
          </div>
          <div class="task-card-title">${esc(t.title)}</div>
          <div class="meta" style="font-size:11.5px;flex-wrap:nowrap;min-width:0"><span style="flex:0 0 auto">v${t.version}</span>${t.owner_session ? `<span class="task-owner-chip" title="${esc(t.owner_session)}">${esc(formatSessionLabel(t.owner_session))}</span>` : ""}</div>
        </div>`;
      }).join("") : '<div class="empty" style="padding:20px 4px">—</div>'}
    </div>`;
  }).join("");

  updateSortHeaders();
  if ($("taskListBody")) {
    const sorted = sortTasksForList(filtered);
    $("taskListBody").innerHTML = sorted.length
      ? sorted.map(t => `
        <tr data-select-task="${esc(t.id)}" style="cursor:pointer">
          <td class="mono" style="font-weight:600;white-space:nowrap">${esc(t.id)}</td>
          <td style="font-weight:550">${esc(t.title)}</td>
          <td><span class="badge ${t.state === "clos" ? "ok" : t.state === "en_attente_utilisateur" ? "danger" : "accent"}">${esc(t.state)}</span></td>
          <td><span class="badge ${t.profile === "critique" ? "warn" : t.profile === "leger" ? "ok" : ""}">${esc(profileLabel(t.profile))}</span></td>
          <td style="color:var(--muted)" title="${t.owner_session ? esc(t.owner_session) : ""}">${t.owner_session ? esc(formatSessionLabel(t.owner_session)) : "—"}</td>
          <td style="text-align:right"><button class="xs ghost">Ouvrir →</button></td>
        </tr>`).join("")
      : '<tr><td colspan="6" class="empty">Aucune tâche ne correspond à ces filtres.</td></tr>';
  }
}

/* ---------------- Parcours Guidé Tâches & Portes 1-clic ---------------- */
const NOMINAL_STAGES = [
  { id: "triage", label: "Triage" },
  { id: "plan", label: "Plan" },
  { id: "execution", label: "Exécution" },
  { id: "verification", label: "Vérification" },
  { id: "clos", label: "Clos" }
];
const NEXT_STAGE_MAP = { triage: "plan", plan: "execution", execution: "verification", verification: "clos" };

function getCurrentViewer() {
  if (state.oidcEnabled) {
    const ident = state.oidcIdentity;
    const role = ident?.role || state.overview?.viewer?.role || "agent";
    const actor = ident?.actor || state.overview?.viewer?.actor || "oidc";
    const displayName = ident?.displayName || actor;
    const greetingName = ident?.greetingName ?? formatGreetingName(displayName);
    return { actor, displayName, greetingName, role, sessionId: `ui-${actor}`, isHuman: role === "human" };
  }
  const actor = ($("actorInput")?.value || "local-admin").trim() || "local-admin";
  const role = $("roleSelect")?.value || state.overview?.viewer?.role || "human";
  return { actor, displayName: formatActorLabel(actor), greetingName: formatGreetingName(actor === "local-admin" ? "" : actor), role, sessionId: `ui-${actor}`, isHuman: role === "human" };
}

function getGateDef(gateId) {
  return (state.packDetail?.protocol?.gates || []).find(g => g.id === gateId) || null;
}

function getProfileTransitionGates(profile, fromState, toState) {
  const req = state.packDetail?.protocol?.profiles?.[profile]?.required_gates;
  return req ? (req[`${fromState}->${toState}`] || []) : [];
}

function defaultEvidenceKindForGate(gateDef) {
  if (!gateDef) return "manual";
  if (gateDef.kind === "user_wait" || gateDef.kind === "manual") return "manual";
  if (["test", "ci", "diff", "probe"].includes(gateDef.kind)) return gateDef.kind;
  return "manual";
}

function gateKindLabel(kind) {
  const map = { user_wait: "porte humaine", manual: "manuel", test: "tests", ci: "CI", diff: "diff", probe: "sonde" };
  return map[kind] || kind || "porte";
}

function renderTaskTrajectoryHtml(task, gatesNext) {
  const isPaused = task.state === "suspendue" || task.state === "en_attente_utilisateur";
  const effectiveState = isPaused ? (task.previous_state || "plan") : task.state;
  const curIdx = NOMINAL_STAGES.findIndex(s => s.id === effectiveState);
  const nextStatusByGate = new Map((gatesNext || []).map(g => [g.gate_id, g.status]));

  const parts = [];
  NOMINAL_STAGES.forEach((st, idx) => {
    const isDone = curIdx >= 0 && idx < curIdx;
    const isCurrent = idx === curIdx;
    const isNext = !isPaused && curIdx >= 0 && idx === curIdx + 1;
    const cls = ["stage-step", isDone ? "done" : "", isCurrent ? (isPaused ? "paused" : "current") : "", isNext ? "next" : ""].filter(Boolean).join(" ");

    let reqGates = [];
    if (idx > 0) reqGates = getProfileTransitionGates(task.profile, NOMINAL_STAGES[idx - 1].id, st.id);
    const statusIcon = isDone ? "✓" : isCurrent ? (isPaused ? "⏸" : "●") : isNext ? "→" : "";

    parts.push(`<div class="${cls}">
      <div class="stage-step-head"><span>${esc(st.label)}</span><span>${statusIcon}</span></div>
      ${isCurrent && isPaused ? `<div class="meta" style="font-size:11px;color:var(--warn)">${esc(task.state === "en_attente_utilisateur" ? "Attente humaine" : "Suspendue")}</div>` : ""}
      ${reqGates.length ? `<div class="stage-step-gates">${reqGates.map(gid => {
        const gDef = getGateDef(gid);
        const isHumanGate = gDef?.kind === "user_wait";
        const curStatus = isNext ? nextStatusByGate.get(gid) : (isDone || isCurrent) ? "passed" : null;
        const pCls = curStatus === "passed" ? "passed" : isHumanGate ? "human" : "";
        const prefix = curStatus === "passed" ? "✓ " : isHumanGate ? "● " : "";
        return `<span class="stage-mini-pill ${pCls}" title="${esc(gDef?.description || gid)}">${prefix}${esc(gid)}</span>`;
      }).join("")}</div>` : `<div class="meta" style="font-size:10.5px">${idx === 0 ? "Départ" : "Direct"}</div>`}
    </div>`);
    if (idx < NOMINAL_STAGES.length - 1) parts.push('<div class="stage-arrow" aria-hidden="true">›</div>');
  });

  return `<div class="stage-track-wrap"><div class="stage-track" aria-label="Trajectoire vers clos">${parts.join("")}</div></div>`;
}

function openEvidenceModalForGate(task, gatesNext, preselectedGateId = null) {
  const p = encodeURIComponent(state.project);
  const tid = encodeURIComponent(task.id);
  const allGates = (state.packDetail?.protocol?.gates || []).map(g => g.id);
  const gateOptions = Array.from(new Set([...(preselectedGateId ? [preselectedGateId] : []), ...gatesNext.map(g => g.gate_id), ...allGates]));
  const selectedId = preselectedGateId || gateOptions[0] || "";
  const selectedDef = getGateDef(selectedId);
  const defaultKind = defaultEvidenceKindForGate(selectedDef);
  const kindList = ["manual", "test", "ci", "diff", "probe"];
  const placeholder = selectedDef?.kind === "user_wait"
    ? "Ex : Validation humaine confirmée après revue."
    : selectedDef?.description || "Ex : cargo test 100 % vert";

  openModal(`Enregistrer une preuve — ${task.id}`, `<form style="display:flex;flex-direction:column;gap:12px">
    <div class="field"><label>Porte (gate_id)</label>
      <select name="gate_id" id="evModalGateSelect">${gateOptions.map(g => {
        const gd = getGateDef(g);
        return `<option value="${esc(g)}" ${g === selectedId ? "selected" : ""}>${esc(g)}${gd ? ` (${esc(gateKindLabel(gd.kind))})` : ""}</option>`;
      }).join("")}</select>
    </div>
    ${selectedDef?.description ? `<div class="meta">${esc(selectedDef.description)}</div>` : ""}
    <div class="grid-2" style="gap:10px">
      <div class="field"><label>Type de preuve</label>
        <select name="kind" id="evModalKindSelect">${kindList.map(k => `<option value="${k}" ${k === defaultKind ? "selected" : ""}>${k}</option>`).join("")}</select>
      </div>
      <div class="field"><label>Statut</label>
        <select name="status"><option value="passed" selected>passed</option><option value="failed">failed</option><option value="pending">pending</option></select>
      </div>
    </div>
    <div class="field"><label>Résumé factuel</label><textarea name="summary" required placeholder="${esc(placeholder)}"></textarea></div>
    <button class="primary pill" type="submit">Enregistrer la preuve</button>
  </form>`, async fd => {
    await api(`/v1/projects/${p}/tasks/${tid}/evidences`, {
      method: "POST",
      body: JSON.stringify({ gate_id: fd.get("gate_id"), kind: fd.get("kind"), status: fd.get("status"), summary: fd.get("summary"), source: "api" })
    });
    toast(`Preuve enregistrée sur ${fd.get("gate_id")}`, "ok");
    await refreshAll();
  });

  const gSel = document.getElementById("evModalGateSelect");
  const kSel = document.getElementById("evModalKindSelect");
  gSel?.addEventListener("change", () => {
    const def = getGateDef(gSel.value);
    if (kSel && def) kSel.value = defaultEvidenceKindForGate(def);
  });
}

async function inspectTask(taskId, includeAdvisor = false, shouldOpenSheet = true) {
  state.selectedTaskId = taskId;
  renderKanban();
  if (shouldOpenSheet) openTaskSheet();

  const p = encodeURIComponent(state.project);
  const url = `/v1/projects/${p}/tasks/${encodeURIComponent(taskId)}/context${includeAdvisor ? "?include_advisor=true" : ""}`;
  const jit = await api(url);
  state.selectedTaskJit = jit;
  const t = jit.task;
  const viewer = getCurrentViewer();
  $("inspTaskBadge").textContent = `${t.id} • ${t.state} • ${profileLabel(t.profile)}`;

  const nextState = NEXT_STAGE_MAP[t.state] || null;
  const gatesNext = jit.gates_next?.gates || [];
  const blockingWaits = jit.blocking_waits || [];
  const missingGates = gatesNext.filter(g => g.status !== "passed");
  const missingHumanGates = missingGates.filter(g => getGateDef(g.gate_id)?.kind === "user_wait");
  const missingTechGates = missingGates.filter(g => getGateDef(g.gate_id)?.kind !== "user_wait");

  const sessionOwnedByOther = Boolean(t.owner_session && t.owner_session !== viewer.sessionId);
  const sessionBlocked = !viewer.isHuman && sessionOwnedByOther;
  const canTransitionNow = Boolean(nextState && jit.gates_next?.ready && !sessionBlocked && blockingWaits.length === 0);
  const canOneClickValidateAndAdvance = Boolean(
    nextState && viewer.isHuman && !sessionBlocked && blockingWaits.length === 0 &&
    missingHumanGates.length > 0 && missingTechGates.length === 0
  );

  const blockers = [];
  if (t.state === "en_attente_utilisateur") {
    blockers.push(`En attente utilisateur : résolvez ${blockingWaits.length > 1 ? `les ${blockingWaits.length} attentes` : "l'attente"} ci-dessous pour reprendre vers « ${t.previous_state || "execution"} ».`);
  } else if (t.state === "suspendue") {
    blockers.push(`Tâche suspendue : cliquez sur « Reprendre » pour revenir à « ${t.previous_state || "execution"} ».`);
  } else if (nextState) {
    if (sessionBlocked) blockers.push(`Prise en charge par « ${formatSessionLabel(t.owner_session)} » : passez en mode Humain ou libérez le verrou.`);
    if (blockingWaits.length > 0) blockers.push(`${plural(blockingWaits.length, "attente humaine bloquante ouverte", "attentes humaines bloquantes ouvertes")}.`);
    for (const g of missingGates) {
      const def = getGateDef(g.gate_id);
      if (def?.kind === "user_wait") {
        blockers.push(viewer.isHuman
          ? `Porte humaine « ${g.gate_id} » à valider ci-dessous.`
          : `Porte humaine « ${g.gate_id} » : rôle Humain requis.`);
      } else {
        blockers.push(`Porte technique « ${g.gate_id} » (${GATE_STATUS_LABEL[g.status] || g.status}) : enregistrez une preuve vérifiée.`);
      }
    }
  }

  const transitionDisabledTitle = blockers.length
    ? `Transition vers ${nextState} bloquée : ${blockers.join(" ")}`
    : `Faire passer ${t.id} vers ${nextState}`;

  $("inspActions").innerHTML = `
    ${canOneClickValidateAndAdvance ? `<button class="sm primary pill" id="btnValidateAndTransition" data-target="${esc(nextState)}">✓ Valider &amp; passer en ${esc(nextState)}</button>` : ""}
    ${nextState ? `<button class="sm pill ${canTransitionNow ? "ok" : ""}" id="btnTransitionNext" data-target="${esc(nextState)}" ${canTransitionNow ? "" : "disabled"} title="${esc(transitionDisabledTitle)}">Passer en ${esc(nextState)} →</button>` : ""}
    ${t.state === "suspendue" ? `<button class="sm ok pill" id="btnResumeTask" data-target="${esc(t.previous_state || "execution")}">Reprendre (${esc(t.previous_state || "execution")})</button>` : ""}
    <button class="sm" id="btnRecordEvidence">+ Preuve</button>
    <button class="sm" id="btnClaimTask">${t.owner_session === viewer.sessionId ? "Re-revendiquer" : "Revendiquer"}</button>
    ${t.owner_session ? '<button class="sm" id="btnReleaseTask">Libérer</button>' : ""}
    ${!["clos", "annulee"].includes(t.state) ? '<button class="sm" id="btnAmendTask">Amender</button>' : ""}
    ${!["clos", "annulee", "suspendue", "en_attente_utilisateur"].includes(t.state) ? '<button class="sm warn" id="btnPushUrgent">Urgence</button>' : ""}
    ${!["clos", "annulee"].includes(t.state) ? '<button class="sm danger" id="btnCancelTask">Annuler</button>' : ""}
    <button class="sm" id="btnRunJitFromTask">JiT Tests</button>
    <button class="sm" id="btnCopyJitJson">JSON</button>
  `;

  const blockerBannerHtml = t.state === "clos"
    ? `<div class="blocker-box ok"><strong>✓ Tâche close</strong><div class="meta">Toutes les portes du profil « ${esc(profileLabel(t.profile))} » ont été validées.</div></div>`
    : t.state === "annulee"
      ? `<div class="blocker-box warn"><strong>⊘ Tâche annulée (${esc(t.close_reason || "cancelled")})</strong><div class="meta">${t.duplicate_of ? `Doublon de ${esc(t.duplicate_of)} • ` : ""}${esc(t.next_action || "Clôture sans exécution")}</div></div>`
    : blockers.length
      ? `<div class="blocker-box ${sessionBlocked || blockingWaits.length ? "danger" : "warn"}">
          <div class="between">
            <strong>${nextState ? `Transition ${esc(t.state)} → ${esc(nextState)} en attente` : `Tâche en pause (${esc(t.state)})`}</strong>
            <span class="badge ${sessionBlocked || blockingWaits.length ? "danger" : "warn"}">${plural(blockers.length, "point", "points")}</span>
          </div>
          <ul class="blocker-list">${blockers.map(b => `<li>${esc(b)}</li>`).join("")}</ul>
        </div>`
      : nextState
        ? `<div class="blocker-box ok"><div class="between"><strong>✓ Prêt pour passer en ${esc(nextState)}</strong><span class="badge ok">Toutes les portes au vert</span></div></div>`
        : "";

  const gatesHtml = nextState
    ? (gatesNext.length
      ? gatesNext.map(g => {
          const def = getGateDef(g.gate_id);
          const isHumanGate = def?.kind === "user_wait";
          const passed = g.status === "passed";
          let actionHtml = "";
          if (passed) actionHtml = '<span class="badge ok">✓ Validée</span>';
          else if (isHumanGate) {
            actionHtml = viewer.isHuman
              ? `<div class="row" style="gap:5px">
                  <button class="sm ok pill" data-quick-validate-gate="${esc(g.gate_id)}">✓ Valider</button>
                  <button class="sm ghost" data-open-evidence-gate="${esc(g.gate_id)}" title="Avec note">Note</button>
                </div>`
              : '<span class="badge danger">Rôle Humain requis</span>';
          } else {
            actionHtml = `<button class="sm" data-open-evidence-gate="${esc(g.gate_id)}">+ Preuve</button>`;
          }
          return `<div class="gate-row ${esc(g.status)} ${isHumanGate ? "human" : ""}">
            <div class="gate-info">
              <div class="row" style="gap:6px">
                <strong class="mono">${esc(g.gate_id)}</strong>
                <span class="badge ${isHumanGate ? "warn" : ""}">${esc(gateKindLabel(def?.kind))}</span>
              </div>
              ${def?.description ? `<div class="gate-desc">${esc(def.description)}</div>` : ""}
            </div>
            ${actionHtml}
          </div>`;
        }).join("")
      : `<div style="font-size:12.5px;color:var(--muted)">Aucune porte bloquante pour passer en <strong>${esc(nextState)}</strong>.</div>`)
    : `<div style="font-size:12.5px;color:var(--muted)">Aucune transition suivante (état ${esc(t.state)}).</div>`;

  const inlineWaitsHtml = blockingWaits.length
    ? `<div class="item-card danger">
        <div class="between"><strong>Attentes humaines bloquantes (${blockingWaits.length})</strong><span class="badge danger">Action requise</span></div>
        ${blockingWaits.map(waitCardHtml).join("")}
      </div>`
    : "";

  const recentRejected = (jit.recent_wait_outcomes || []).filter(w => w.status === "rejected");
  const recentOutcomesHtml = recentRejected.length
    ? `<div class="item-card warn">
        <div class="between"><strong>Attentes récemment refusées (${recentRejected.length})</strong><span class="badge danger">Refus humain</span></div>
        ${recentRejected.map(w => `<div class="meta" style="margin-top:6px"><strong class="mono">${esc(w.id)}</strong> — ${esc(w.resolution_note || "Refusée")} <span style="opacity:.7" title="${esc(w.resolved_by_actor || "")}">(${esc(w.resolved_by_actor ? formatActorLabel(w.resolved_by_actor) : "humain")})</span></div>`).join("")}
      </div>`
    : "";

  $("taskInspectorBody").innerHTML = `
    <div style="display:flex;flex-direction:column;gap:14px">
      <div>
        <h2 style="margin:0 0 6px;font-family:var(--display);font-size:20px;letter-spacing:-.02em">${esc(t.title)}</h2>
        <div class="meta">
          <span class="badge accent">${esc(t.state)}</span>
          <span class="badge ${t.profile === "critique" ? "warn" : ""}">${esc(profileLabel(t.profile))}</span>
          <span>v${t.version}</span>
          ${t.owner_session ? `<span title="${esc(t.owner_session)}">${esc(formatSessionLabel(t.owner_session))}</span>` : "<span>non revendiquée</span>"}
          ${t.git_branch ? `<span class="mono">${esc(t.git_branch)}</span>` : ""}
        </div>
        ${t.description ? `<p style="margin:10px 0 0;white-space:pre-line;color:var(--text)">${esc(t.description)}</p>` : ""}
        ${t.next_action ? `<div class="meta" style="margin-top:8px"><strong>Prochaine étape :</strong> ${esc(t.next_action)}</div>` : ""}
      </div>

      ${renderTaskTrajectoryHtml(t, gatesNext)}
      ${blockerBannerHtml}
      ${inlineWaitsHtml}
      ${recentOutcomesHtml}

      <div class="item-card">
        <div class="between">
          <strong>Portes requises ${nextState ? `(${esc(t.state)} → ${esc(nextState)})` : ""}</strong>
          <span class="badge ${jit.gates_next?.ready ? "ok" : "warn"}">${jit.gates_next?.ready ? "Prêt" : plural(missingGates.length, "restante", "restantes")}</span>
        </div>
        ${gatesHtml}
      </div>

      <div class="item-card">
        <strong>Règles actives à cette étape (${(jit.rules || []).length})</strong>
        ${(jit.rules || []).length ? jit.rules.map(r => `
          <div style="border-top:1px solid var(--line);padding-top:8px">
            <div class="row"><span class="badge accent mono">${esc(r.id)}</span><span class="badge ${r.level === "must" ? "warn" : ""}">${esc(r.level)}</span></div>
            <div class="meta" style="margin-top:4px;color:var(--text)">${esc(r.instruction)}</div>
          </div>`).join("") : '<div class="meta">Aucune règle spécifique à cette étape.</div>'}
      </div>

      <details class="jit-details">
        <summary>
          <span>Paquet JSON Just-In-Time complet</span>
          <button class="xs" type="button" id="btnReloadJitAdvisor">Enrichir avec IA</button>
        </summary>
        <pre>${esc(JSON.stringify(jit, null, 2))}</pre>
      </details>
    </div>`;

  wireTaskInspectorButtons(t, gatesNext, missingHumanGates);
}

function wireTaskInspectorButtons(task, gatesNext, missingHumanGates = []) {
  const p = encodeURIComponent(state.project);
  const tid = encodeURIComponent(task.id);
  const byId = id => document.getElementById(id);
  const viewer = getCurrentViewer();

  byId("btnClaimTask")?.addEventListener("click", async () => {
    try {
      await api(`/v1/projects/${p}/tasks/${tid}/claim`, {
        method: "POST", body: JSON.stringify({ expected_version: task.version, session_id: viewer.sessionId })
      });
      toast(`Tâche ${task.id} revendiquée`, "ok");
      await refreshAll();
    } catch (e) { toast(e.message, "err"); }
  });

  byId("btnReleaseTask")?.addEventListener("click", async () => {
    try {
      await api(`/v1/projects/${p}/tasks/${tid}/release`, {
        method: "POST", body: JSON.stringify({ expected_version: task.version })
      });
      toast(`Verrou libéré sur ${task.id}`, "ok");
      await refreshAll();
    } catch (e) { toast(e.message, "err"); }
  });

  byId("btnTransitionNext")?.addEventListener("click", async ev => {
    const target = ev.currentTarget.dataset.target;
    try {
      await api(`/v1/projects/${p}/tasks/${tid}/transition`, {
        method: "POST", body: JSON.stringify({ expected_version: task.version, target_state: target })
      });
      toast(`${task.id} → ${target}`, "ok");
      await refreshAll();
    } catch (e) { toast(e.message, "err"); }
  });

  byId("btnValidateAndTransition")?.addEventListener("click", async ev => {
    const btn = ev.currentTarget;
    const target = btn.dataset.target;
    btn.disabled = true;
    try {
      for (const g of missingHumanGates) {
        await api(`/v1/projects/${p}/tasks/${tid}/evidences`, {
          method: "POST",
          body: JSON.stringify({
            gate_id: g.gate_id, kind: "manual", status: "passed",
            summary: `Validation humaine 1-clic depuis l'UI Trimtab par ${viewer.actor}`, source: "api"
          })
        });
      }
      await api(`/v1/projects/${p}/tasks/${tid}/transition`, {
        method: "POST", body: JSON.stringify({ expected_version: task.version, target_state: target })
      });
      toast(`${task.id} validée → ${target}`, "ok");
      await refreshAll();
    } catch (e) { btn.disabled = false; toast(e.message, "err"); }
  });

  document.querySelectorAll("[data-quick-validate-gate]").forEach(btn => {
    btn.addEventListener("click", async () => {
      const gateId = btn.dataset.quickValidateGate;
      btn.disabled = true;
      try {
        await api(`/v1/projects/${p}/tasks/${tid}/evidences`, {
          method: "POST",
          body: JSON.stringify({
            gate_id: gateId, kind: "manual", status: "passed",
            summary: `Validation humaine 1-clic depuis l'UI Trimtab par ${viewer.actor}`, source: "api"
          })
        });
        toast(`Porte « ${gateId} » validée`, "ok");
        await refreshAll();
      } catch (e) { btn.disabled = false; toast(e.message, "err"); }
    });
  });

  document.querySelectorAll("[data-open-evidence-gate]").forEach(btn => {
    btn.addEventListener("click", () => openEvidenceModalForGate(task, gatesNext, btn.dataset.openEvidenceGate));
  });

  byId("btnResumeTask")?.addEventListener("click", async ev => {
    const target = ev.currentTarget.dataset.target;
    try {
      await api(`/v1/projects/${p}/tasks/${tid}/transition`, {
        method: "POST", body: JSON.stringify({ expected_version: task.version, target_state: target })
      });
      toast(`${task.id} reprise → ${target}`, "ok");
      await refreshAll();
    } catch (e) { toast(e.message, "err"); }
  });

  byId("btnRecordEvidence")?.addEventListener("click", () => openEvidenceModalForGate(task, gatesNext, null));

  byId("btnCancelTask")?.addEventListener("click", () => {
    openModal(`Annuler / marquer doublon : ${task.id}`, `<form style="display:flex;flex-direction:column;gap:12px">
      <div class="field"><label>Motif normalisé</label><select name="close_reason"><option value="cancelled" selected>Annulée (cancelled)</option><option value="duplicate">Doublon (duplicate)</option><option value="obsolete">Obsolète (obsolete)</option></select></div>
      <div class="field"><label>Tâche canonique (si doublon)</label><input name="duplicate_of" placeholder="Ex : ${esc(state.project)}-T-0001"></div>
      <div class="field"><label>Explication</label><textarea name="reason" required placeholder="Pourquoi cette tâche est-elle annulée ou en doublon ?"></textarea></div>
      <button class="danger pill" type="submit">Confirmer l'annulation</button>
    </form>`, async fd => {
      await api(`/v1/projects/${p}/tasks/${tid}/cancel`, {
        method: "POST",
        body: JSON.stringify({
          expected_version: task.version,
          close_reason: fd.get("close_reason") || "cancelled",
          duplicate_of: (fd.get("duplicate_of") || "").trim() || null,
          reason: (fd.get("reason") || "").trim()
        })
      });
      toast(`Tâche ${task.id} annulée`, "ok");
      await refreshAll();
    });
  });

  byId("btnAmendTask")?.addEventListener("click", () => {
    openModal(`Amender ${task.id}`, `<form style="display:flex;flex-direction:column;gap:12px">
      <div class="field"><label>Complément de description</label><textarea name="description_append" placeholder="Précision ou exigence ajoutée…"></textarea></div>
      <div class="field"><label>Prochaine action</label><input name="next_action" value="${esc(task.next_action || "")}"></div>
      <button class="primary pill" type="submit">Enregistrer</button>
    </form>`, async fd => {
      await api(`/v1/projects/${p}/tasks/${tid}/amend`, {
        method: "POST",
        body: JSON.stringify({ expected_version: task.version, description_append: fd.get("description_append") || null, next_action: fd.get("next_action") || null })
      });
      toast("Tâche mise à jour", "ok");
      await refreshAll();
    });
  });

  byId("btnPushUrgent")?.addEventListener("click", () => {
    openModal(`Lancer une urgence depuis ${task.id}`, `<form style="display:flex;flex-direction:column;gap:12px">
      <div class="meta">${esc(task.id)} sera mise en pause puis reprise automatiquement après clôture.</div>
      <div class="field"><label>Titre de l'urgence</label><input name="urgent_title" required placeholder="Ex : Corriger régression OIDC"></div>
      <div class="field"><label>Profil</label><select name="urgent_profile"><option value="leger">léger</option><option value="standard" selected>standard</option><option value="critique">critique</option></select></div>
      <div class="field"><label>Note de reprise</label><input name="parent_next_action" value="${esc(task.next_action || "")}"></div>
      <button class="warn pill" type="submit">Suspendre &amp; lancer l'urgence</button>
    </form>`, async fd => {
      await api(`/v1/projects/${p}/tasks/${tid}/urgent`, {
        method: "POST",
        body: JSON.stringify({
          parent_expected_version: task.version,
          parent_next_action: fd.get("parent_next_action") || null,
          urgent_title: fd.get("urgent_title"),
          urgent_profile: fd.get("urgent_profile")
        })
      });
      toast("Urgence créée", "ok");
      await refreshAll();
    });
  });

  byId("btnCopyJitJson")?.addEventListener("click", () => copyText(JSON.stringify(state.selectedTaskJit, null, 2), "Paquet JSON copié"));
  byId("btnReloadJitAdvisor")?.addEventListener("click", ev => {
    ev.stopPropagation();
    inspectTask(task.id, true, true).catch(e => toast(e.message, "err"));
  });
  byId("btnRunJitFromTask")?.addEventListener("click", () => {
    closeTaskSheet();
    setView("advisor");
    $("advisorTaskSelect").value = task.id;
    comboboxes.get("advisorTaskSelect")?.syncFromSelect();
    runAdvisor("jit-tests");
  });
}

/* ---------------- Waits & Inbox + Approbations Exec Zero Trust ---------------- */
function parseExecWaitMeta(w) {
  if (!w || !w.options_json) return null;
  try {
    const parsed = JSON.parse(w.options_json);
    if (parsed && parsed.type === "exec_approval" && parsed.run_id) return parsed;
  } catch {}
  return null;
}

function fmtTtlCountdown(isoExpires) {
  if (!isoExpires) return "—";
  const ms = Date.parse(isoExpires) - Date.now();
  if (!Number.isFinite(ms)) return "—";
  if (ms <= 0) return "Expiré";
  const totalSec = Math.ceil(ms / 1000);
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return `${m}m ${String(s).padStart(2, "0")}s`;
}

function updateExecCountdowns() {
  document.querySelectorAll("[data-exec-expires]").forEach(el => {
    const iso = el.dataset.execExpires;
    const label = fmtTtlCountdown(iso);
    el.textContent = label === "Expiré" ? "TTL expiré" : `TTL ${label}`;
    el.classList.toggle("danger", label === "Expiré");
  });
}

function execApprovalCardHtml(meta, waitId = null, taskId = null) {
  const viewer = getCurrentViewer();
  const isBecome = Boolean(meta.become);
  const shortSha = String(meta.command_sha256 || "").slice(0, 12);
  const ttlLabel = fmtTtlCountdown(meta.expires_at);
  const expired = ttlLabel === "Expiré";
  const canAct = viewer.isHuman && !expired;
  const disabledAttr = canAct ? "" : `disabled title="${expired ? "TTL expiré" : "Action strictement réservée au rôle Humain"}"`;

  return `<div class="exec-card pending ${isBecome ? "privileged" : ""}">
    <div class="between">
      <div class="row">
        <span class="mono" style="font-weight:650">${esc(meta.run_id || meta.id)}</span>
        ${isBecome ? '<span class="badge exec-become">BECOME / SUDO</span>' : '<span class="badge warn">WRITE</span>'}
        <span class="badge accent mono">@${esc(meta.target_id)}</span>
        ${taskId ? `<button type="button" class="xs ghost mono" data-open-task="${esc(taskId)}">${esc(taskId)} ↗</button>` : ""}
        ${waitId ? `<span class="badge mono">${esc(waitId)}</span>` : ""}
      </div>
      <span class="badge exec-ttl ${expired ? "danger" : "warn"}" data-exec-expires="${esc(meta.expires_at || "")}">${expired ? "TTL expiré" : `TTL ${esc(ttlLabel)}`}</span>
    </div>
    <div class="exec-cmd-box">${esc(meta.command)}</div>
    <div class="meta">
      ${meta.cwd ? `<span class="mono">cwd: ${esc(meta.cwd)}</span>` : ""}
      <span class="mono" title="${esc(meta.command_sha256 || "")}">sha256: ${esc(shortSha)}</span>
      ${meta.requested_by ? `<span title="${esc(meta.requested_by)}">demandé par <strong>${esc(formatActorLabel(meta.requested_by))}</strong></span>` : ""}
      ${meta.reason ? `<span>Motif : ${esc(meta.reason)}</span>` : ""}
    </div>
    <div class="row wait-actions-row">
      <input data-exec-note="${esc(meta.run_id || meta.id)}" placeholder="Note d'approbation ou motif de refus (optionnel)…" style="flex:1;min-width:160px">
      <button type="button" class="sm danger pill" data-exec-reject="${esc(meta.run_id || meta.id)}" ${viewer.isHuman ? "" : 'disabled title="Réservé au rôle Humain"'}>Refuser</button>
      <button type="button" class="sm ${isBecome ? "warn" : "ok"} pill" data-exec-approve="${esc(meta.run_id || meta.id)}" ${disabledAttr}>${viewer.isHuman ? "Approuver &amp; Exécuter" : "Humain requis"}</button>
    </div>
  </div>`;
}

function execStatusBadgeHtml(status) {
  const map = {
    pending_approval: ["warn", "en attente"],
    approved: ["accent", "approuvé"],
    running: ["accent", "en cours"],
    succeeded: ["ok", "réussi"],
    failed: ["danger", "échoué"],
    rejected: ["danger", "refusé"],
    expired: ["warn", "expiré"],
    denied: ["danger", "interdit"]
  };
  const [cls, label] = map[status] || ["", status || "inconnu"];
  return `<span class="badge ${cls}">${esc(label)}</span>`;
}

function execHistoryCardHtml(r) {
  const hasOutput = Boolean((r.stdout_redacted && r.stdout_redacted.length) || (r.stderr_redacted && r.stderr_redacted.length));
  const shortSha = String(r.command_sha256 || "").slice(0, 12);
  return `<div class="exec-card ${r.become ? "privileged" : ""}">
    <div class="between">
      <div class="row">
        <span class="mono" style="font-weight:650">${esc(r.id)}</span>
        ${execStatusBadgeHtml(r.status)}
        ${r.become ? '<span class="badge exec-become">BECOME / SUDO</span>' : `<span class="badge">${esc(r.classification)}</span>`}
        <span class="badge accent mono">@${esc(r.target_id)}</span>
        ${r.task_id ? `<button type="button" class="xs ghost mono" data-open-task="${esc(r.task_id)}">${esc(r.task_id)} ↗</button>` : ""}
      </div>
      <div class="meta">
        ${typeof r.exit_code === "number" ? `<span class="badge ${r.exit_code === 0 ? "ok" : "danger"} mono">exit ${r.exit_code}</span>` : ""}
        ${typeof r.duration_ms === "number" ? `<span class="mono">${r.duration_ms} ms</span>` : ""}
      </div>
    </div>
    <div class="exec-cmd-box">${esc(r.command)}</div>
    <div class="meta">
      <span class="mono" title="${esc(r.command_sha256 || "")}">sha256: ${esc(shortSha)}</span>
      <span title="${esc(r.requested_by)}">par <strong>${esc(formatActorLabel(r.requested_by))}</strong> (${esc(roleLabel(r.requested_by_role))})</span>
      ${r.approved_by ? `<span title="${esc(r.approved_by)}">approuvé par <strong>${esc(formatActorLabel(r.approved_by))}</strong></span>` : ""}
      ${r.rejection_reason ? `<span style="color:var(--danger)">${esc(r.rejection_reason)}</span>` : ""}
      ${r.reason ? `<span>Motif : ${esc(r.reason)}</span>` : ""}
    </div>
    ${hasOutput ? `<details class="exec-output-details">
      <summary>▸ Sorties stdout / stderr (secrets masqués)</summary>
      <div class="exec-output-grid">
        ${r.stdout_redacted ? `<div><div class="exec-output-label">stdout</div><pre>${esc(r.stdout_redacted)}</pre></div>` : ""}
        ${r.stderr_redacted ? `<div><div class="exec-output-label">stderr</div><pre>${esc(r.stderr_redacted)}</pre></div>` : ""}
      </div>
    </details>` : ""}
  </div>`;
}

function renderExecView() {
  const badge = $("execEnabledBadge");
  if (badge) {
    const unlicensed = state.unlicensed.has("module.exec");
    badge.textContent = unlicensed ? "Hors licence" : state.execMeta.enabled ? "Actif (Zero Trust)" : "Désactivé (fail-closed)";
    badge.className = unlicensed ? "badge warn" : state.execMeta.enabled ? "badge ok" : "badge";
  }

  const pending = state.execRuns.filter(r => r.status === "pending_approval");
  if ($("execPendingBadge")) $("execPendingBadge").textContent = pending.length;
  if ($("execPendingList")) {
    $("execPendingList").innerHTML = pending.length
      ? pending.map(r => execApprovalCardHtml({
          run_id: r.id,
          target_id: r.target_id,
          cwd: r.cwd,
          command: r.command,
          become: r.become,
          classification: r.classification,
          reason: r.reason,
          requested_by: r.requested_by,
          command_sha256: r.command_sha256,
          expires_at: r.expires_at
        }, r.wait_id, r.task_id)).join("")
      : '<div class="empty">Aucune commande en attente d\'approbation humaine.</div>';
  }

  const statusFilter = $("execStatusFilter")?.value || "";
  const filtered = state.execRuns.filter(r => !statusFilter || r.status === statusFilter);
  if ($("execHistoryBadge")) $("execHistoryBadge").textContent = filtered.length;
  if ($("execHistoryList")) {
    $("execHistoryList").innerHTML = filtered.length
      ? filtered.map(execHistoryCardHtml).join("")
      : '<div class="empty">Aucune exécution correspondant à ce filtre.</div>';
  }

  const targets = state.execMeta.targets || [];
  if ($("execTargetsBadge")) $("execTargetsBadge").textContent = targets.length;
  if ($("execTargetsList")) {
    $("execTargetsList").innerHTML = targets.length
      ? targets.map(t => `<div class="item-card">
          <div class="between">
            <strong class="mono">${esc(t.id)}</strong>
            <div class="row">
              <span class="badge">${esc(t.transport || "ssh")}</span>
              ${t.allow_become ? '<span class="badge danger">become autorisé</span>' : '<span class="badge ok">sans become</span>'}
            </div>
          </div>
          <div class="meta mono">${esc(t.user)}@${esc(t.host)}:${esc(t.port)} • max ${esc(t.max_timeout_secs)}s • ${esc(plural(t.allowed_readonly_patterns_count ?? 0, "motif", "motifs"))} read_only</div>
        </div>`).join("")
      : '<div class="empty">Aucune cible déclarée. Ajoutez <code>exec.yaml</code> avec <code>enabled: true</code> dans le pack projet.</div>';
  }
  updateExecCountdowns();
}

function waitCardHtml(w) {
  const execMeta = parseExecWaitMeta(w);
  if (execMeta) {
    const liveRun = state.execRuns.find(r => r.id === execMeta.run_id);
    if (liveRun && !execMeta.requested_by) execMeta.requested_by = liveRun.requested_by;
    return execApprovalCardHtml(execMeta, w.id, w.task_id);
  }
  const viewer = getCurrentViewer();
  const canResolve = !w.blocking || viewer.isHuman;
  const userWaitGates = (state.packDetail?.protocol?.gates || []).filter(g => g.kind === "user_wait");
  const linkedTask = w.task_id ? state.tasks.find(t => t.id === w.task_id) : null;
  const suggestedGates = linkedTask
    ? (() => {
        const fromSt = linkedTask.state === "en_attente_utilisateur" ? (linkedTask.previous_state || "plan") : linkedTask.state;
        const toSt = NEXT_STAGE_MAP[fromSt];
        const req = toSt ? getProfileTransitionGates(linkedTask.profile, fromSt, toSt) : [];
        return req.filter(gid => getGateDef(gid)?.kind === "user_wait");
      })()
    : [];
  const allGateIds = Array.from(new Set([...suggestedGates, ...userWaitGates.map(g => g.id)]));
  const preselected = suggestedGates.length === 1 ? suggestedGates[0] : "";

  return `<div class="item-card ${w.blocking ? "blocking" : ""}">
    <div class="between">
      <div class="row">
        <span class="mono" style="font-weight:600">${esc(w.id)}</span>
        <span class="badge warn">${esc(w.kind)}</span>
        ${w.blocking ? '<span class="badge danger">bloquante</span>' : ""}
        ${w.task_id ? `<button type="button" class="xs ghost mono" data-open-task="${esc(w.task_id)}">${esc(w.task_id)} ↗</button>` : ""}
      </div>
    </div>
    <div style="font-size:13.5px;line-height:1.45">${esc(w.prompt)}</div>
    <div class="row wait-actions-row">
      <input data-wait-note="${esc(w.id)}" placeholder="Votre réponse…" style="flex:1;min-width:160px">
      ${w.task_id && allGateIds.length ? `<select data-wait-gate="${esc(w.id)}" style="max-width:210px">
        <option value="">Sans porte liée</option>
        ${allGateIds.map(gid => `<option value="${esc(gid)}" ${gid === preselected ? "selected" : ""}>✓ ${esc(gid)}</option>`).join("")}
      </select>` : `<input data-wait-gate="${esc(w.id)}" placeholder="gate_id (optionnel)" style="width:140px">`}
      <button class="primary sm pill" data-resolve-wait="${esc(w.id)}" ${canResolve ? "" : 'disabled title="Réservé au rôle Humain"'}>${canResolve ? "Valider" : "Humain requis"}</button>
      <button class="danger sm pill" data-reject-wait="${esc(w.id)}" ${canResolve ? "" : 'disabled title="Réservé au rôle Humain"'}>Refuser</button>
    </div>
  </div>`;
}

function renderWaitsAndInbox(openInbox) {
  $("waitsViewBadge").textContent = state.waits.length;
  $("waitsViewList").innerHTML = state.waits.length
    ? state.waits.map(waitCardHtml).join("")
    : '<div class="empty">Aucune attente ouverte.</div>';

  $("inboxViewBadge").textContent = openInbox.length;
  $("inboxViewList").innerHTML = openInbox.length
    ? openInbox.map(i => `
      <div class="item-card">
        <div class="between">
          <strong>${esc(i.title)}</strong>
          <span class="badge mono">${esc(i.id)}</span>
        </div>
        ${i.body ? `<div class="meta">${esc(i.body)}</div>` : ""}
        <div class="row">
          <select data-inbox-prof="${esc(i.id)}"><option value="doc">doc</option><option value="pilotage">pilotage</option><option value="leger">léger</option><option value="standard" selected>standard</option><option value="critique">critique</option></select>
          <button class="primary sm pill" data-promote-inbox="${esc(i.id)}">Promouvoir</button>
          <button class="sm ghost" data-dismiss-inbox="${esc(i.id)}">Écarter</button>
        </div>
      </div>`).join("")
    : '<div class="empty">Boîte de capture vide.</div>';
}

/* ---------------- Graph, Vaults & Memory ---------------- */
async function runGraphSearch(query, semantic = false) {
  const p = encodeURIComponent(state.project);
  const params = new URLSearchParams({ q: query || "", limit: "40" });
  const repo = $("graphFilterRepo")?.value.trim();
  const lang = $("graphFilterLang")?.value.trim();
  const pfx = $("graphFilterPrefix")?.value.trim();
  if (repo) params.set("repo_id", repo);
  if (lang) params.set("language", lang);
  if (pfx) params.set("path_prefix", pfx);

  if (semantic) {
    const res = await api(`/v1/projects/${p}/graph/semantic-search?${params.toString()}`);
    state.graphSymbols = (res.hits || []).map(h => Object.assign({}, h.symbol, { _score: h.score }));
    if ($("graphSearchSourceBadge")) {
      $("graphSearchSourceBadge").textContent = res.source === "qdrant_semantic" ? "Qdrant Sémantique" : "Repli SQLite";
      $("graphSearchSourceBadge").className = res.source === "qdrant_semantic" ? "badge ok" : "badge warn";
    }
  } else {
    const res = await api(`/v1/projects/${p}/graph/search?${params.toString()}`);
    state.graphSymbols = res.symbols || [];
    if ($("graphSearchSourceBadge")) {
      $("graphSearchSourceBadge").textContent = "AST SQLite";
      $("graphSearchSourceBadge").className = "badge";
    }
  }
  $("graphResultsList").innerHTML = state.graphSymbols.length
    ? state.graphSymbols.map((s, idx) => `
      <div class="item-card clickable ${state.selectedSymbol?.id === s.id ? "selected" : ""}" data-sym-idx="${idx}" style="margin-bottom:6px">
        <div class="between"><strong class="mono">${esc(s.name)}</strong><div class="row">${typeof s._score === "number" ? `<span class="badge ok">${fmtScore(s._score)}</span>` : ""}<span class="badge accent">${esc(s.kind)}</span><span class="badge">${esc(s.language)}</span></div></div>
        <div class="meta mono">${esc(s.repo_id)} • ${esc(s.file_path)}:${s.start_line}-${s.end_line}</div>
      </div>`).join("")
    : '<div class="empty">Aucun symbole trouvé.</div>';
}

function populateVaultSelector() {
  const sel = $("vaultFilterSelect");
  if (!sel) return;
  const vaults = state.packDetail?.vaults || [];
  const prev = sel.value;
  sel.innerHTML = '<option value="">Tous les vaults</option>' +
    vaults.map(v => `<option value="${esc(v.id)}">${esc(v.name || v.id)} (${esc(v.role)})</option>`).join("");
  if (prev && vaults.some(v => v.id === prev)) sel.value = prev;
}

async function loadVaultNotes(forceRefresh = false) {
  const p = encodeURIComponent(state.project);
  const params = new URLSearchParams({ limit: "80" });
  const vid = $("vaultFilterSelect")?.value.trim();
  const pfx = $("vaultPrefixInput")?.value.trim();
  if (vid) params.set("vault_id", vid);
  if (pfx) params.set("prefix", pfx);
  if (forceRefresh) params.set("refresh", "true");
  const res = await api(`/v1/projects/${p}/vault/list?${params.toString()}`);
  const vaults = res.vaults || [];
  const notes = res.notes || [];
  const statusBar = vaults.length
    ? `<div class="row" style="flex-wrap:wrap;gap:6px;margin-bottom:8px">${vaults.map(v => {
      const isGit = v.source === "git";
      const sha = v.commit_sha ? ` · ${v.commit_sha.slice(0, 7)}` : "";
      const cls = v.last_error ? "danger" : v.available ? (isGit ? "ok" : "accent") : "warn";
      const tip = v.last_error ? `Erreur : ${v.last_error}` : (isGit ? `Vault Git natif (${v.notes_count ?? 0} notes)` : `Vault local (${v.notes_count ?? 0} notes)`);
      return `<span class="badge ${cls}" title="${esc(tip)}">${esc(v.name || v.id)}${isGit ? " · Git" : ""}${esc(sha)}${v.last_error ? " ⚠" : ""}</span>`;
    }).join("")}</div>`
    : "";
  const listHtml = notes.length
    ? notes.map(n => `
      <div class="item-card clickable" style="margin-bottom:6px" data-read-vault="${esc(n.vault_id)}" data-read-path="${esc(n.path)}">
        <div class="between"><strong>${esc(n.title)}</strong><span class="badge accent">${esc(n.vault_id)}</span></div>
        <div class="meta mono">${esc(n.path)} • ${fmtBytes(n.size_bytes)}</div>
      </div>`).join("")
    : '<div class="empty">Aucune note trouvée.</div>';
  $("vaultNotesList").innerHTML = statusBar + listHtml;
  if (forceRefresh) toast("Vaults synchronisés", "ok");
}

async function openVaultNoteModal(vaultId, notePath) {
  const p = encodeURIComponent(state.project);
  const params = new URLSearchParams({ path: notePath });
  if (vaultId) params.set("vault_id", vaultId);
  const note = await api(`/v1/projects/${p}/vault/read?${params.toString()}`);
  openModal(`${note.path}`, `
    <div class="meta" style="margin-bottom:8px">
      <span class="badge accent">${esc(note.vault_id)}</span>
      <span>Rôle : ${esc(note.role)}</span>
      <span>${fmtBytes(note.size_bytes)}</span>
      ${note.truncated ? '<span class="badge warn">tronqué</span>' : ""}
    </div>
    <pre style="max-height:60vh">${esc(note.content)}</pre>
  `);
}

async function inspectSymbol(sym) {
  state.selectedSymbol = sym;
  setGraphSubTab("network");
  if (graphExplorer) {
    await graphExplorer.load(false);
    await graphExplorer.focusOrInjectSymbolObj(sym);
  }
}

/* ---------------- Repos, Advisor, Audit, Admin ---------------- */
function renderRepos() {
  const repos = state.packDetail?.repos?.repositories || [];
  $("reposCatalogList").innerHTML = repos.length
    ? repos.map(r => `
      <div class="item-card">
        <div class="between"><strong>${esc(r.id)}</strong><span class="badge accent">${esc(r.source.provider)}</span></div>
        <div class="meta mono">${esc(r.source.repo)}</div>
        <div class="meta">Miroirs : ${(r.mirrors || []).length ? r.mirrors.map(m => `${esc(m.id)}`).join(", ") : "aucun"} • Graphe : ${r.codegraph?.enabled ? "actif" : "inactif"}</div>
      </div>`).join("")
    : '<div class="empty">Aucun dépôt déclaré.</div>';

  const states = state.reposStatus.sync_states || [];
  $("reposSyncStates").innerHTML = states.length
    ? states.map(s => `
      <div class="item-card ${s.sync_status === "diverged" ? "danger" : ""}">
        <div class="between"><strong>${esc(s.repo_id)}</strong><span class="badge ${s.sync_status === "synced" ? "ok" : s.sync_status === "diverged" ? "danger" : "warn"}">${esc(s.sync_status)}</span></div>
        <div class="meta"><span>${esc(s.local_provider)} → ${esc(s.mirror_target)}</span>${s.last_synced_sha ? `<span class="mono">${esc(s.last_synced_sha.slice(0, 8))}</span>` : ""}</div>
        ${s.blocking_wait_id ? `<div class="badge danger">Attente humaine : ${esc(s.blocking_wait_id)}</div>` : ""}
      </div>`).join("")
    : '<div class="empty">Aucune réplication enregistrée.</div>';

  const jobs = state.reposStatus.jobs || [];
  $("reposJobsList").innerHTML = jobs.length
    ? jobs.map(j => `
      <div class="item-card">
        <div class="between"><strong class="mono">${esc(j.repo_id)} → ${esc(j.mirror_target)}</strong><span class="badge ${j.status === "succeeded" ? "ok" : j.status === "blocked_diverged" ? "danger" : "warn"}">${esc(j.status)}</span></div>
        <div class="meta"><span>${esc(j.ref_name)}</span><span>essais ${j.attempts}/${j.max_attempts}</span>${j.last_error ? `<span>${esc(j.last_error)}</span>` : ""}</div>
      </div>`).join("")
    : '<div class="empty">Aucun job en file.</div>';
}

function renderAdvisorSelector() {
  const sel = $("advisorTaskSelect");
  const prev = sel.value;
  sel.innerHTML = state.tasks.length
    ? state.tasks.map(t => `<option value="${esc(t.id)}">${esc(t.id)} — ${esc(t.title)} (${esc(t.state)})</option>`).join("")
    : '<option value="">Aucune tâche</option>';
  if (prev && state.tasks.some(t => t.id === prev)) sel.value = prev;
  comboboxes.get("advisorTaskSelect")?.syncFromSelect();
  const advProto = state.packDetail?.inference?.advisor?.protocol || "off";
  $("advisorModeBadge").textContent = advProto === "off" ? "sans modèle (déterministe)" : `modèle : ${advProto}`;
}

const ADVISOR_ROLE_LABEL = {
  jit_catching_tests: "JiT Catching Tests", devils_advocate: "Avocat du diable", contradictions: "Contradictions Vault",
  resume_brief: "Brief de reprise", triage_inbox: "Triage Inbox",
};

async function runAdvisor(action) {
  const p = encodeURIComponent(state.project);
  const tid = $("advisorTaskSelect").value;
  let path = "";
  if (action === "triage-inbox") path = `/v1/projects/${p}/advisor/triage-inbox`;
  else {
    if (!tid) { toast("Sélectionnez d'abord une tâche", "err"); return; }
    path = `/v1/projects/${p}/advisor/tasks/${encodeURIComponent(tid)}/${action}`;
  }
  $("advisorOutput").textContent = "Analyse en cours…";
  try {
    const rep = await api(path, { method: "POST" });
    const roleName = ADVISOR_ROLE_LABEL[rep.role] || rep.role;
    const modelName = rep.model === "off" ? "sans modèle (déterministe)" : `modèle ${rep.model}`;
    $("advisorMeta").textContent = `${roleName} • ${modelName} • lecture seule`;
    $("advisorOutput").textContent = rep.summary || JSON.stringify(rep, null, 2);
    toast(`Rapport « ${roleName} » prêt`, "ok");
  } catch (e) {
    $("advisorOutput").textContent = `Erreur : ${e.message}`;
    toast(e.message, "err");
  }
}

function renderAudit() {
  const q = $("auditFilterInput").value.trim().toLowerCase();
  const rows = state.audit.filter(e => !q || `${e.action} ${e.entity_type} ${e.entity_id} ${e.actor} ${e.details_json}`.toLowerCase().includes(q));
  $("auditTableBody").innerHTML = rows.length
    ? rows.map(e => `<tr>
      <td class="mono" style="white-space:nowrap;color:var(--muted)" title="${esc(e.created_at)}">${esc(fmtDateTime(e.created_at))}</td>
      <td><span class="badge accent">${esc(e.action)}</span></td>
      <td class="mono">${esc(e.entity_type)}:${esc(e.entity_id)}</td>
      <td style="white-space:nowrap" title="${esc(e.actor)}">${esc(formatActorLabel(e.actor))}</td>
      <td><span class="badge ${e.actor_role === "human" ? "ok" : ""}">${esc(roleLabel(e.actor_role))}</span></td>
      <td class="mono audit-details">${esc(e.details_json)}</td>
    </tr>`).join("")
    : '<tr><td colspan="6" class="empty">Aucun événement correspondant.</td></tr>';
}

async function loadAdminData() {
  const p = encodeURIComponent(state.project);
  const [ov, pk] = await Promise.all([
    api("/v1/admin/overview"),
    api(`/v1/admin/projects/${p}/pack`).catch(() => null)
  ]);
  state.overview = ov;
  state.packDetail = pk;
  renderAdmin();
  if (ov?.viewer?.is_admin) {
    await loadBootstrapKit().catch(() => {});
  }
}

async function loadBootstrapKit() {
  const kit = await api(`/v1/admin/bootstrap?project_id=${encodeURIComponent(state.project)}&api_url=${encodeURIComponent(location.origin)}`);
  state.bootstrapKit = kit;
  $("adminAgentsMd").textContent = kit.agents_md || "";
  $("adminMcpCfg").textContent = kit.mcp_config_json || "";
  $("adminMcpCount").textContent = kit.mcp_tools_count ?? 0;
  $("adminMcpToolsList").innerHTML = (kit.mcp_tools || [])
    .map(t => `<span class="badge mono" title="${esc(t.description)}">${esc(t.name)}</span>`).join("");
}

function renderAdmin() {
  const ov = state.overview, pk = state.packDetail;
  if (!ov) return;
  const eng = ov.engine, st = ov.storage, sec = ov.security;

  const viewer = getCurrentViewer();
  $("adminKpis").innerHTML = `
    <div class="kpi"><div class="kpi-label">En service depuis</div><div class="kpi-val">${fmtUptime(eng.uptime_seconds)}</div><div class="kpi-sub">Trimtab v${esc(eng.version)}</div></div>
    <div class="kpi"><div class="kpi-label">Projets</div><div class="kpi-val">${(ov.projects || []).length}</div><div class="kpi-sub">${(ov.projects || []).map(p => esc(p.name || p.project_id)).join(", ")}</div></div>
    <div class="kpi"><div class="kpi-label">SQLite WAL</div><div class="kpi-val">${fmtBytes(st.db_size_bytes)}</div><div class="kpi-sub">WAL ${fmtBytes(st.wal_size_bytes)} • v${esc(st.sqlite_version)}</div></div>
    <div class="kpi"><div class="kpi-label">Qdrant</div><div class="kpi-val" style="color:${eng.qdrant_reachable ? "var(--ok)" : "var(--warn)"}">${eng.qdrant_reachable ? "Actif" : "Hors ligne"}</div><div class="kpi-sub mono">${esc(eng.qdrant_url)}</div></div>
    <div class="kpi"><div class="kpi-label">Session</div><div class="kpi-val">${esc(roleLabel(ov.viewer.role))}</div><div class="kpi-sub" title="${esc(ov.viewer.actor)}">${esc(viewer.displayName)}</div></div>`;

  $("adminQdrantBadge").className = eng.qdrant_reachable ? "badge ok" : "badge warn";
  $("adminQdrantBadge").textContent = eng.qdrant_reachable ? "Qdrant OK" : "Qdrant Off";
  $("adminEngineTable").innerHTML = `<table>
    <tr><th>Écoute &amp; Base</th><td class="mono">${esc(eng.bind)} • ${esc(eng.db_path)}</td></tr>
    <tr><th>Packs &amp; Travail</th><td class="mono">${esc(eng.packs_dir)} • ${esc(eng.work_dir)}</td></tr>
    <tr><th>Extension ONNX</th><td><span class="badge ${eng.onnx_feature_enabled ? "ok" : ""}">${eng.onnx_feature_enabled ? "activée" : "désactivée (image légère)"}</span></td></tr>
    <tr><th>Langages AST (${eng.ast_languages.length})</th><td class="mono">${eng.ast_languages.map(esc).join(", ")}</td></tr>
    <tr><th>Forges Git (${eng.git_providers.length})</th><td class="mono">${eng.git_providers.map(esc).join(", ")}</td></tr>
  </table>`;

  $("adminOidcBadge").className = sec.oidc_enabled ? "badge ok" : "badge";
  $("adminOidcBadge").textContent = sec.oidc_enabled ? "OIDC / JWKS Actif" : "Mode local";
  $("adminSecurityBox").innerHTML = `
    <div class="meta" style="margin-bottom:10px">
      <span>Issuer : <strong class="mono">${esc(sec.issuer_url || "non configuré")}</strong></span>
      <span>Claim : <strong class="mono">${esc(sec.role_claim)}</strong></span>
    </div>
    <table>
      <thead><tr><th>Capacité</th><th>Humain</th><th>Agent</th></tr></thead>
      <tbody>${(sec.permissions_matrix || []).map(row => `
        <tr><td>${esc(row.capability)}</td>
        <td><span class="badge ${row.human ? "ok" : "danger"}">${row.human ? "autorisé" : "refusé"}</span></td>
        <td><span class="badge ${row.agent ? "ok" : "danger"}">${row.agent ? "autorisé" : "refusé"}</span></td></tr>`).join("")}
      </tbody>
    </table>`;

  if (pk) {
    $("adminPackTitle").textContent = `${pk.manifest?.name || pk.project_id} • ${pk.project_id}`;
    renderAdminPackTab(pk, st);
  }
}

function renderAdminPackTab(pk, st) {
  const tab = state.adminPackTab, box = $("adminPackContent");
  if (tab === "protocol") {
    const proto = pk.protocol;
    if (!proto) { box.innerHTML = '<div class="empty">Aucun protocole configuré.</div>'; return; }
    box.innerHTML = `
      <div class="meta" style="margin-bottom:10px">États : ${proto.states.map(s => `<span class="badge mono">${esc(s)}</span>`).join(" ")}</div>
      <div class="grid-2">
        <div><table><thead><tr><th>Profil</th><th>Portes requises</th></tr></thead>
          <tbody>${Object.entries(proto.profiles || {}).map(([pname, pdef]) => `<tr>
            <td><span class="badge accent">${esc(pname)}</span></td>
            <td>${Object.entries(pdef.required_gates || {}).map(([tr, gs]) => `<div style="margin-bottom:4px"><span class="mono">${esc(tr)}</span> : ${gs.map(g => `<span class="badge mono">${esc(g)}</span>`).join(" ")}</div>`).join("") || "—"}</td>
          </tr>`).join("")}</tbody></table></div>
        <div><table><thead><tr><th>Porte</th><th>Type</th><th>Description</th></tr></thead>
          <tbody>${(proto.gates || []).map(g => `<tr><td class="mono">${esc(g.id)}</td><td><span class="badge">${esc(g.kind)}</span></td><td>${esc(g.description)}</td></tr>`).join("")}</tbody></table></div>
      </div>`;
  } else if (tab === "rules") {
    const rules = pk.rules?.rules || [];
    box.innerHTML = rules.length ? `<table>
      <thead><tr><th>ID</th><th>Niveau</th><th>Étapes</th><th>Instruction</th></tr></thead>
      <tbody>${rules.map(r => `<tr>
        <td class="mono"><strong>${esc(r.id)}</strong></td>
        <td><span class="badge ${r.level === "must" ? "warn" : ""}">${esc(r.level)}</span></td>
        <td class="mono">${esc((r.scope?.stages || []).join(", "))}</td>
        <td><strong>${esc(r.title)}</strong><div class="meta">${esc(r.instruction)}</div></td>
      </tr>`).join("")}</tbody></table>` : '<div class="empty">Aucune règle définie.</div>';
  } else if (tab === "vaults") {
    const vaults = pk.vaults || [];
    box.innerHTML = vaults.length ? `<table>
      <thead><tr><th>ID</th><th>Nom</th><th>Rôle</th><th>Source</th></tr></thead>
      <tbody>${vaults.map(v => {
        const src = v.git_url
          ? `<span class="badge ok">Git natif</span> <span class="mono">${esc(v.git_url)}${v.branch ? ` (${esc(v.branch)})` : ""}${v.subdir ? ` / ${esc(v.subdir)}` : ""}</span>${v.token_env ? ` <span class="badge mono">${esc(v.token_env)}</span>` : ""}`
          : `<span class="badge">Local</span> <span class="mono">${esc(v.path)}</span>`;
        return `<tr><td class="mono"><strong>${esc(v.id)}</strong></td><td>${esc(v.name)}</td><td><span class="badge accent">${esc(v.role)}</span></td><td>${src}</td></tr>`;
      }).join("")}</tbody></table>` : '<div class="empty">Aucun vault configuré.</div>';
  } else if (tab === "resources") {
    const resources = pk.resources?.resources || [];
    box.innerHTML = resources.length ? `<table>
      <thead><tr><th>Nom</th><th>Statut</th><th>Catégorie</th><th>URL</th></tr></thead>
      <tbody>${resources.map(r => `<tr><td><strong>${esc(r.name)}</strong></td><td><span class="badge ${r.status === "adopte" ? "ok" : "accent"}">${esc(r.status)}</span></td><td>${esc(r.category)}</td><td><a href="${esc(safeHttpUrl(r.url))}" target="_blank" rel="noopener noreferrer">${esc(r.url)}</a></td></tr>`).join("")}</tbody></table>` : '<div class="empty">Aucune ressource déclarée.</div>';
  } else if (tab === "inference") {
    const inf = pk.inference || {};
    box.innerHTML = `
      <div class="between" style="margin-bottom:10px">
        <div class="meta">Gestion du cycle de vie VRAM pour LM Studio v1 et Ollama.</div>
        <button class="sm ok" id="btnAdminInspectInferenceLive">Découvrir les modèles live</button>
      </div>
      <table>
        <thead><tr><th>Rôle</th><th>Protocole</th><th>Modèle</th><th>VRAM</th><th>Endpoint</th><th></th></tr></thead>
        <tbody>${Object.entries(inf).map(([role, p]) => `<tr>
          <td class="mono"><strong>${esc(role)}</strong></td>
          <td><span class="badge ${p.enabled ? "ok" : ""}">${esc(p.protocol)}</span></td>
          <td class="mono">${esc(p.model || "—")}</td>
          <td>${p.auto_manage_models ? '<span class="badge ok">auto</span>' : '<span class="badge">manuel</span>'} ${p.exclusive_vram ? '<span class="badge warn">exclusive</span>' : ""}</td>
          <td class="mono">${esc(p.base_url || p.model_dir || "—")}</td>
          <td>${p.enabled ? `<button class="xs primary pill" data-sync-inference-role="${esc(role)}">Synchroniser</button>` : "—"}</td>
        </tr>`).join("")}</tbody>
      </table>
      <div id="adminInferenceLiveBox" style="margin-top:10px"></div>`;
    $("btnAdminInspectInferenceLive")?.addEventListener("click", async () => {
      const liveBox = $("adminInferenceLiveBox");
      if (liveBox) liveBox.innerHTML = '<div class="meta">Interrogation des serveurs locaux…</div>';
      try {
        const res = await api(`/v1/admin/projects/${encodeURIComponent(pk.project_id)}/inference/models`);
        const servers = res.servers || [];
        liveBox.innerHTML = servers.length
          ? servers.map(s => `
            <div class="item-card" style="margin-bottom:8px">
              <div class="between"><strong>${esc(s.server_kind)} — <span class="mono">${esc(s.base_url)}</span></strong>
                <span class="badge ${s.reachable ? "ok" : "danger"}">${s.reachable ? `${s.models.length} dispo • ${plural(s.loaded_count, "chargé", "chargés")}` : "Injoignable"}</span></div>
              <div class="row">${(s.models || []).map(m => `<span class="badge ${m.loaded ? "ok" : ""}">${m.loaded ? "Chargé" : "Dispo"} · ${esc(m.id)}</span>`).join("")}</div>
            </div>`).join("")
          : '<div class="empty">Aucun serveur local configuré.</div>';
      } catch (err) {
        if (liveBox) liveBox.innerHTML = `<div class="meta" style="color:var(--danger)">${esc(err.message)}</div>`;
      }
    });
  } else if (tab === "repos") {
    const repos = pk.repos?.repositories || [];
    box.innerHTML = repos.length ? `<table>
      <thead><tr><th>ID</th><th>Source</th><th>Miroirs</th><th>Codegraph</th></tr></thead>
      <tbody>${repos.map(r => `<tr><td class="mono"><strong>${esc(r.id)}</strong></td><td class="mono">${esc(r.source.provider)} • ${esc(r.source.repo)}</td><td>${(r.mirrors || []).length ? r.mirrors.map(m => `<span class="badge">${esc(m.id)}</span>`).join(" ") : "—"}</td><td><span class="badge ${r.codegraph?.enabled ? "ok" : ""}">${r.codegraph?.enabled ? "actif" : "inactif"}</span></td></tr>`).join("")}</tbody></table>` : '<div class="empty">Aucun dépôt déclaré.</div>';
  } else if (tab === "tables") {
    const counts = st?.table_counts || {};
    box.innerHTML = `<div class="kpi-grid">${Object.entries(counts).map(([k, v]) => `
      <div class="kpi" style="padding:12px"><div class="kpi-label mono">${esc(k)}</div><div class="kpi-val" style="font-size:21px">${v}</div></div>`).join("")}</div>`;
  }
}

/* ---------------- Modales Création ---------------- */
function openCreateTaskModal() {
  openModal(`Nouvelle tâche — ${projectDisplayName(state.project)}`, `<form style="display:flex;flex-direction:column;gap:12px">
    <div class="field"><label>Titre</label><input name="title" required placeholder="Ex : Refondre la barre de navigation"></div>
    <div class="field"><label>Description</label><textarea name="description" placeholder="Contexte et critères d'acceptation…"></textarea></div>
    <div class="grid-2" style="gap:10px">
      <div class="field"><label>Profil de rigueur</label>
        <select name="profile"><option value="doc">Doc</option><option value="pilotage">Pilotage</option><option value="leger">Léger</option><option value="standard" selected>Standard</option><option value="critique">Critique</option></select>
      </div>
      <div class="field"><label>Domaines</label><input name="domains" placeholder="ui, api, securite"></div>
    </div>
    <div class="grid-2" style="gap:10px">
      <div class="field"><label>Branche Git (optionnel)</label><input name="git_branch" placeholder="feat/..."></div>
      <div class="field"><label>Première étape</label><input name="next_action" placeholder="Action concrète"></div>
    </div>
    <button class="primary pill" type="submit">Créer la tâche</button>
  </form>`, async fd => {
    const p = encodeURIComponent(state.project);
    const domains = String(fd.get("domains") || "").split(",").map(s => s.trim()).filter(Boolean);
    const created = await api(`/v1/projects/${p}/tasks`, {
      method: "POST",
      body: JSON.stringify({
        title: fd.get("title"), description: fd.get("description") || "", profile: fd.get("profile"),
        domains, git_branch: fd.get("git_branch") || null, next_action: fd.get("next_action") || null
      })
    });
    toast(`Tâche ${created.id} créée`, "ok");
    state.selectedTaskId = created.id;
    await refreshAll();
    setView("tasks");
    inspectTask(created.id, false, true).catch(() => {});
  });
}

function openCreateWaitModal() {
  const opts = ['<option value="">Générale (hors tâche)</option>', ...state.tasks.map(t => `<option value="${esc(t.id)}">${esc(t.id)} — ${esc(t.title)}</option>`)].join("");
  openModal("Ouvrir une attente humaine", `<form style="display:flex;flex-direction:column;gap:12px">
    <div class="grid-2" style="gap:10px">
      <div class="field"><label>Type</label><select name="kind"><option value="validation">validation</option><option value="choix">choix</option><option value="secret">secret</option><option value="revue_visuelle">revue_visuelle</option></select></div>
      <div class="field"><label>Tâche liée</label><select name="task_id">${opts}</select></div>
    </div>
    <div class="field"><label>Décision attendue</label><textarea name="prompt" required placeholder="Question ou validation demandée…"></textarea></div>
    <label class="switch-row"><span>Attente bloquante (résolution humaine obligatoire)</span><input type="checkbox" role="switch" name="blocking" checked></label>
    <button class="primary pill" type="submit">Créer l'attente</button>
  </form>`, async fd => {
    await api(`/v1/projects/${encodeURIComponent(state.project)}/waits`, {
      method: "POST",
      body: JSON.stringify({ task_id: fd.get("task_id") || null, kind: fd.get("kind"), blocking: fd.get("blocking") === "on", prompt: fd.get("prompt") })
    });
    toast("Attente créée", "ok");
    await refreshAll();
  });
}

async function copyText(text, label) {
  try { await navigator.clipboard.writeText(text); toast(label || "Copié", "ok"); }
  catch { toast("Copie bloquée par le navigateur", "err"); }
}

/* ---------------- Radar & Resources ---------------- */
const RADAR_KIND_LABEL = { release_update: "nouvelle version", emerging_repo: "dépôt émergent", activity_signal: "activité récente" };
const RADAR_STATUS_LABEL = { new: "à trier", promoted_resource: "promue ressource", promoted_task: "promue tâche", dismissed: "ignorée" };
const RESOURCE_STATUS_LABEL = { adopte: "adopté", evaluation: "évaluation", radar: "radar", archive: "archivé" };

/** Pastille « Veille » de la navigation : découvertes à trier, quels que soient la vue et le filtre. */
async function loadRadarBadge() {
  const pill = $("navRadarCount");
  if (!pill || !state.project) return;
  const res = await moduleApi("module.radar", `/v1/projects/${encodeURIComponent(state.project)}/radar/findings?status=new&limit=100`, { findings: [] });
  pill.textContent = (res.findings || []).length;
}

async function loadRadarAndResources() {
  const p = encodeURIComponent(state.project);
  const rq = new URLSearchParams({ limit: "100" });
  if ($("resStatusFilter")?.value.trim()) rq.set("status", $("resStatusFilter").value.trim());
  if ($("resCatFilter")?.value.trim()) rq.set("category", $("resCatFilter").value.trim());
  if ($("resSearchInput")?.value.trim()) rq.set("q", $("resSearchInput").value.trim());

  const fq = new URLSearchParams({ limit: "60" });
  if ($("radarStatusFilter")?.value.trim()) fq.set("status", $("radarStatusFilter").value.trim());

  const [resData, radData] = await Promise.all([
    moduleApi("module.radar", `/v1/projects/${p}/resources?${rq.toString()}`, { resources: [], categories: [] }),
    moduleApi("module.radar", `/v1/projects/${p}/radar/findings?${fq.toString()}`, { findings: [] })
  ]);
  state.resourcesData = resData;
  state.radarFindings = radData.findings || [];

  const catSel = $("resCatFilter");
  if (catSel) {
    const prev = catSel.value;
    const cats = resData.categories || [];
    catSel.innerHTML = '<option value="">Toutes catégories</option>' + cats.map(c => `<option value="${esc(c.id)}">${esc(c.name || c.id)}</option>`).join("");
    if (prev && cats.some(c => c.id === prev)) catSel.value = prev;
    comboboxes.get("resCatFilter")?.syncFromSelect();
  }

  const list = resData.resources || [];
  $("resCountBadge").textContent = list.length;
  $("resourcesListBox").innerHTML = list.length
    ? list.map(r => `
      <div class="item-card" style="margin-bottom:8px">
        <div class="between">
          <a href="${esc(safeHttpUrl(r.url))}" target="_blank" rel="noopener noreferrer"><strong>${esc(r.name)}</strong></a>
          <div class="row">
            <span class="badge ${r.status === "adopte" ? "ok" : r.status === "evaluation" ? "accent" : "warn"}">${esc(RESOURCE_STATUS_LABEL[r.status] || r.status)}</span>
            <span class="badge">${esc(r.category || "général")}</span>
          </div>
        </div>
        ${r.why ? `<div>${esc(r.why)}</div>` : ""}
        <div class="row">${(r.tags || []).map(t => `<span class="badge mono">${esc(t)}</span>`).join("")}</div>
      </div>`).join("")
    : '<div class="empty">Aucune ressource dans ce filtre.</div>';

  $("radarFindingsBadge").textContent = state.radarFindings.length;
  loadRadarBadge().catch(() => {});
  $("radarFindingsList").innerHTML = state.radarFindings.length
    ? state.radarFindings.map(f => `
      <div class="item-card ${f.status === "new" ? "blocking" : ""}" style="margin-bottom:8px">
        <div class="between">
          <a href="${esc(safeHttpUrl(f.url))}" target="_blank" rel="noopener noreferrer"><strong>${esc(f.title)}</strong></a>
          <div class="row"><span class="badge accent">${esc(RADAR_KIND_LABEL[f.kind] || f.kind)}</span><span class="badge">${esc(RADAR_STATUS_LABEL[f.status] || f.status)}</span></div>
        </div>
        <div class="meta"><span>${esc(f.source_provider)}</span>${f.stars != null ? `<span>★ ${fmtNum(f.stars)}</span>` : ""}${f.latest_release ? `<span class="mono">${esc(f.latest_release)}</span>` : ""}</div>
        <div style="overflow-wrap:anywhere">${esc(f.summary)}</div>
        <p class="xp-note radar-synthesis">${esc(f.advisor_synthesis)}</p>
        <div class="row">
          <button class="xs ok pill" data-radar-promote-res="${esc(f.id)}">+ Ressource</button>
          <button class="xs primary pill" data-radar-promote-task="${esc(f.id)}">Créer tâche</button>
          <button class="xs" data-radar-export-md="${esc(f.id)}">Markdown</button>
          <button class="xs danger" data-radar-dismiss="${esc(f.id)}">Ignorer</button>
        </div>
      </div>`).join("")
    : '<div class="empty">Aucune découverte de veille pour ce filtre.</div>';
}

/* ---------------- Step 0 Wizard ---------------- */
function defaultWizardRules() {
  return [
    { id: "R-SEC-01", title: "Aucun secret dans Git ni le vault", level: "must", scope: { stages: ["plan", "execution", "verification"], domains: ["*"], profiles: ["leger", "standard", "critique"] }, instruction: "Référencer les secrets uniquement via variable d'environnement ou *_FILE." },
    { id: "R-DESTR-01", title: "Validation avant action irréversible", level: "must", scope: { stages: ["plan", "execution"], domains: ["*"], profiles: ["standard", "critique"] }, instruction: "Ouvrir une user_wait bloquante avant toute suppression ou migration destructrice." },
    { id: "R-QUAL-01", title: "Tests et zéro avertissement", level: "must", scope: { stages: ["execution", "verification"], domains: ["*"], profiles: ["standard", "critique"] }, instruction: "Fournir une preuve de tests verts et lint sans avertissement." }
  ];
}

function syncPresetCards(val) {
  $("wizProtoPreset").value = val;
  document.querySelectorAll("#wizPresetCards .preset-card").forEach(c => c.classList.toggle("selected", c.dataset.preset === val));
}

function setWizStep(step) {
  state.wizStep = Math.max(1, Math.min(6, Number(step)));
  for (let i = 1; i <= 6; i++) {
    const pane = $(`wizStep-${i}`);
    if (pane) pane.style.display = i === state.wizStep ? "flex" : "none";
  }
  document.querySelectorAll("#wizTabs .tab").forEach(t => t.classList.toggle("active", Number(t.dataset.wstep) === state.wizStep));
  const targetByStep = { 1: "pack.yaml", 2: "rules.yaml", 3: "repos.yaml", 4: "pack.yaml", 5: "resources.yaml", 6: "inference.yaml" };
  if ($("wizYamlTargetFile") && targetByStep[state.wizStep]) {
    $("wizYamlTargetFile").value = targetByStep[state.wizStep];
  }
}

function renderWizYamlSummary(report = null) {
  const box = $("wizYamlImportSummary");
  if (!box) return;
  const staged = Object.keys(state.wizRawYamlFiles || {});
  if (!report && !staged.length) {
    box.innerHTML = "";
    return;
  }
  const diffs = report?.diffs || staged.map(f => ({ file_name: f, status: "staged", lines_added: 0, lines_removed: 0 }));
  const errs = report?.errors || [];
  const warns = report?.warnings || [];
  box.innerHTML = `
    <div style="display:flex;flex-direction:column;gap:6px;padding-top:6px;border-top:1px solid var(--line)">
      <div class="between" style="flex-wrap:wrap;gap:6px">
        <div class="row" style="flex-wrap:wrap">
          ${diffs.map(d => {
            const label = d.status === "added"
              ? `${d.file_name} (+${d.lines_added})`
              : d.status === "modified"
                ? `${d.file_name} (+${d.lines_added}/-${d.lines_removed})`
                : d.status === "unchanged"
                  ? `${d.file_name} (inchangé)`
                  : d.file_name;
            return `<span class="badge ${d.status === "unchanged" ? "" : "ok"} mono">${esc(label)}</span>`;
          }).join("")}
        </div>
        ${staged.length ? '<button type="button" class="xs ghost" id="btnWizClearYaml">Retirer l’import</button>' : ""}
      </div>
      ${errs.map(err => `<div class="meta" style="color:var(--danger)">• ${esc(err)}</div>`).join("")}
      ${warns.map(w => `<div class="meta" style="color:var(--warn)">• ${esc(w)}</div>`).join("")}
    </div>`;
  $("btnWizClearYaml")?.addEventListener("click", () => {
    state.wizRawYamlFiles = {};
    renderWizYamlSummary();
    toast("Import YAML retiré du brouillon", "info");
  });
}

async function importWizardYamlMap(filesMap) {
  const keys = Object.keys(filesMap || {});
  if (!keys.length) {
    toast("Aucun fichier .yaml reconnu dans la sélection", "err");
    return;
  }
  try {
    const projectId = $("wizProjectId")?.value?.trim() || null;
    const rep = await api("/v1/admin/projects/parse-yaml", {
      method: "POST",
      body: JSON.stringify({ project_id: projectId, files: filesMap })
    });
    if (!rep.valid) {
      renderWizYamlSummary(rep);
      toast(`Import YAML refusé (${plural((rep.errors || []).length, "erreur", "erreurs")})`, "err");
      return;
    }
    state.wizRawYamlFiles = Object.assign({}, state.wizRawYamlFiles || {}, rep.accepted_files || {});
    const p = rep.parsed || {};
    if (p.manifest) {
      if (!state.wizEditMode && p.manifest.project_id) $("wizProjectId").value = p.manifest.project_id;
      if (p.manifest.name) $("wizProjectName").value = p.manifest.name;
      if (typeof p.manifest.description === "string") $("wizProjectDesc").value = p.manifest.description;
      if (Array.isArray(p.manifest.vaults) && p.manifest.vaults.length) {
        state.wizVaults = p.manifest.vaults.map(v => Object.assign({}, v));
      }
    }
    if (Array.isArray(p.rules)) state.wizRules = p.rules.map(r => Object.assign({}, r));
    if (Array.isArray(p.repos)) state.wizRepos = p.repos.map(r => Object.assign({}, r));
    if (p.resources && Array.isArray(p.resources.resources)) {
      state.wizResources = p.resources.resources.map(r => Object.assign({}, r));
    }
    if (p.inference) {
      const fillInf = (pfx, obj) => {
        if (!obj) return;
        const presetVal = obj.preset && obj.preset !== "off" ? obj.preset : "off";
        const sel = $(`${pfx}Preset`);
        if (sel && !Array.from(sel.options).some(o => o.value === presetVal)) {
          const opt = document.createElement("option");
          opt.value = presetVal;
          opt.textContent = presetVal;
          sel.appendChild(opt);
        }
        if (sel) sel.value = presetVal;
        $(`${pfx}Model`).value = obj.model || "";
        $(`${pfx}Url`).value = obj.base_url || "";
        $(`${pfx}KeyEnv`).value = obj.api_key_env || "";
        $(`${pfx}Ctx`).value = obj.context_length || "";
        $(`${pfx}AutoManage`).checked = Boolean(obj.auto_manage_models);
        $(`${pfx}ExclusiveVram`).checked = Boolean(obj.exclusive_vram);
        $(`${pfx}FlashAttn`).checked = Boolean(obj.flash_attention);
      };
      fillInf("wizEmb", p.inference.code_embeddings);
      fillInf("wizAdv", p.inference.advisor);
    }
    renderWizLists();
    renderWizYamlSummary(rep);
    toast(`${plural(Object.keys(rep.accepted_files || {}).length, "fichier YAML importé et validé", "fichiers YAML importés et validés")}`, "ok");
    if ($("wizProjectId").value.trim() && $("wizProjectName").value.trim()) {
      const val = await api("/v1/admin/projects/validate", { method: "POST", body: JSON.stringify(collectWizardDraft()) });
      $("wizValidationBox").innerHTML = `
        <div class="item-card ${val.valid ? "" : "danger"}">
          <div class="between"><strong>${val.valid ? "✓ Brouillon prêt à enregistrer" : "Erreurs détectées"}</strong>
            <span class="badge ${val.valid ? "ok" : "danger"}">${val.valid ? "VALIDE" : plural((val.errors || []).length, "erreur", "erreurs")}</span></div>
          ${(val.errors || []).map(err => `<div class="meta" style="color:var(--danger)">• ${esc(err)}</div>`).join("")}
          ${(val.warnings || []).map(w => `<div class="meta" style="color:var(--warn)">• ${esc(w)}</div>`).join("")}
        </div>`;
    }
  } catch (e) {
    toast(e.message, "err");
  }
}

async function readYamlFileList(fileList) {
  const filesMap = {};
  const allowed = new Set(["pack.yaml", "protocols.yaml", "rules.yaml", "repos.yaml", "resources.yaml", "inference.yaml", "design.yaml", "exec.yaml"]);
  for (const file of Array.from(fileList || [])) {
    const base = (file.name || "").split(/[\\/]/).pop().trim().toLowerCase();
    const canonical = base.endsWith(".yml") ? `${base.slice(0, -4)}.yaml` : base;
    if (!allowed.has(canonical)) continue;
    filesMap[canonical] = await file.text();
  }
  await importWizardYamlMap(filesMap);
}

function resetProjectWizard() {
  state.wizEditMode = false;
  state.wizRawYamlFiles = {};
  $("wizHeaderTitle").textContent = "Nouveau projet";
  $("wizModeBadge").textContent = "création → /data/packs";
  $("wizProjectId").value = "";
  $("wizProjectId").disabled = false;
  $("wizProjectName").value = "";
  $("wizProjectDesc").value = "";
  syncPresetCards("standard");
  state.wizRules = defaultWizardRules();
  state.wizRepos = [];
  state.wizVaults = [{ id: "principal", name: "Vault Projet", path: "/vault", role: "docs" }];
  state.wizResources = [];
  ["wizEmb", "wizAdv"].forEach(p => {
    $(`${p}Preset`).value = "off"; $(`${p}Model`).value = ""; $(`${p}Url`).value = ""; $(`${p}KeyEnv`).value = "";
    $(`${p}Ctx`).value = ""; $(`${p}AutoManage`).checked = false; $(`${p}ExclusiveVram`).checked = false; $(`${p}FlashAttn`).checked = false;
    $(`${p}ModelSelect`).innerHTML = '<option value="">— Modèles détectés —</option>';
    $(`${p}DiscoveredBadges`).innerHTML = "";
  });
  $("wizDocsInherit").checked = true;
  $("wizValidationBox").innerHTML = "";
  renderWizYamlSummary();
  renderWizLists();
  setWizStep(1);
}

async function loadProjectIntoWizard(projectId, duplicateAsNew = false) {
  const pk = await api(`/v1/admin/projects/${encodeURIComponent(projectId)}/pack`);
  state.wizEditMode = !duplicateAsNew && Boolean(pk.editable);
  state.wizRawYamlFiles = {};
  const displayName = pk.manifest?.name || pk.project_id;
  $("wizHeaderTitle").textContent = state.wizEditMode ? `Modifier « ${displayName} »` : `Cloner « ${displayName} »`;
  $("wizModeBadge").textContent = state.wizEditMode ? `édition → ${pk.source === "data_overlay" ? "overlay" : "/data/packs"}` : "clone → /data/packs";
  $("wizProjectId").value = state.wizEditMode ? pk.project_id : `${pk.project_id}-custom`;
  $("wizProjectId").disabled = state.wizEditMode;
  $("wizProjectName").value = pk.manifest?.name || pk.project_id;
  $("wizProjectDesc").value = pk.manifest?.description || "";
  syncPresetCards("standard");
  state.wizRules = (pk.rules?.rules || []).length ? pk.rules.rules.map(r => Object.assign({}, r)) : defaultWizardRules();
  state.wizRepos = (pk.repos?.repositories || []).map(r => Object.assign({}, r));
  state.wizVaults = (pk.manifest?.vaults || []).length
    ? pk.manifest.vaults.map(v => Object.assign({}, v))
    : (pk.vaults || []).map(v => {
      const entry = { id: v.id, name: v.name, role: v.role };
      if (v.git_url) {
        entry.git_url = v.git_url;
        if (v.branch) entry.branch = v.branch;
        if (v.token_env) entry.token_env = v.token_env;
        if (v.subdir) entry.subdir = v.subdir;
      } else {
        entry.path = v.path;
      }
      return entry;
    });
  state.wizResources = (pk.resources?.resources || []).map(r => Object.assign({}, r));

  const fillInf = (pfx, obj) => {
    const presetVal = obj.preset && obj.preset !== "off" ? obj.preset : "off";
    const sel = $(`${pfx}Preset`);
    if (sel && !Array.from(sel.options).some(o => o.value === presetVal)) {
      const opt = document.createElement("option");
      opt.value = presetVal;
      opt.textContent = presetVal;
      sel.appendChild(opt);
    }
    $(`${pfx}Preset`).value = presetVal;
    $(`${pfx}Model`).value = obj.model || "";
    $(`${pfx}Url`).value = obj.base_url || "";
    $(`${pfx}KeyEnv`).value = obj.api_key_env || "";
    $(`${pfx}Ctx`).value = obj.context_length || "";
    $(`${pfx}AutoManage`).checked = Boolean(obj.auto_manage_models);
    $(`${pfx}ExclusiveVram`).checked = Boolean(obj.exclusive_vram);
    $(`${pfx}FlashAttn`).checked = Boolean(obj.flash_attention);
  };
  fillInf("wizEmb", pk.inference?.code_embeddings || {});
  $("wizDocsInherit").checked = true;
  fillInf("wizAdv", pk.inference?.advisor || {});
  $("wizValidationBox").innerHTML = "";
  renderWizYamlSummary();
  renderWizLists();
  setWizStep(1);
}

function renderWizLists() {
  $("wizRulesList").innerHTML = state.wizRules.length
    ? state.wizRules.map((r, i) => `
      <div class="item-card"><div class="between"><span><strong class="mono">${esc(r.id)}</strong> — ${esc(r.title)} <span class="badge">${esc(r.level)}</span></span>
        <button class="xs danger" data-wiz-del-rule="${i}">✕</button></div><div class="meta">${esc(r.instruction)}</div></div>`).join("")
    : '<div class="empty">Aucune règle définie.</div>';

  $("wizReposList").innerHTML = state.wizRepos.length
    ? state.wizRepos.map((r, i) => `
      <div class="item-card"><div class="between"><span><strong>${esc(r.id)}</strong> <span class="badge accent">${esc(r.source.provider)}</span></span>
        <button class="xs danger" data-wiz-del-repo="${i}">✕</button></div><div class="meta mono">${esc(r.source.repo)} • ${esc(r.source.clone_url)}</div></div>`).join("")
    : '<div class="empty">Aucun dépôt déclaré.</div>';

  $("wizVaultsList").innerHTML = state.wizVaults.length
    ? state.wizVaults.map((v, i) => {
      const desc = v.git_url
        ? `<span class="badge ok">Git natif</span> ${esc(v.git_url)}${v.branch ? ` (${esc(v.branch)})` : ""}${v.token_env ? ` • ${esc(v.token_env)}` : ""}${v.subdir ? ` • /${esc(v.subdir)}` : ""}`
        : esc(v.path);
      return `<div class="item-card"><div class="between"><span><strong class="mono">${esc(v.id)}</strong> — ${esc(v.name || v.id)} <span class="badge accent">${esc(v.role || "docs")}</span></span>
        <button class="xs danger" data-wiz-del-vault="${i}">✕</button></div><div class="meta mono">${desc}</div></div>`;
    }).join("")
    : '<div class="empty">Aucun vault déclaré.</div>';

  $("wizResourcesList").innerHTML = state.wizResources.length
    ? state.wizResources.map((r, i) => `
      <div class="item-card"><div class="between"><span><strong>${esc(r.name)}</strong> <span class="badge">${esc(r.status)}</span></span>
        <button class="xs danger" data-wiz-del-res="${i}">✕</button></div><div class="meta mono">${esc(r.url)}</div></div>`).join("")
    : '<div class="empty">Aucune ressource déclarée.</div>';
}

function collectWizardDraft() {
  return {
    project_id: $("wizProjectId").value.trim(),
    name: $("wizProjectName").value.trim(),
    description: $("wizProjectDesc").value.trim(),
    protocol_preset: $("wizProtoPreset").value || "standard",
    rules: state.wizRules,
    vaults: state.wizVaults,
    repos: state.wizRepos,
    categories: [],
    resources: state.wizResources,
    inference: {
      code_embeddings: {
        preset: $("wizEmbPreset").value || "off",
        model: $("wizEmbModel").value.trim() || null,
        base_url: $("wizEmbUrl").value.trim() || null,
        api_key_env: $("wizEmbKeyEnv").value.trim() || null,
        auto_manage_models: $("wizEmbAutoManage").checked,
        exclusive_vram: $("wizEmbExclusiveVram").checked,
        context_length: $("wizEmbCtx").value ? Number($("wizEmbCtx").value) : null,
        flash_attention: $("wizEmbFlashAttn").checked ? true : null
      },
      docs_embeddings_inherit: $("wizDocsInherit").checked,
      advisor: {
        preset: $("wizAdvPreset").value || "off",
        model: $("wizAdvModel").value.trim() || null,
        base_url: $("wizAdvUrl").value.trim() || null,
        api_key_env: $("wizAdvKeyEnv").value.trim() || null,
        auto_manage_models: $("wizAdvAutoManage").checked,
        exclusive_vram: $("wizAdvExclusiveVram").checked,
        context_length: $("wizAdvCtx").value ? Number($("wizAdvCtx").value) : null,
        flash_attention: $("wizAdvFlashAttn").checked ? true : null
      }
    },
    raw_yaml_files: state.wizRawYamlFiles || {}
  };
}

function renderProjectsManager() {
  const projs = state.overview?.projects || [];
  if ($("projListCount")) $("projListCount").textContent = projs.length;
  const conflicts = state.overview?.engine?.merge_conflicts || [];
  if ($("projMergeConflicts")) {
    $("projMergeConflicts").innerHTML = conflicts.length
      ? `<div class="item-card danger" style="margin-bottom:8px"><strong>Conflits de fusion :</strong>${conflicts.map(c => `<div class="meta">${esc(c)}</div>`).join("")}</div>`
      : "";
  }
  if ($("projectsManageList")) {
    const defaultProjId = (state.projects || []).find(p => p.is_default)?.project_id || "";
    const viewer = getCurrentViewer();
    $("projectsManageList").innerHTML = projs.length
      ? projs.map(p => {
        const isDef = p.project_id === defaultProjId;
        return `
        <div class="item-card ${p.project_id === state.project ? "selected" : ""}" style="margin-bottom:8px">
          <div class="between">
            <strong>${esc(p.name || p.project_id)}</strong>
            <div class="row" style="gap:5px">
              ${isDef ? '<span class="badge accent" title="Ouvert par défaut si aucun dernier projet en mémoire">★ Par défaut</span>' : ""}
              <span class="badge ${p.editable ? "ok" : ""}">${p.source === "data_overlay" ? "overlay éditable" : p.editable ? "modifiable" : "lecture seule"}</span>
            </div>
          </div>
          <div class="meta mono">${esc(p.project_id)} • ${plural(p.repos_count ?? 0, "dépôt", "dépôts")} • ${plural(p.vaults_count ?? 0, "vault", "vaults")}</div>
          <div class="row" style="flex-wrap:wrap">
            ${p.editable ? `<button class="xs primary pill" data-wiz-edit="${esc(p.project_id)}">Modifier</button>` : `<button class="xs pill" data-wiz-overlay="${esc(p.project_id)}">Activer overlay</button><button class="xs ghost" data-wiz-clone="${esc(p.project_id)}">Cloner</button>`}
            ${p.source === "data_overlay" ? `<button class="xs ghost" data-wiz-reset-overlay="${esc(p.project_id)}">Revenir :ro</button>` : ""}
            ${viewer.isHuman && !isDef ? `<button class="xs ghost" data-set-default-project="${esc(p.project_id)}" title="Ouvrir ce projet par défaut à la connexion">★ Par défaut</button>` : ""}
            ${viewer.isHuman && isDef ? `<button class="xs ghost" data-clear-default-project="1" title="Réinitialiser le projet par défaut">Retirer défaut</button>` : ""}
            <button class="xs ghost" data-wiz-boot="${esc(p.project_id)}">Kit IA</button>
          </div>
        </div>`;
      }).join("")
      : '<div class="empty">Aucun projet chargé.</div>';
  }
}

function setWizBootTab(key) {
  ["agents", "onboarding", "sync", "preflight"].forEach(k => {
    const pane = $(`wizBootPane-${k}`);
    if (!pane) return;
    pane.style.display = k === key ? (k === "agents" ? "grid" : "flex") : "none";
  });
  document.querySelectorAll("#wizBootTabs .tab").forEach(t => t.classList.toggle("active", t.dataset.bkit === key));
}

function downloadTextFile(filename, content) {
  const blob = new Blob([content || ""], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function loadQuickBootstrap(projectId) {
  const kit = await api(`/v1/admin/bootstrap?project_id=${encodeURIComponent(projectId)}&api_url=${encodeURIComponent(location.origin)}`);
  state.bootstrapKit = kit;
  $("wizBootProj").textContent = projectDisplayName(projectId);
  $("wizBootAgentsPre").textContent = kit.agents_md || "";
  $("wizBootMcpPre").textContent = kit.mcp_config_json || "";
  if ($("wizBootOnboardingPre")) $("wizBootOnboardingPre").textContent = kit.onboarding_prompt || "";
  if ($("wizBootSyncShPre")) $("wizBootSyncShPre").textContent = kit.sync_script_bash || "";
  if ($("wizBootSyncPs1Pre")) $("wizBootSyncPs1Pre").textContent = kit.sync_script_ps1 || "";
  if ($("wizBootRemoteComposePre")) $("wizBootRemoteComposePre").textContent = kit.remote_sync_compose || "";
  if ($("wizBootPreflightPre")) $("wizBootPreflightPre").textContent = kit.preflight_check_prompt || "";
}

async function discoverWizardModels(prefix) {
  const preset = $(`${prefix}Preset`).value;
  const discoverable = ["lmstudio", "ollama", "llamacpp", "openai_compat", "vllm", "localai", "litellm", "openai", "openrouter"];
  if (!discoverable.includes(preset)) {
    toast("Sélectionnez LM Studio, Ollama, llama.cpp ou un serveur OpenAI-compatible pour découvrir les modèles", "info");
    return;
  }
  const params = new URLSearchParams({ preset });
  if ($(`${prefix}Url`).value.trim()) params.set("base_url", $(`${prefix}Url`).value.trim());
  if ($(`${prefix}KeyEnv`).value.trim()) params.set("api_key_env", $(`${prefix}KeyEnv`).value.trim());
  const badgeBox = $(`${prefix}DiscoveredBadges`);
  badgeBox.innerHTML = '<span class="meta">Découverte en cours…</span>';
  try {
    const disc = await api(`/v1/admin/inference/discover?${params.toString()}`);
    const sel = $(`${prefix}ModelSelect`);
    if (!disc.reachable) {
      badgeBox.innerHTML = `<span class="badge danger">Serveur injoignable</span><span class="meta">${esc(disc.error || "")}</span>`;
      return;
    }
    const models = disc.models || [];
    sel.innerHTML = '<option value="">— Choisir un modèle —</option>' +
      models.map(m => `<option value="${esc(m.id)}">[${m.loaded ? "Chargé" : "Dispo"}] ${esc(m.id)}</option>`).join("");
    badgeBox.innerHTML = models.length
      ? models.map(m => `<button type="button" class="xs ${m.loaded ? "ok" : ""}" data-pick-model-target="${prefix}Model" data-pick-model-id="${esc(m.id)}">${m.loaded ? "● " : ""}${esc(m.id)}</button>`).join("")
      : '<span class="meta">Aucun modèle détecté.</span>';
    toast(plural(models.length, "modèle détecté", "modèles détectés"), "ok");
  } catch (e) {
    badgeBox.innerHTML = `<span class="badge danger">Erreur</span><span class="meta">${esc(e.message)}</span>`;
    toast(e.message, "err");
  }
}

/* ---------------- Init & Event Listeners ---------------- */
bindDialogBehaviors($("modalBackdrop"), () => { $("modalBody").innerHTML = ""; });
bindDialogBehaviors($("spotlightBackdrop"));
bindDialogBehaviors($("taskInspectorPanel"));
setupSecretMaskToggle();
initComboboxes();

function openSidebar() {
  $("sidebar")?.classList.add("open");
  $("sidebarBackdrop")?.classList.add("open");
  $("menuToggle")?.setAttribute("aria-expanded", "true");
}

function closeSidebar() {
  $("sidebar")?.classList.remove("open");
  $("sidebarBackdrop")?.classList.remove("open");
  $("menuToggle")?.setAttribute("aria-expanded", "false");
}

function toggleSidebar() {
  if ($("sidebar")?.classList.contains("open")) closeSidebar();
  else openSidebar();
}

$("sidebarNav").addEventListener("click", e => {
  const btn = e.target.closest(".nav-item");
  if (btn) setView(btn.dataset.view);
});
$("menuToggle").addEventListener("click", toggleSidebar);
$("sidebarBackdrop")?.addEventListener("click", closeSidebar);
$("modalClose").addEventListener("click", closeModal);
$("btnCloseTaskSheet").addEventListener("click", closeTaskSheet);

$("btnSpotlight").addEventListener("click", openSpotlight);
$("spotlightInput").addEventListener("input", e => { state.spotlightIdx = 0; renderSpotlight(e.target.value); });
$("spotlightInput").addEventListener("keydown", e => {
  if (e.key === "ArrowDown") { e.preventDefault(); state.spotlightIdx = Math.min(state.spotlightItems.length - 1, state.spotlightIdx + 1); renderSpotlight($("spotlightInput").value); }
  else if (e.key === "ArrowUp") { e.preventDefault(); state.spotlightIdx = Math.max(0, state.spotlightIdx - 1); renderSpotlight($("spotlightInput").value); }
  else if (e.key === "Enter" && state.spotlightItems[state.spotlightIdx]) {
    e.preventDefault();
    const fn = state.spotlightItems[state.spotlightIdx].run;
    closeSpotlight();
    fn();
  }
});
$("spotlightResults").addEventListener("click", e => {
  const row = e.target.closest("[data-spot-idx]");
  if (!row) return;
  const item = state.spotlightItems[Number(row.dataset.spotIdx)];
  if (item) { closeSpotlight(); item.run(); }
});

$("taskViewToggle").addEventListener("click", e => {
  const btn = e.target.closest("[data-tmode]");
  if (!btn) return;
  state.taskDisplayMode = btn.dataset.tmode;
  document.querySelectorAll("#taskViewToggle button").forEach(b => b.classList.toggle("active", b === btn));
  $("kanbanBoard").classList.toggle("hidden", state.taskDisplayMode !== "board");
  $("taskListView").classList.toggle("active", state.taskDisplayMode === "list");
});

$("taskListSortHead")?.addEventListener("click", e => {
  const btn = e.target.closest("[data-sort-key]");
  if (!btn) return;
  const key = btn.dataset.sortKey;
  if (state.taskSort.key === key) {
    state.taskSort.dir = state.taskSort.dir === "asc" ? "desc" : "asc";
  } else {
    state.taskSort.key = key;
    state.taskSort.dir = "asc";
  }
  renderKanban();
});

$("taskProfilePills").addEventListener("click", e => {
  const btn = e.target.closest("[data-prof]");
  if (!btn) return;
  $("taskProfileFilter").value = btn.dataset.prof;
  document.querySelectorAll("#taskProfilePills .filter-pill").forEach(b => b.classList.toggle("active", b === btn));
  renderKanban();
});

$("wizPresetCards").addEventListener("click", e => {
  const card = e.target.closest("[data-preset]");
  if (card) syncPresetCards(card.dataset.preset);
});

$("btnRefresh").addEventListener("click", () => {
  if (state.oidcEnabled && !state.oidcToken) return;
  refreshAll().then(() => toast("Données actualisées", "ok"));
});
$("btnOidcLogin").addEventListener("click", startOidcLogin);
$("btnOidcLoginTop").addEventListener("click", startOidcLogin);
$("btnOidcLogout").addEventListener("click", () => { clearOidcSession(); toast("Déconnecté", "info"); });
$("btnApplyBearer").addEventListener("click", async () => {
  const tok = $("bearerInput").value.trim();
  if (!tok) { setOidcGateError("Collez un jeton d'accès valide."); return; }
  state.oidcToken = tok;
  sessionStorage.setItem(OIDC_KEYS.token, tok);
  updateOidcUiState();
  $("execStatusFilter")?.addEventListener("change", () => renderExecView());
  $("btnExecRefresh")?.addEventListener("click", () => refreshAll().then(() => toast("Exécutions actualisées", "ok")));
  setInterval(updateExecCountdowns, 1000);

  await bootstrapAuthenticatedApp();
});
$("btnTheme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("trimtab-theme", next);
  syncThemeIcon();
});
$("projectSelect").addEventListener("change", () => {
  state.project = $("projectSelect").value;
  persistLastProject(state.project);
  state.selectedTaskId = null;
  state.graphSymbols = [];
  state.selectedSymbol = null;
  closeTaskSheet();
  connectLiveEvents();
  refreshAll().then(() => {
    if (state.view === "graph") {
      if (state.graphSubTab === "network") graphExplorer?.load(true);
      if (state.graphSubTab === "vectors") vectorMap?.load(true);
    }
  });
});

document.addEventListener("visibilitychange", () => {
  if (document.hidden) return;
  if (state.oidcEnabled && !state.oidcToken) return;
  if (!state.sse || state.sse.readyState !== EventSource.OPEN || state.sseProject !== state.project) {
    state.sseReconnectDelay = 1000;
    connectLiveEvents();
  }
  scheduleLiveRefresh({ kind: "visibility_resync" });
});
window.addEventListener("beforeunload", () => disconnectLiveEvents("Fermé"));

$("roleSelect").addEventListener("change", () => {
  syncProfileBadge();
  toast(`Mode session : ${$("roleSelect").value === "human" ? "Humain" : "Agent"}`, "info");
  renderAll();
  if (state.selectedTaskId && state.tasks.some(t => t.id === state.selectedTaskId)) {
    inspectTask(state.selectedTaskId, false, Boolean($("taskInspectorPanel")?.open)).catch(() => {});
  }
  if (state.view === "admin") loadAdminData().catch(() => {});
});
$("actorInput").addEventListener("input", syncProfileBadge);
$("actorInput").addEventListener("change", () => {
  syncProfileBadge();
  if (state.selectedTaskId && state.tasks.some(t => t.id === state.selectedTaskId)) {
    inspectTask(state.selectedTaskId, false, Boolean($("taskInspectorPanel")?.open)).catch(() => {});
  }
});

$("btnNewTask").addEventListener("click", openCreateTaskModal);
$("btnQuickNewTask").addEventListener("click", openCreateTaskModal);
$("btnOpenWaitModal").addEventListener("click", openCreateWaitModal);
$("taskProfileFilter").addEventListener("change", renderKanban);
$("taskSearchInput").addEventListener("input", renderKanban);
$("auditFilterInput").addEventListener("input", renderAudit);
$("btnAuditRefresh").addEventListener("click", refreshAll);
$("btnDashDesignRefresh")?.addEventListener("click", () => loadDesignSummary());

async function submitQuickInbox(inputId, bodyId = null) {
  const title = $(inputId).value.trim();
  if (!title) return;
  try {
    await api(`/v1/projects/${encodeURIComponent(state.project)}/inbox`, {
      method: "POST", body: JSON.stringify({ title, body: bodyId ? $(bodyId).value.trim() : "", source: "ui" })
    });
    $(inputId).value = "";
    if (bodyId) $(bodyId).value = "";
    toast("Capturé dans l'Inbox", "ok");
    await refreshAll();
  } catch (e) { toast(e.message, "err"); }
}
$("btnDashInboxAdd").addEventListener("click", () => submitQuickInbox("dashInboxTitle"));
$("dashInboxTitle").addEventListener("keydown", e => { if (e.key === "Enter") submitQuickInbox("dashInboxTitle"); });
$("btnAddInbox").addEventListener("click", () => submitQuickInbox("inboxTitleInput", "inboxBodyInput"));
$("inboxTitleInput").addEventListener("keydown", e => { if (e.key === "Enter") submitQuickInbox("inboxTitleInput", "inboxBodyInput"); });
$("btnInboxTriageAdvisor").addEventListener("click", () => { setView("advisor"); runAdvisor("triage-inbox"); });

$("btnGraphSearch").addEventListener("click", () => runGraphSearch($("graphQueryInput").value.trim(), false).catch(e => toast(e.message, "err")));
$("btnGraphSemanticSearch").addEventListener("click", () => runGraphSearch($("graphQueryInput").value.trim(), true).catch(e => toast(e.message, "err")));
$("graphQueryInput").addEventListener("keydown", e => { if (e.key === "Enter") $("btnGraphSearch").click(); });
$("btnVaultRefresh").addEventListener("click", () => loadVaultNotes(false).catch(e => toast(e.message, "err")));
$("btnVaultSyncGit")?.addEventListener("click", () => loadVaultNotes(true).catch(e => toast(e.message, "err")));
$("btnVaultIndexAll").addEventListener("click", async () => {
  try {
    const vid = $("vaultFilterSelect").value.trim() || null;
    const rep = await api(`/v1/projects/${encodeURIComponent(state.project)}/memory/index-vault`, {
      method: "POST", body: JSON.stringify(vid ? { vault_id: vid } : { all: true })
    });
    toast(`Vault indexé : ${plural(rep.files_indexed, "fichier", "fichiers")}, ${plural(rep.chunks_upserted, "chunk", "chunks")}`, "ok");
  } catch (e) { toast(e.message, "err"); }
});
$("btnTopNewProject").addEventListener("click", () => { resetProjectWizard(); setView("projects"); });
$("graphSubTabs")?.addEventListener("click", e => {
  const tab = e.target.closest(".tab");
  if (tab?.dataset.gtab) setGraphSubTab(tab.dataset.gtab);
});

const vectorMap = new VectorMapExplorer({
  api, toast, getProject: () => state.project,
  onOpenNote: (vaultId, path) => openVaultNoteModal(vaultId, path).catch(e => toast(e.message, "err")),
  onJumpToGraph: async (symName, repoId) => {
    setGraphSubTab("network");
    if (graphExplorer) { await graphExplorer.load(false); await graphExplorer.focusOrInjectSymbol(symName, repoId); }
  }
});

const graphExplorer = new ObsidianGraphExplorer({
  api, toast, getProject: () => state.project,
  onReindexed: () => refreshAll(),
  onOpenNote: (vaultId, path) => openVaultNoteModal(vaultId, path).catch(e => toast(e.message, "err")),
  onTeleportToVectors: async node => { setGraphSubTab("vectors"); await vectorMap.teleportFromGraphSymbol(node); }
});

$("btnMemSearch").addEventListener("click", async () => {
  const q = $("memQueryInput").value.trim();
  if (!q) return;
  try {
    const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/memory/search?q=${encodeURIComponent(q)}&limit=8`);
    $("memSearchResult").innerHTML = `
      <div class="meta" style="margin-bottom:8px"><span class="badge accent">${esc(res.source)}</span><span>${plural((res.vault_hits || []).length, "note", "notes")} • ${plural((res.symbols || []).length, "symbole", "symboles")}</span></div>
      ${(res.vault_hits || []).map(v => `<div class="item-card" style="margin-bottom:6px"><strong>${esc(v.path)}${v.heading ? ` › ${esc(v.heading)}` : ""}</strong><p class="xp-note">${esc(plainExcerpt(v.excerpt))}</p></div>`).join("")}
      ${(res.symbols || []).map(s => `<div class="item-card" style="margin-bottom:6px"><strong class="mono">${esc(s.name)}</strong><div class="meta mono">${esc(s.file_path)}:${s.start_line}</div></div>`).join("")}`;
  } catch (e) { toast(e.message, "err"); }
});
$("memQueryInput").addEventListener("keydown", e => { if (e.key === "Enter") $("btnMemSearch").click(); });

$("btnTriggerReindex").addEventListener("click", async () => {
  const repo_id = $("reindexRepoId").value.trim();
  const clone_url = $("reindexUrl").value.trim();
  if (!repo_id || !clone_url) { toast("repo_id et URL Git requis", "err"); return; }
  $("reindexOutput").textContent = "Lancement…";
  try {
    const job = await api(`/v1/projects/${encodeURIComponent(state.project)}/graph/reindex`, {
      method: "POST",
      body: JSON.stringify({ repo_id, clone_url, branch: $("reindexBranch").value.trim() || null, auth_token_env: $("reindexTokenEnv").value.trim() || null })
    });
    // V1.9.0 : réponse immédiate avec un job ; l'avancement s'affiche dans le panneau Réindexation.
    $("reindexOutput").textContent = job.already_running
      ? `Un job est déjà en cours (${job.job_id}) : suivez-le dans le panneau Réindexation.`
      : `Job ${job.job_id} lancé : suivez l'avancement dans le panneau Réindexation.`;
    toast(job.already_running ? "Une réindexation est déjà en cours" : "Réindexation lancée", job.already_running ? "info" : "ok");
    await loadReindexJobs();
  } catch (e) { $("reindexOutput").textContent = `Erreur : ${e.message}`; toast(e.message, "err"); }
});

$("btnManualSync").addEventListener("click", async () => {
  const repoId = $("syncRepoId").value.trim(), ref_name = $("syncRefName").value.trim(), commit_sha = $("syncCommitSha").value.trim();
  if (!repoId || !ref_name || !commit_sha) { toast("repo_id, ref_name et SHA requis", "err"); return; }
  try {
    const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/repos/${encodeURIComponent(repoId)}/sync`, {
      method: "POST", body: JSON.stringify({ ref_name, commit_sha, auto_process: true })
    });
    toast(`${plural(res.enqueued, "job mis", "jobs mis")} en file`, "ok");
    await refreshAll();
  } catch (e) { toast(e.message, "err"); }
});

$("btnProcessJobs").addEventListener("click", async () => {
  try {
    const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/repos/process-jobs`, { method: "POST", body: JSON.stringify({ limit: 20 }) });
    toast(`Jobs traités : ${res.processed} (succès : ${res.succeeded})`, "ok");
    await refreshAll();
  } catch (e) { toast(e.message, "err"); }
});

$("btnAdminReloadPacks").addEventListener("click", async () => {
  try {
    const res = await api("/v1/admin/packs/reload", { method: "POST" });
    toast(plural(res.projects_count, "pack rechargé", "packs rechargés"), "ok");
    await loadProjects(state.project); await refreshAll();
  } catch (e) { toast(e.message, "err"); }
});

$("btnAdminWalCheckpoint").addEventListener("click", async () => {
  try {
    const res = await api("/v1/admin/db/checkpoint", { method: "POST" });
    const c = res.checkpoint;
    toast(`WAL compacté (${c.checkpointed_frames}/${c.log_frames} frames)`, "ok");
    await loadAdminData();
  } catch (e) { toast(e.message, "err"); }
});

$("btnAdminBackupSnapshot").addEventListener("click", async () => {
  try {
    const res = await api("/v1/admin/backup/snapshot", { method: "POST" });
    toast(`Snapshot SQLite prêt (${fmtBytes(res.backup.size_bytes)})`, "ok");
  } catch (e) { toast(e.message, "err"); }
});

$("btnAdminBackupExport").addEventListener("click", async () => {
  try {
    const snap = await api("/v1/admin/backup/export");
    const blob = new Blob([JSON.stringify(snap, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `trimtab-backup-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
    document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    toast(`Export JSON téléchargé (${plural(snap.counts?.tasks ?? 0, "tâche", "tâches")})`, "ok");
  } catch (e) { toast(e.message, "err"); }
});

$("adminPackTabs").addEventListener("click", e => {
  const btn = e.target.closest(".tab");
  if (!btn) return;
  state.adminPackTab = btn.dataset.ptab;
  document.querySelectorAll("#adminPackTabs .tab").forEach(t => t.classList.toggle("active", t === btn));
  if (state.packDetail) renderAdminPackTab(state.packDetail, state.overview?.storage);
});

$("btnCopyAgentsMd").addEventListener("click", () => copyText($("adminAgentsMd").textContent, "AGENTS.md copié"));
$("btnCopyClaudeMd").addEventListener("click", () => copyText(state.bootstrapKit?.claude_md || $("adminAgentsMd").textContent, "CLAUDE.md copié"));
$("btnCopyMcpCfg").addEventListener("click", () => copyText($("adminMcpCfg").textContent, "Configuration MCP copiée"));
$("btnCopyAdvisor").addEventListener("click", () => copyText($("advisorOutput").textContent, "Rapport copié"));

$("btnResSearch").addEventListener("click", () => loadRadarAndResources().catch(e => toast(e.message, "err")));
$("resStatusFilter").addEventListener("change", () => loadRadarAndResources().catch(e => toast(e.message, "err")));
$("resCatFilter").addEventListener("change", () => loadRadarAndResources().catch(e => toast(e.message, "err")));
$("radarStatusFilter").addEventListener("change", () => loadRadarAndResources().catch(e => toast(e.message, "err")));
$("btnRadarReload").addEventListener("click", () => loadRadarAndResources().catch(e => toast(e.message, "err")));
$("btnRadarScan").addEventListener("click", async () => {
  const p = encodeURIComponent(state.project);
  const queries = ($("radarCustomQueries").value || "").split(",").map(s => s.trim()).filter(Boolean);
  const maxStars = Number($("radarMaxStars").value || 5000);
  $("radarScanSummary").textContent = "Scan Tech Radar en cours…";
  try {
    const rep = await api(`/v1/projects/${p}/radar/scan`, { method: "POST", body: JSON.stringify({ queries, max_stars: maxStars }) });
    $("radarScanSummary").textContent = `Scan terminé : ${plural(rep.findings_created, "nouvelle fiche", "nouvelles fiches")}, ${plural(rep.resources_checked, "ressource vérifiée", "ressources vérifiées")}.`;
    toast(`${plural(rep.findings_created, "nouvelle fiche", "nouvelles fiches")} Radar`, "ok");
    await loadRadarAndResources();
  } catch (e) { $("radarScanSummary").textContent = `Erreur : ${e.message}`; toast(e.message, "err"); }
});

$("wizTabs").addEventListener("click", e => { const tab = e.target.closest(".tab"); if (tab) setWizStep(tab.dataset.wstep); });
$("btnWizImportFiles")?.addEventListener("click", () => $("wizYamlFilesInput")?.click());
$("btnWizImportDir")?.addEventListener("click", () => $("wizYamlDirInput")?.click());
$("wizYamlFilesInput")?.addEventListener("change", e => { readYamlFileList(e.target.files); e.target.value = ""; });
$("wizYamlDirInput")?.addEventListener("change", e => { readYamlFileList(e.target.files); e.target.value = ""; });
$("btnWizTogglePaste")?.addEventListener("click", () => {
  const box = $("wizYamlPasteBox");
  if (box) box.style.display = box.style.display === "none" ? "flex" : "none";
});
$("btnWizCancelPaste")?.addEventListener("click", () => {
  if ($("wizYamlPasteBox")) $("wizYamlPasteBox").style.display = "none";
});
$("btnWizApplyPaste")?.addEventListener("click", () => {
  const fname = $("wizYamlTargetFile")?.value || "rules.yaml";
  const text = $("wizYamlPasteText")?.value || "";
  if (!text.trim()) { toast("Collez un contenu YAML avant de valider", "err"); return; }
  importWizardYamlMap({ [fname]: text }).then(() => {
    if ($("wizYamlPasteBox") && state.wizRawYamlFiles?.[fname]) {
      $("wizYamlPasteBox").style.display = "none";
    }
  });
});
const wizDrop = $("wizYamlDropzone");
if (wizDrop) {
  wizDrop.addEventListener("dragover", e => { e.preventDefault(); wizDrop.style.borderColor = "var(--accent)"; });
  wizDrop.addEventListener("dragleave", () => { wizDrop.style.borderColor = ""; });
  wizDrop.addEventListener("drop", async e => {
    e.preventDefault();
    wizDrop.style.borderColor = "";
    if (e.dataTransfer?.files?.length) {
      await readYamlFileList(e.dataTransfer.files);
    }
  });
}
$("btnWizPrev").addEventListener("click", () => setWizStep(state.wizStep - 1));
$("btnWizNext").addEventListener("click", () => setWizStep(state.wizStep + 1));
$("btnWizNew").addEventListener("click", resetProjectWizard);
$("btnWizBootstrapPanel").addEventListener("click", () => {
  loadQuickBootstrap(state.project).then(() => $("wizQuickBootstrap").scrollIntoView({ behavior: "smooth" })).catch(e => toast(e.message, "err"));
});
$("btnWizCopyAgents").addEventListener("click", () => copyText($("wizBootAgentsPre").textContent, "AGENTS.md copié"));
$("btnWizCopyClaude").addEventListener("click", () => copyText(state.bootstrapKit?.claude_md || $("wizBootAgentsPre").textContent, "CLAUDE.md copié"));
$("btnWizCopyMcp").addEventListener("click", () => copyText($("wizBootMcpPre").textContent, "Snippet MCP copié"));
$("wizBootTabs")?.addEventListener("click", e => {
  const tab = e.target.closest(".tab");
  if (tab?.dataset.bkit) setWizBootTab(tab.dataset.bkit);
});
$("btnWizCopyOnboarding")?.addEventListener("click", () => copyText(state.bootstrapKit?.onboarding_prompt || "", "Pré-prompt Bootstrap copié"));
$("btnWizCopySyncSh")?.addEventListener("click", () => copyText(state.bootstrapKit?.sync_script_bash || "", "Script Bash copié"));
$("btnWizDownloadSyncSh")?.addEventListener("click", () => {
  const pid = state.bootstrapKit?.project_id || state.project || "projet";
  downloadTextFile(`bootstrap-${pid}.sh`, state.bootstrapKit?.sync_script_bash || "");
});
$("btnWizCopySyncPs1")?.addEventListener("click", () => copyText(state.bootstrapKit?.sync_script_ps1 || "", "Script PowerShell copié"));
$("btnWizDownloadSyncPs1")?.addEventListener("click", () => {
  const pid = state.bootstrapKit?.project_id || state.project || "projet";
  downloadTextFile(`bootstrap-${pid}.ps1`, state.bootstrapKit?.sync_script_ps1 || "");
});
$("btnWizCopyRemoteCompose")?.addEventListener("click", () => copyText(state.bootstrapKit?.remote_sync_compose || "", "Extrait Compose git-sync copié"));
$("btnWizCopyPreflight")?.addEventListener("click", () => copyText(state.bootstrapKit?.preflight_check_prompt || "", "Prompt Check Total copié"));
$("btnWizDiscoverEmb").addEventListener("click", () => discoverWizardModels("wizEmb"));
$("btnWizDiscoverAdv").addEventListener("click", () => discoverWizardModels("wizAdv"));
$("wizEmbModelSelect").addEventListener("change", () => { if ($("wizEmbModelSelect").value) $("wizEmbModel").value = $("wizEmbModelSelect").value; });
$("wizAdvModelSelect").addEventListener("change", () => { if ($("wizAdvModelSelect").value) $("wizAdvModel").value = $("wizAdvModelSelect").value; });

$("btnWizAddRule").addEventListener("click", () => {
  const id = $("wizNewRuleId").value.trim(), title = $("wizNewRuleTitle").value.trim(), instr = $("wizNewRuleInstr").value.trim();
  if (!id || !instr) { toast("ID et consigne requis", "err"); return; }
  state.wizRules.push({ id, title: title || id, level: $("wizNewRuleLevel").value || "must", scope: { stages: ["plan", "execution", "verification"], domains: ["*"], profiles: ["leger", "standard", "critique"] }, instruction: instr });
  $("wizNewRuleId").value = ""; $("wizNewRuleTitle").value = ""; $("wizNewRuleInstr").value = "";
  renderWizLists();
});

$("btnWizAddRepo").addEventListener("click", () => {
  const id = $("wizRepoId").value.trim(), clone_url = $("wizRepoUrl").value.trim(), repo = $("wizRepoSlug").value.trim();
  if (!id || !clone_url || !repo) { toast("repo_id, org/depot et URL requis", "err"); return; }
  state.wizRepos.push({
    id, source: { provider: $("wizRepoProvider").value || "github", clone_url, repo, token_env: $("wizRepoTokenEnv").value.trim() || null },
    mirrors: [], codegraph: { enabled: $("wizRepoCg").checked, branch: $("wizRepoBranch").value.trim() || null }
  });
  $("wizRepoId").value = ""; $("wizRepoUrl").value = ""; $("wizRepoSlug").value = ""; $("wizRepoTokenEnv").value = ""; $("wizRepoBranch").value = "";
  renderWizLists();
});

function syncWizVaultModeUi() {
  const mode = $("wizVaultMode")?.value || "local";
  if ($("wizVaultLocalRow")) $("wizVaultLocalRow").style.display = mode === "local" ? "flex" : "none";
  if ($("wizVaultGitRow")) $("wizVaultGitRow").style.display = mode === "git" ? "grid" : "none";
}
$("wizVaultMode")?.addEventListener("change", syncWizVaultModeUi);
syncWizVaultModeUi();

$("btnWizAddVault").addEventListener("click", () => {
  const id = $("wizVaultId").value.trim(), path = $("wizVaultPath").value.trim();
  if (!id || !path) { toast("ID et chemin du vault requis", "err"); return; }
  state.wizVaults.push({ id, name: $("wizVaultName").value.trim() || id, path, role: $("wizVaultRole").value.trim() || "docs" });
  $("wizVaultId").value = ""; $("wizVaultName").value = ""; $("wizVaultPath").value = "";
  renderWizLists();
});

$("btnWizAddVaultGit")?.addEventListener("click", () => {
  const id = $("wizVaultId").value.trim();
  const git_url = ($("wizVaultGitUrl")?.value || "").trim();
  if (!id || !git_url) { toast("ID et URL Git du vault requis", "err"); return; }
  const entry = {
    id,
    name: $("wizVaultName").value.trim() || id,
    role: $("wizVaultRole").value.trim() || "docs",
    git_url
  };
  const branch = ($("wizVaultBranch")?.value || "").trim();
  const token_env = ($("wizVaultTokenEnv")?.value || "").trim();
  const subdir = ($("wizVaultSubdir")?.value || "").trim();
  if (branch) entry.branch = branch;
  if (token_env) entry.token_env = token_env;
  if (subdir) entry.subdir = subdir;
  state.wizVaults.push(entry);
  $("wizVaultId").value = ""; $("wizVaultName").value = "";
  if ($("wizVaultGitUrl")) $("wizVaultGitUrl").value = "";
  if ($("wizVaultBranch")) $("wizVaultBranch").value = "";
  if ($("wizVaultTokenEnv")) $("wizVaultTokenEnv").value = "";
  if ($("wizVaultSubdir")) $("wizVaultSubdir").value = "";
  renderWizLists();
});

$("btnWizAddRes").addEventListener("click", () => {
  const id = $("wizResId").value.trim(), name = $("wizResName").value.trim(), url = $("wizResUrl").value.trim();
  if (!id || !name || !url) { toast("ID, nom et URL requis", "err"); return; }
  state.wizResources.push({
    id, name, url, provider: url.includes("gitlab") ? "gitlab" : "github",
    category: $("wizResCategory").value.trim() || "socle", status: $("wizResStatus").value || "evaluation",
    tags: ($("wizResTags").value || "").split(",").map(s => s.trim()).filter(Boolean),
    why: $("wizResWhy").value.trim(), notes: "",
    watch_queries: ($("wizResWatch").value || "").split(",").map(s => s.trim()).filter(Boolean)
  });
  $("wizResId").value = ""; $("wizResName").value = ""; $("wizResUrl").value = ""; $("wizResTags").value = ""; $("wizResWhy").value = ""; $("wizResWatch").value = "";
  renderWizLists();
});

// Garde-fou UX (v1.11.1) : intègre automatiquement les saisies en cours d'un onglet (règle, dépôt,
// vault, ressource) si l'utilisateur a cliqué sur Vérifier / Enregistrer sans cliquer « + Ajouter ».
function flushPendingWizardDraftInputs() {
  const added = [];
  if ($("wizNewRuleId")?.value?.trim() && $("wizNewRuleInstr")?.value?.trim()) {
    $("btnWizAddRule")?.click();
    added.push("règle");
  }
  if ($("wizRepoId")?.value?.trim() && $("wizRepoUrl")?.value?.trim() && $("wizRepoSlug")?.value?.trim()) {
    $("btnWizAddRepo")?.click();
    added.push("dépôt");
  }
  if ($("wizVaultId")?.value?.trim()) {
    const vmode = $("wizVaultMode")?.value || "local";
    if (vmode === "git" && $("wizVaultGitUrl")?.value?.trim()) {
      $("btnWizAddVaultGit")?.click();
      added.push("vault Git");
    } else if (vmode === "local" && $("wizVaultPath")?.value?.trim()) {
      $("btnWizAddVault")?.click();
      added.push("vault");
    }
  }
  if ($("wizResId")?.value?.trim() && $("wizResName")?.value?.trim() && $("wizResUrl")?.value?.trim()) {
    $("btnWizAddRes")?.click();
    added.push("ressource");
  }
  if (added.length) {
    toast(`Élément(s) saisi(s) intégré(s) automatiquement : ${added.join(", ")}`, "info");
  }
}

$("btnWizValidate").addEventListener("click", async () => {
  flushPendingWizardDraftInputs();
  try {
    const rep = await api("/v1/admin/projects/validate", { method: "POST", body: JSON.stringify(collectWizardDraft()) });
    $("wizValidationBox").innerHTML = `
      <div class="item-card ${rep.valid ? "" : "danger"}">
        <div class="between"><strong>${rep.valid ? "✓ Configuration valide" : "Erreurs détectées"}</strong>
          <span class="badge ${rep.valid ? "ok" : "danger"}">${rep.valid ? "VALIDE" : plural((rep.errors || []).length, "erreur", "erreurs")}</span></div>
        ${(rep.errors || []).map(err => `<div class="meta" style="color:var(--danger)">• ${esc(err)}</div>`).join("")}
        ${(rep.warnings || []).map(w => `<div class="meta" style="color:var(--warn)">• ${esc(w)}</div>`).join("")}
      </div>`;
  } catch (e) { toast(e.message, "err"); }
});

$("btnWizSave").addEventListener("click", async () => {
  flushPendingWizardDraftInputs();
  const draft = collectWizardDraft();
  if (!draft.project_id || !draft.name) { toast("Renseignez l'identifiant et le nom (étape 1)", "err"); setWizStep(1); return; }
  try {
    const endpoint = state.wizEditMode ? `/v1/admin/projects/${encodeURIComponent(draft.project_id)}` : "/v1/admin/projects";
    const res = await api(endpoint, { method: state.wizEditMode ? "PUT" : "POST", body: JSON.stringify(draft) });
    toast(`Projet « ${draft.name || res.project_id} » enregistré et activé`, "ok");
    await loadProjects(res.project_id);
    state.project = res.project_id;
    persistLastProject(state.project);
    $("projectSelect").value = res.project_id;
    comboboxes.get("projectSelect")?.syncFromSelect();
    connectLiveEvents();
    await refreshAll();
    await loadQuickBootstrap(res.project_id);
    state.wizEditMode = true;
    $("wizProjectId").disabled = true;
    $("wizValidationBox").innerHTML = `<div class="item-card"><span class="badge ok">Enregistré (${esc((res.sha256 || "").slice(0, 10))})</span></div>`;
  } catch (e) { toast(e.message, "err"); }
});

resetProjectWizard();

/* Delegated clicks */
document.addEventListener("click", async e => {
  const gotoBtn = e.target.closest("[data-goto]");
  if (gotoBtn) { setView(gotoBtn.dataset.goto); return; }

  const openTask = e.target.closest("[data-open-task]");
  if (openTask) { setView("tasks"); inspectTask(openTask.dataset.openTask, false, true).catch(err => toast(err.message, "err")); return; }

  const selTask = e.target.closest("[data-select-task]");
  if (selTask) { inspectTask(selTask.dataset.selectTask, false, true).catch(err => toast(err.message, "err")); return; }

  const resWait = e.target.closest("[data-resolve-wait]");
  if (resWait) {
    const wid = resWait.dataset.resolveWait;
    const card = resWait.closest(".item-card");
    const note = card?.querySelector("[data-wait-note]")?.value?.trim() || "Validé depuis l'interface Trimtab";
    const gate = card?.querySelector("[data-wait-gate]")?.value?.trim() || null;
    try {
      await api(`/v1/projects/${encodeURIComponent(state.project)}/waits/${encodeURIComponent(wid)}/resolve`, {
        method: "POST", body: JSON.stringify({ resolution_note: note, satisfies_gate_id: gate })
      });
      toast(`Validation ${wid} enregistrée`, "ok");
      await refreshAll();
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const rejWait = e.target.closest("[data-reject-wait]");
  if (rejWait) {
    const wid = rejWait.dataset.rejectWait;
    const card = rejWait.closest(".item-card");
    const reason = card?.querySelector("[data-wait-note]")?.value?.trim() || "Refusé depuis l'interface Trimtab";
    try {
      await api(`/v1/projects/${encodeURIComponent(state.project)}/waits/${encodeURIComponent(wid)}/reject`, {
        method: "POST", body: JSON.stringify({ reason })
      });
      toast(`Attente ${wid} refusée`, "warn");
      await refreshAll();
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const execApprove = e.target.closest("[data-exec-approve]");
  if (execApprove) {
    const runId = execApprove.dataset.execApprove;
    const card = execApprove.closest(".exec-card");
    const note = card?.querySelector("[data-exec-note]")?.value?.trim() || null;
    execApprove.disabled = true;
    try {
      const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/exec/${encodeURIComponent(runId)}/approve`, {
        method: "POST", body: JSON.stringify({ note })
      });
      toast(`Exécution ${runId} terminée (statut : ${res.status}, exit=${res.exit_code ?? "?"})`, res.status === "succeeded" ? "ok" : "warn");
      await refreshAll();
    } catch (err) {
      execApprove.disabled = false;
      toast(err.message, "err");
    }
    return;
  }

  const execReject = e.target.closest("[data-exec-reject]");
  if (execReject) {
    const runId = execReject.dataset.execReject;
    const card = execReject.closest(".exec-card");
    const reason = card?.querySelector("[data-exec-note]")?.value?.trim() || "Refusé depuis l'interface Trimtab";
    execReject.disabled = true;
    try {
      await api(`/v1/projects/${encodeURIComponent(state.project)}/exec/${encodeURIComponent(runId)}/reject`, {
        method: "POST", body: JSON.stringify({ reason })
      });
      toast(`Exécution ${runId} refusée`, "ok");
      await refreshAll();
    } catch (err) {
      execReject.disabled = false;
      toast(err.message, "err");
    }
    return;
  }

  const promInbox = e.target.closest("[data-promote-inbox]");
  if (promInbox) {
    const iid = promInbox.dataset.promoteInbox;
    const prof = document.querySelector(`[data-inbox-prof="${CSS.escape(iid)}"]`)?.value || "standard";
    try {
      const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/inbox/${encodeURIComponent(iid)}/promote`, {
        method: "POST", body: JSON.stringify({ profile: prof, domains: [] })
      });
      toast(`Promu en tâche ${res.task.id}`, "ok");
      await refreshAll();
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const disInbox = e.target.closest("[data-dismiss-inbox]");
  if (disInbox) {
    try {
      await api(`/v1/projects/${encodeURIComponent(state.project)}/inbox/${encodeURIComponent(disInbox.dataset.dismissInbox)}/dismiss`, { method: "POST" });
      toast("Élément écarté", "ok");
      await refreshAll();
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const symCard = e.target.closest("[data-sym-idx]");
  if (symCard) {
    const sym = state.graphSymbols[Number(symCard.dataset.symIdx)];
    if (sym) inspectSymbol(sym).catch(err => toast(err.message, "err"));
    return;
  }

  const advBtn = e.target.closest("[data-advisor]");
  if (advBtn) { runAdvisor(advBtn.dataset.advisor); return; }

  const readVault = e.target.closest("[data-read-vault]");
  if (readVault) { openVaultNoteModal(readVault.dataset.readVault, readVault.dataset.readPath).catch(err => toast(err.message, "err")); return; }

  const rPromRes = e.target.closest("[data-radar-promote-res]");
  if (rPromRes) {
    try {
      const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/radar/findings/${encodeURIComponent(rPromRes.dataset.radarPromoteRes)}/promote-resource`, { method: "POST", body: "{}" });
      if (res.persisted_to_pack) toast(`Ressource « ${res.resource.id} » ajoutée`, "ok");
      else {
        openModal("Snippet YAML resources.yaml", `<pre>${esc(res.yaml_snippet)}</pre><button class="primary sm pill" id="btnCopyYamlSnippet">Copier le YAML</button>`);
        $("btnCopyYamlSnippet")?.addEventListener("click", () => copyText(res.yaml_snippet, "YAML copié"));
      }
      await loadRadarAndResources();
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const rPromTask = e.target.closest("[data-radar-promote-task]");
  if (rPromTask) {
    try {
      const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/radar/findings/${encodeURIComponent(rPromTask.dataset.radarPromoteTask)}/promote-task`, { method: "POST", body: JSON.stringify({ profile: "leger" }) });
      toast(`Tâche ${res.task.id} créée`, "ok");
      await refreshAll(); await loadRadarAndResources();
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const rExpMd = e.target.closest("[data-radar-export-md]");
  if (rExpMd) {
    try {
      const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/radar/findings/${encodeURIComponent(rExpMd.dataset.radarExportMd)}/export-markdown`, { method: "POST", body: "{}" });
      if (res.written_to_vault) toast(`Exporté dans ${res.relative_path}`, "ok");
      else {
        openModal(res.relative_path, `<pre style="max-height:55vh">${esc(res.markdown)}</pre><button class="primary sm pill" id="btnCopyRadarMd">Copier Markdown</button>`);
        $("btnCopyRadarMd")?.addEventListener("click", () => copyText(res.markdown, "Markdown copié"));
      }
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const rDis = e.target.closest("[data-radar-dismiss]");
  if (rDis) {
    try {
      await api(`/v1/projects/${encodeURIComponent(state.project)}/radar/findings/${encodeURIComponent(rDis.dataset.radarDismiss)}/dismiss`, { method: "POST" });
      toast("Fiche ignorée", "ok");
      await loadRadarAndResources();
    } catch (err) { toast(err.message, "err"); }
    return;
  }

  const wEdit = e.target.closest("[data-wiz-edit]");
  if (wEdit) { loadProjectIntoWizard(wEdit.dataset.wizEdit, false).catch(err => toast(err.message, "err")); return; }
  const wOverlay = e.target.closest("[data-wiz-overlay]");
  if (wOverlay) {
    const pid = wOverlay.dataset.wizOverlay;
    api(`/v1/admin/projects/${encodeURIComponent(pid)}/pack/promote-overlay`, { method: "POST" })
      .then(() => { toast(`Overlay éditable activé pour « ${projectDisplayName(pid)} »`, "ok"); return refreshAll().then(() => loadProjectIntoWizard(pid, false)); })
      .catch(err => toast(err.message, "err"));
    return;
  }
  const wResetOverlay = e.target.closest("[data-wiz-reset-overlay]");
  if (wResetOverlay) {
    const pid = wResetOverlay.dataset.wizResetOverlay;
    api(`/v1/admin/projects/${encodeURIComponent(pid)}/pack/overlay`, { method: "DELETE" })
      .then(() => { toast(`Pack « ${projectDisplayName(pid)} » revenu au montage lecture seule`, "ok"); return refreshAll(); })
      .catch(err => toast(err.message, "err"));
    return;
  }
  const wSetDef = e.target.closest("[data-set-default-project]");
  if (wSetDef) {
    const pid = wSetDef.dataset.setDefaultProject;
    api("/v1/admin/preferences", { method: "PUT", body: JSON.stringify({ default_project_id: pid }) })
      .then(() => {
        toast(`Projet par défaut défini sur « ${projectDisplayName(pid)} »`, "ok");
        return loadProjects(state.project).then(() => renderProjectsManager());
      })
      .catch(err => toast(err.message, "err"));
    return;
  }
  const wClearDef = e.target.closest("[data-clear-default-project]");
  if (wClearDef) {
    api("/v1/admin/preferences", { method: "PUT", body: JSON.stringify({ default_project_id: null }) })
      .then(() => {
        toast("Projet par défaut réinitialisé", "ok");
        return loadProjects(state.project).then(() => renderProjectsManager());
      })
      .catch(err => toast(err.message, "err"));
    return;
  }
  const wClone = e.target.closest("[data-wiz-clone]");
  if (wClone) { loadProjectIntoWizard(wClone.dataset.wizClone, true).catch(err => toast(err.message, "err")); return; }
  const wBoot = e.target.closest("[data-wiz-boot]");
  if (wBoot) { loadQuickBootstrap(wBoot.dataset.wizBoot).then(() => $("wizQuickBootstrap").scrollIntoView({ behavior: "smooth" })).catch(err => toast(err.message, "err")); return; }

  const delRule = e.target.closest("[data-wiz-del-rule]");
  if (delRule) { state.wizRules.splice(Number(delRule.dataset.wizDelRule), 1); renderWizLists(); return; }
  const delRepo = e.target.closest("[data-wiz-del-repo]");
  if (delRepo) { state.wizRepos.splice(Number(delRepo.dataset.wizDelRepo), 1); renderWizLists(); return; }
  const delVault = e.target.closest("[data-wiz-del-vault]");
  if (delVault) { state.wizVaults.splice(Number(delVault.dataset.wizDelVault), 1); renderWizLists(); return; }
  const delRes = e.target.closest("[data-wiz-del-res]");
  if (delRes) { state.wizResources.splice(Number(delRes.dataset.wizDelRes), 1); renderWizLists(); return; }

  const pickModel = e.target.closest("[data-pick-model-target]");
  if (pickModel) {
    const inp = $(pickModel.dataset.pickModelTarget);
    if (inp) inp.value = pickModel.dataset.pickModelId;
    toast(`Modèle sélectionné : ${pickModel.dataset.pickModelId}`, "ok");
    return;
  }

  const syncRole = e.target.closest("[data-sync-inference-role]");
  if (syncRole) {
    const role = syncRole.dataset.syncInferenceRole;
    try {
      toast(`Synchronisation VRAM (${role})…`, "info");
      const res = await api(`/v1/admin/projects/${encodeURIComponent(state.project)}/inference/sync`, { method: "POST", body: JSON.stringify({ role }) });
      toast(`Modèle « ${res.report.model} » prêt`, "ok");
    } catch (err) { toast(err.message, "err"); }
  }
});

/* Keyboard shortcuts (Cmd+K / Ctrl+K Spotlight, R, /) */
document.addEventListener("keydown", e => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if ($("spotlightBackdrop")?.open) closeSpotlight();
    else openSpotlight();
    return;
  }
  if (e.key === "Escape" && $("sidebar")?.classList.contains("open")) {
    closeSidebar();
    return;
  }
  if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)) return;
  if ($("modalBackdrop")?.open || $("spotlightBackdrop")?.open || $("taskInspectorPanel")?.open) return;
  if (state.oidcEnabled && !state.oidcToken) return;
  if (e.key === "r" || e.key === "R") refreshAll().then(() => toast("Actualisé", "ok"));
  if (e.key === "/") { e.preventDefault(); setView("graph"); setGraphSubTab("network"); $("gxLiveSearch")?.focus(); }
});

/* Bootstrap */
async function init() {
  const savedTheme = localStorage.getItem("trimtab-theme");
  if (savedTheme) document.documentElement.dataset.theme = savedTheme;
  syncThemeIcon();
  syncProfileBadge();

  try {
    const [h, authCfg] = await Promise.all([
      fetch("/healthz").then(r => r.json()),
      fetch("/auth/config").then(r => r.ok ? r.json() : null).catch(() => null)
    ]);
    $("versionTag").textContent = `v${h.version} • SQLite WAL`;
    state.oidcEnabled = Boolean(h.oidc_enabled);
    state.authConfig = authCfg || { oidc_enabled: state.oidcEnabled };
    $("healthDot").className = h.status === "ok" ? "dot" : "dot off";
    $("healthText").textContent = h.status === "ok" ? `Opérationnel • ${plural(h.projects_count, "projet", "projets")}` : "Dégradé";
  } catch {
    $("healthDot").className = "dot off";
    $("healthText").textContent = "Hors ligne";
  }

  if (state.oidcEnabled) {
    const handled = await handleOidcCallbackIfPresent();
    if (!handled) {
      state.oidcToken = sessionStorage.getItem(OIDC_KEYS.token) || "";
      state.oidcIdToken = sessionStorage.getItem(OIDC_KEYS.idToken) || "";
      updateOidcUiState();
    }
    if (!state.oidcToken) return;
  } else {
    updateOidcUiState();
  }

  $("execStatusFilter")?.addEventListener("change", () => renderExecView());
  $("btnExecRefresh")?.addEventListener("click", () => refreshAll().then(() => toast("Exécutions actualisées", "ok")));
  setInterval(updateExecCountdowns, 1000);

  await bootstrapAuthenticatedApp();
}

async function bootstrapAuthenticatedApp() {
  try {
    await loadProjects();
    await loadLicensedModules();
    await refreshAll();
    updateOidcUiState();
    connectLiveEvents();
    window.trimtab.ready = true;
    window.dispatchEvent(new CustomEvent("trimtab:ready"));
  } catch (err) {
    if (!(err instanceof OidcUnauthorizedError)) toast(`Erreur initialisation : ${err.message}`, "err");
  }
}

/* ---------------- Réindexation (V1.9.0) ----------------
   Pastille d'avancement de l'en-tête, détail par dépôt (Graphe & Vecteurs) et administration
   (Projets & Setup). Mises à jour en direct par les événements SSE `codegraph_reindex_progress`
   (aucun sondage) ; un rechargement complet n'a lieu qu'au début et à la fin d'un job. */
const REINDEX_PHASE_LABEL = {
  pending: "en attente", clone: "clone", parse: "analyse AST", embeddings: "embeddings",
  switch: "bascule Qdrant", done: "terminé", failed: "en échec", cancelled: "annulé"
};
const REINDEX_STATUS_LABEL = {
  queued: "en file", running: "en cours", paused: "en pause", succeeded: "réussi",
  partial: "partiel", failed: "en échec", cancelled: "annulé", interrupted: "interrompu"
};
const REINDEX_TRIGGER_LABEL = { human: "humain", agent: "agent", schedule: "planification", model_change: "changement de modèle" };
const reindexState = { active: null, history: [], settings: null, canAdmin: false, project: null };

function fmtDurationMs(ms) {
  const s = Math.max(0, Math.round(Number(ms || 0) / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60), r = s % 60;
  if (m < 60) return `${m} min ${String(r).padStart(2, "0")} s`;
  return `${Math.floor(m / 60)} h ${String(m % 60).padStart(2, "0")}`;
}

function pct(ratio) { return `${Math.round(Math.min(1, Math.max(0, Number(ratio || 0))) * 100)} %`; }

function reindexStatusBadgeClass(status) {
  return { running: "accent", queued: "", paused: "warn", succeeded: "ok", partial: "warn", failed: "err", cancelled: "", interrupted: "warn" }[status] || "";
}

function reindexIsActive(job) { return job && ["queued", "running", "paused"].includes(job.status); }

function renderReindexPill() {
  const job = reindexState.active;
  const pill = $("reindexPill");
  if (!pill) return;
  if (!reindexIsActive(job)) { pill.hidden = true; return; }
  pill.hidden = false;
  pill.classList.toggle("paused", job.status === "paused");
  const done = (job.repos || []).filter(r => ["done", "failed", "cancelled"].includes(r.phase)).length;
  const eta = job.eta_seconds != null ? ` · ${fmtDurationMs(job.eta_seconds * 1000)} restantes` : "";
  $("reindexPillLabel").textContent = job.status === "paused"
    ? "Réindexation en pause"
    : `Réindexation ${done}/${(job.repos || []).length}${eta}`;
  $("reindexPillPct").textContent = pct(job.progress_ratio);
  $("reindexPillBar").style.width = pct(job.progress_ratio).replace(" ", "");
  pill.setAttribute("aria-label", `Réindexation ${REINDEX_STATUS_LABEL[job.status] || job.status}, ${pct(job.progress_ratio)}`);
}

function renderReindexRepos() {
  const job = reindexState.active || reindexState.history[0] || null;
  const panel = $("reindexPanel");
  if (!panel) return;
  const badge = $("reindexStatusBadge");
  if (!job) {
    badge.className = "badge";
    badge.textContent = "aucun job";
    $("reindexSummary").textContent = "";
    $("reindexRepos").innerHTML = "";
    panel.classList.add("idle");
  } else {
    panel.classList.toggle("idle", !reindexIsActive(job));
    badge.className = `badge ${reindexStatusBadgeClass(job.status)}`;
    badge.textContent = REINDEX_STATUS_LABEL[job.status] || job.status;
    const parts = [
      `${plural(job.files_done || 0, "fichier", "fichiers")} sur ${fmtNum(job.files_total || 0)}`,
      job.duration_ms != null ? `durée ${fmtDurationMs(job.duration_ms)}` : "",
      job.eta_seconds != null ? `reste ≈ ${fmtDurationMs(job.eta_seconds * 1000)}` : "",
      `déclencheur : ${REINDEX_TRIGGER_LABEL[job.trigger] || job.trigger}`,
      (job.errors || []).length ? plural(job.errors.length, "erreur", "erreurs") : ""
    ].filter(Boolean);
    $("reindexSummary").textContent = parts.join(" · ");
    $("reindexRepos").innerHTML = (job.repos || []).map(r => {
      const counter = r.phase === "embeddings"
        ? `${fmtNum(r.symbols_done)} / ${fmtNum(r.symbols_total)} symboles`
        : `${fmtNum(r.files_done)} / ${fmtNum(r.files_total)} fichiers`;
      return `<div class="reindex-repo${r.phase === "failed" ? " failed" : ""}">
        <div class="between"><strong title="${esc(r.repo_id)}">${esc(r.repo_id)}</strong>
          <span class="badge reindex-phase ${r.phase === "done" ? "ok" : r.phase === "failed" ? "err" : ""}">${esc(REINDEX_PHASE_LABEL[r.phase] || r.phase)}</span></div>
        <span class="reindex-meter" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round((r.ratio || 0) * 100)}" aria-label="Avancement ${esc(r.repo_id)}"><span style="width:${Math.round((r.ratio || 0) * 100)}%"></span></span>
        <div class="meta">${counter}${r.duration_ms != null ? ` · ${fmtDurationMs(r.duration_ms)}` : ""}</div>
        ${r.error ? `<div class="err">${esc(r.error)}</div>` : ""}
      </div>`;
    }).join("");
  }
  const hist = reindexState.history;
  $("reindexHistory").className = hist.length ? "" : "empty";
  $("reindexHistory").innerHTML = hist.length ? `<table>
      <thead><tr><th>Début</th><th>Fin</th><th>Résultat</th><th>Déclencheur</th><th>Dépôts</th><th>Durée</th></tr></thead>
      <tbody>${hist.map(j => `<tr>
        <td title="${esc(j.started_at || j.created_at)}">${esc(fmtDateTime(j.started_at || j.created_at))}</td>
        <td title="${esc(j.finished_at || "")}">${j.finished_at ? esc(fmtDateTime(j.finished_at)) : "—"}</td>
        <td><span class="badge ${reindexStatusBadgeClass(j.status)}">${esc(REINDEX_STATUS_LABEL[j.status] || j.status)}</span>${(j.errors || []).length ? ` <span class="meta" title="${esc(j.errors.join("\n"))}">${plural(j.errors.length, "erreur", "erreurs")}</span>` : ""}</td>
        <td>${esc(REINDEX_TRIGGER_LABEL[j.trigger] || j.trigger)} <span class="meta" title="${esc(j.actor)}">${esc(formatActorLabel(j.actor))}</span></td>
        <td>${(j.repo_ids || []).length}</td>
        <td>${j.duration_ms != null ? fmtDurationMs(j.duration_ms) : "—"}</td>
      </tr>`).join("")}</tbody></table>` : "Aucun job enregistré.";
}

function renderReindexControls() {
  const job = reindexState.active;
  const can = reindexState.canAdmin;
  const active = reindexIsActive(job);
  const set = (id, enabled) => { const el = $(id); if (el) el.disabled = !enabled; };
  set("raBtnStart", can && !active);
  set("raBtnStartRepo", can && !active);
  set("raRepoSelect", can && !active);
  set("raBtnPause", can && active && job.status !== "paused");
  set("raBtnResume", can && active && job.status === "paused");
  set("raBtnCancel", can && active);
  set("raBtnSave", can);
  set("raBtnTestEmbed", can);
  for (const id of ["raSchedEnabled", "raSchedStart", "raSchedEnd", "raSchedTz", "raReembed", "raCpu", "raParallel", "raBatch", "raEmbedBatch", "raRate", "raTimeout", "raInclude", "raExclude", "raBranches", "raIgnore"]) set(id, can);
  const st = $("raJobState");
  if (st) st.textContent = active ? `Job ${job.job_id} : ${REINDEX_STATUS_LABEL[job.status]} (${pct(job.progress_ratio)})` : "Aucun job actif.";
  const rb = $("raRoleBadge");
  if (rb) { rb.textContent = can ? "administrateur" : "lecture seule"; rb.className = `badge ${can ? "accent" : ""}`; }
}

function renderReindexAll() {
  renderReindexPill();
  renderReindexRepos();
  renderReindexControls();
}

/** Événement SSE d'avancement : mise à jour locale, sans requête. */
function reindexOnEvent(payload) {
  const job = payload?.data;
  if (!job || job.project_id !== state.project) return;
  if (reindexIsActive(job)) {
    reindexState.active = job;
  } else {
    reindexState.active = null;
    reindexState.history = [job, ...reindexState.history.filter(h => h.job_id !== job.job_id)].slice(0, 20);
    // Fin de job : le graphe et la carte vectorielle affichés se rechargent.
    if (state.view === "graph") {
      if (state.graphSubTab === "network") graphExplorer?.load(true);
      if (state.graphSubTab === "vectors") vectorMap?.load(true);
    }
  }
  renderReindexAll();
}

async function loadReindexJobs() {
  if (!state.project) return;
  try {
    const res = await api(`/v1/projects/${encodeURIComponent(state.project)}/graph/reindex/jobs?limit=20`);
    if (res.project_id !== state.project) return;
    reindexState.active = (res.active || [])[0] || null;
    reindexState.history = res.history || [];
    renderReindexAll();
  } catch (err) {
    if (!(err instanceof OidcUnauthorizedError)) console.warn("réindexation :", err.message);
  }
}

const linesOf = id => ($(id)?.value || "").split("\n").map(s => s.trim()).filter(Boolean);

function fillReindexSettings(res) {
  const s = res.settings || {};
  const sch = s.schedule || {};
  const lim = s.limits || {};
  reindexState.settings = s;
  reindexState.canAdmin = Boolean(res.can_admin);
  $("raProj").textContent = projectDisplayName(res.project_id);
  $("raSchedEnabled").checked = Boolean(sch.enabled);
  $("raSchedStart").value = sch.window_start || "01:00";
  $("raSchedEnd").value = sch.window_end || "06:00";
  $("raSchedTz").value = sch.timezone || "UTC";
  $("raReembed").value = s.reembed_on_model_change || "next_window";
  $("raCpu").value = lim.cpu_cores ?? 0;
  $("raParallel").value = lim.parallel_repos ?? 1;
  $("raBatch").value = lim.batch_files ?? 64;
  $("raEmbedBatch").value = lim.embed_batch_size ?? 16;
  $("raRate").value = lim.embed_rate_per_minute ?? 0;
  $("raTimeout").value = lim.repo_timeout_secs ?? 3600;
  $("raInclude").value = (s.include_repos || []).join("\n");
  $("raExclude").value = (s.exclude_repos || []).join("\n");
  $("raBranches").value = Object.entries(s.branch_overrides || {}).map(([k, v]) => `${k}=${v}`).join("\n");
  $("raIgnore").value = (s.ignore_patterns || []).join("\n");
  $("raSavedMeta").textContent = res.updated_at ? `Modifié le ${fmtDateTime(res.updated_at)} par ${res.updated_by ? formatActorLabel(res.updated_by) : "?"}` : "Réglages par défaut.";
  const sel = $("raRepoSelect");
  sel.innerHTML = (res.repos || []).map(r => `<option value="${esc(r.repo_id)}">${esc(r.repo_id)}${r.codegraph_enabled ? "" : " (inactif)"}</option>`).join("");
}

function collectReindexSettings() {
  const num = (id, d) => { const n = Number($(id).value); return Number.isFinite(n) ? n : d; };
  const branches = {};
  for (const line of linesOf("raBranches")) {
    const i = line.indexOf("=");
    if (i > 0) branches[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return {
    schedule: {
      enabled: $("raSchedEnabled").checked,
      window_start: $("raSchedStart").value || "01:00",
      window_end: $("raSchedEnd").value || "06:00",
      timezone: $("raSchedTz").value.trim() || "UTC"
    },
    reembed_on_model_change: $("raReembed").value,
    limits: {
      cpu_cores: num("raCpu", 0), parallel_repos: num("raParallel", 1), batch_files: num("raBatch", 64),
      embed_batch_size: num("raEmbedBatch", 16), embed_rate_per_minute: num("raRate", 0), repo_timeout_secs: num("raTimeout", 3600)
    },
    include_repos: linesOf("raInclude"),
    exclude_repos: linesOf("raExclude"),
    branch_overrides: branches,
    ignore_patterns: linesOf("raIgnore")
  };
}

function renderInferenceProfiles(res) {
  const origin = res.origin || {};
  $("raProfiles").className = "ra-profiles";
  $("raProfiles").innerHTML = `
    <div class="meta" style="margin-bottom:6px">Lecture seule · source du pack : <strong>${esc(origin.pack_source || "?")}</strong>${origin.file ? ` · fichier <span class="mono">${esc(origin.file)}</span>` : ""}<br>${esc(origin.note || "")}</div>
    <table><thead><tr><th>Rôle</th><th>Protocole</th><th>Modèle</th><th>Point d'accès</th><th>Clé</th></tr></thead>
    <tbody>${(res.profiles || []).map(p => `<tr>
      <td>${esc(p.role)}</td>
      <td>${p.enabled ? esc(p.protocol) : `<span class="meta">off</span>`}</td>
      <td class="mono">${esc(p.model || "—")}${p.dimensions ? ` <span class="meta">${p.dimensions} dim.</span>` : ""}</td>
      <td class="mono">${esc(p.base_url || "—")}</td>
      <td class="mono">${esc(p.api_key_env || "—")}</td>
    </tr>`).join("")}</tbody></table>`;
}

async function loadReindexAdmin() {
  if (!state.project || !$("reindexAdminPanel")) return;
  const p = encodeURIComponent(state.project);
  try {
    const [settings, profiles] = await Promise.all([
      api(`/v1/admin/projects/${p}/reindex/settings`),
      api(`/v1/admin/projects/${p}/inference/profiles`)
    ]);
    if (settings.project_id !== state.project) return;
    fillReindexSettings(settings);
    renderInferenceProfiles(profiles);
    renderReindexControls();
  } catch (err) {
    if (err?.status === 403) {
      // Réglages et profils d'inférence sont réservés au groupe administrateur.
      reindexState.canAdmin = false;
      $("raProj").textContent = projectDisplayName(state.project);
      $("raProfiles").textContent = "Réservé au groupe administrateur.";
      renderReindexControls();
    } else if (!(err instanceof OidcUnauthorizedError)) {
      $("raProfiles").textContent = `Erreur : ${err.message}`;
    }
  }
}

async function reindexAdminAction(fn, okMsg) {
  try {
    await fn();
    if (okMsg) toast(okMsg, "ok");
    await loadReindexJobs();
  } catch (e) { toast(e.message, "err"); }
}

function initReindexUi() {
  $("reindexPill")?.addEventListener("click", () => {
    setView("graph");
    $("reindexPanel")?.scrollIntoView({ behavior: "smooth", block: "start" });
  });
  const p = () => encodeURIComponent(state.project);
  const jobId = () => reindexState.active?.job_id;
  $("raBtnStart")?.addEventListener("click", () => reindexAdminAction(
    () => api(`/v1/admin/projects/${p()}/reindex/jobs`, { method: "POST", body: JSON.stringify({}) }),
    "Réindexation lancée"));
  $("raBtnStartRepo")?.addEventListener("click", () => {
    const repo_id = $("raRepoSelect").value;
    if (!repo_id) return;
    reindexAdminAction(() => api(`/v1/admin/projects/${p()}/reindex/jobs`, { method: "POST", body: JSON.stringify({ repo_id }) }),
      `Réindexation de « ${repo_id} » lancée`);
  });
  for (const [id, action, msg] of [["raBtnPause", "pause", "Job en pause"], ["raBtnResume", "resume", "Job repris"], ["raBtnCancel", "cancel", "Annulation demandée"]]) {
    $(id)?.addEventListener("click", () => {
      const id2 = jobId();
      if (!id2) return;
      if (action === "cancel" && !confirm("Annuler la réindexation en cours ? Les fichiers déjà écrits sont conservés.")) return;
      reindexAdminAction(() => api(`/v1/admin/reindex/jobs/${encodeURIComponent(id2)}/${action}`, { method: "POST" }), msg);
    });
  }
  $("raBtnSave")?.addEventListener("click", async () => {
    try {
      const res = await api(`/v1/admin/projects/${p()}/reindex/settings`, { method: "PUT", body: JSON.stringify(collectReindexSettings()) });
      fillReindexSettings(res);
      renderReindexControls();
      toast("Réglages de réindexation enregistrés", "ok");
    } catch (e) { toast(e.message, "err"); }
  });
  $("raBtnTestEmbed")?.addEventListener("click", async () => {
    const out = $("raEmbedResult");
    out.textContent = "Essai en cours…";
    try {
      const r = await api(`/v1/admin/projects/${p()}/reindex/test-embeddings`, { method: "POST" });
      out.textContent = r.ok
        ? `OK · ${r.latency_ms} ms · ${r.dimensions} dimensions · ${r.model || ""}`
        : `Échec : ${r.error || "réponse vide"}${r.latency_ms != null ? ` (${r.latency_ms} ms)` : ""}`;
    } catch (e) { out.textContent = `Erreur : ${e.message}`; }
  });
}

initReindexUi();

// Points d'accroche V1.8.1 pour les modules d'expérience (onboarding, licence & confiance).
window.trimtab = { api, toast, setView, ready: false };

init();
