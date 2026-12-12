/* Trimtab V1.4 — Explorateur Graphe Multi-Dépôts Haute Performance (WebGL2/WebGPU + LOD + 6 Lentilles + Onde d'impact + Ponts, 0 CDN) */
import {
  KIND_COLORS,
  LANG_COLORS,
  LabelCollisionGrid,
  PinchTracker,
  clip,
  computeClusterWaypoints3d,
  computeLodLevel,
  computeSmoothHull,
  deterministicColor,
  escHtml,
  fitOrbitCamera,
  fmtNum,
  fmtScore,
  hashString,
  isLightTheme,
  parseColorToRgba,
  plural,
  resolveLensNodeStyle,
} from "/assets/math-viz.js";
import { UnifiedVizRenderer } from "/assets/render-engine.js";

const EMPTY_F32 = new Float32Array(0);

const STORAGE_KEY = "trimtab-graph-settings-v14";

const DEFAULT_SETTINGS = {
  mode: "2d",
  limitNodes: 1500,
  includeOrphans: true,
  lens: "repo", // repo | community | coupling | bridges | coverage | islands
  lod: "auto", // auto | macro | meso | micro
  showHulls: true,
  edgeBundling: true,
  labelsOnZoom: true,
  showArrows: true,
  nodeScale: 1.0,
  edgeWidth: 1.0,
  centerForce: 0.22,
  repulsion: 1.15,
  linkDistance: 68,
  // Tiroir de réglages ouvert d'office sur grand écran seulement : ailleurs il s'empile sous la scène.
  settingsOpen: typeof window === "undefined" || window.innerWidth > 1024,
};

const LENS_LABELS = {
  repo: "Dépôts",
  community: "Communautés Louvain",
  coupling: "Couplage (Fan-in × Fan-out / PageRank)",
  bridges: "Ponts inter-dépôts",
  coverage: "Couverture Docs & Tests",
  islands: "Îlots isolés",
};

function loadSettings() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return Object.assign({}, DEFAULT_SETTINGS);
    return Object.assign({}, DEFAULT_SETTINGS, JSON.parse(raw));
  } catch {
    return Object.assign({}, DEFAULT_SETTINGS);
  }
}

function saveSettings(s) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(s));
  } catch {
    /* stockage indisponible */
  }
}

export class ObsidianGraphExplorer {
  constructor(deps) {
    this.api = deps.api;
    this.toast = deps.toast;
    this.getProject = deps.getProject;
    this.onReindexed = deps.onReindexed || (() => {});
    this.onTeleportToVectors = deps.onTeleportToVectors || (() => {});
    this.onOpenNote = deps.onOpenNote || (() => {});

    this.settings = loadSettings();
    this.projectId = null;
    this.data = null;
    this.nodes = [];
    this.nodeById = new Map();
    this.nodeIndexById = new Map();
    this.edges = [];
    this.crossEdges = [];
    this.adj = new Map();
    this.incidentEdgesByNode = new Map();
    this.repoAnchors = new Map();
    this.commAnchors = new Map();
    this.communityById = new Map();
    this.cachedGroupCentroids = [];

    // Filtres client
    this.enabledRepos = null;
    this.enabledKinds = null;
    this.enabledLangs = null;
    this.liveSearch = "";
    this.semanticHitIds = new Set();
    this.semanticHits = [];

    // Onde d'impact animée (Blast-Radius Wavefront)
    this.wavefront = null; // { rootId, startTs, hopById, dirById, waveEdges, report }

    // Sélection & interactions
    this.hoveredId = null;
    this.selectedId = null;
    this.draggingNode = null;
    this.pinch = new PinchTracker();
    this.pointerDown = false;
    this.pointerMode = null;
    this.lastPtr = { x: 0, y: 0 };
    this.downPtr = { x: 0, y: 0 };
    this.movedSinceDown = false;

    // Caméras 2D & 3D
    this.cam2d = { x: 0, y: 0, zoom: 1.0, tx: 0, ty: 0, tzoom: 1.0, flying: false };
    this.cam3d = {
      yaw: 0.55,
      pitch: 0.32,
      dist: 620,
      cx: 0,
      cy: 0,
      cz: 0,
      tcx: 0,
      tcy: 0,
      tcz: 0,
      tdist: 620,
      flying: false,
    };

    this.alpha = 1.0;
    this.rafId = null;
    this.running = false;
    this.loadSeq = 0;
    this.width = 800;
    this.height = 520;
    this.dpr = 1;
    this.fpsStats = { frames: 0, lastTs: 0, fps: 60 };
    this.gpuDirty = true;
    this.focusDirty = true;
    this.posArr = EMPTY_F32;
    this.colArr = EMPTY_F32;
    this.radArr = EMPTY_F32;
    this.ringArr = EMPTY_F32;
    this._lastLight = null;

    this.canvas = document.getElementById("gxCanvas");
    this.canvasWrap = this.canvas ? this.canvas.parentElement : null;
    this.overlayCanvas = document.getElementById("gxOverlayCanvas");
    this.overlayCtx = this.overlayCanvas ? this.overlayCanvas.getContext("2d") : null;
    this.tooltip = document.getElementById("gxTooltip");

    this.renderer = this.canvas
      ? new UnifiedVizRenderer(this.canvas, { tryWebGpu: true })
      : null;

    this.bindUi();
    this.syncControlsFromSettings();
  }

  repoColor(repoId) {
    return deterministicColor(`repo:${repoId}`, isLightTheme());
  }

  communityLabel(cid) {
    const c = this.communityById.get(cid);
    if (!c) return `Territoire #${cid}`;
    return c.llm_label || c.auto_label || `Territoire #${cid}`;
  }

  baseNodeColor(n) {
    const light = isLightTheme();
    if (this.settings.lens === "community") {
      return deterministicColor(`comm:${n.community_id ?? 0}`, light);
    }
    if (this.settings.lens === "repo") {
      return deterministicColor(`repo:${n.repo_id}`, light);
    }
    return deterministicColor(`repo:${n.repo_id}`, light);
  }

  nodeStyle(n) {
    const light = isLightTheme();
    const baseCol = this.baseNodeColor(n);
    return resolveLensNodeStyle(n, this.settings.lens, light, baseCol);
  }

  bindUi() {
    if (!this.canvasWrap) return;
    const byId = (id) => document.getElementById(id);

    byId("gxBtn2d")?.addEventListener("click", () => this.setMode("2d"));
    byId("gxBtn3d")?.addEventListener("click", () => this.setMode("3d"));
    byId("gxBtnFit")?.addEventListener("click", () => this.zoomToFit());
    byId("gxBtnExport")?.addEventListener("click", () => this.exportJson());
    byId("gxBtnReload")?.addEventListener("click", () => this.load(true));
    byId("gxBtnSettings")?.addEventListener("click", () => {
      this.settings.settingsOpen = !this.settings.settingsOpen;
      saveSettings(this.settings);
      this.applySettingsDrawerState();
      this.resizeCanvas();
    });
    byId("gxBtnProvToggle")?.addEventListener("click", () => {
      const panel = byId("gxProvenancePanel");
      if (panel) panel.style.display = panel.style.display === "none" ? "block" : "none";
    });
    byId("gxBtnBridgesToggle")?.addEventListener("click", () => this.toggleBridgesDriftPanel());
    byId("gxBtnEnrichLlm")?.addEventListener("click", () => this.enrichCommunitiesLlm());
    byId("gxBtnReindexAll")?.addEventListener("click", () => this.reindexAll());
    byId("gxDetailClose")?.addEventListener("click", () => {
      this.selectedId = null;
      this.wavefront = null;
      this.focusDirty = true;
      this.renderDetailDrawer(null);
    });

    // 6 Lentilles d'architecture en 1 clic
    byId("gxLensBar")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-gx-lens]");
      if (!btn) return;
      this.setLens(btn.dataset.gxLens);
    });

    byId("gxLodSelect")?.addEventListener("change", (e) => {
      this.settings.lod = e.target.value || "auto";
      saveSettings(this.settings);
    });
    byId("gxShowHulls")?.addEventListener("change", (e) => {
      this.settings.showHulls = Boolean(e.target.checked);
      saveSettings(this.settings);
    });
    byId("gxEdgeBundling")?.addEventListener("change", (e) => {
      this.settings.edgeBundling = Boolean(e.target.checked);
      saveSettings(this.settings);
      this.gpuDirty = true;
    });
    byId("gxLimitSelect")?.addEventListener("change", (e) => {
      this.settings.limitNodes = Number(e.target.value) || 1500;
      saveSettings(this.settings);
      this.load(true);
    });
    byId("gxIncludeOrphans")?.addEventListener("change", (e) => {
      this.settings.includeOrphans = Boolean(e.target.checked);
      saveSettings(this.settings);
      this.load(true);
    });
    byId("gxLabelsOnZoom")?.addEventListener("change", (e) => {
      this.settings.labelsOnZoom = Boolean(e.target.checked);
      saveSettings(this.settings);
    });
    byId("gxShowArrows")?.addEventListener("change", (e) => {
      this.settings.showArrows = Boolean(e.target.checked);
      saveSettings(this.settings);
    });

    const bindSlider = (id, key, valId, reheat = true) => {
      const el = byId(id);
      if (!el) return;
      el.addEventListener("input", () => {
        this.settings[key] = Number(el.value);
        const lbl = byId(valId);
        if (lbl) lbl.textContent = String(el.value);
        saveSettings(this.settings);
        if (reheat) this.alpha = Math.max(this.alpha, 0.45);
        this.gpuDirty = true;
      });
    };
    bindSlider("gxSliderNodeSize", "nodeScale", "gxValNodeSize", false);
    bindSlider("gxSliderEdgeWidth", "edgeWidth", "gxValEdgeWidth", false);
    bindSlider("gxSliderCenter", "centerForce", "gxValCenter", true);
    bindSlider("gxSliderRepulsion", "repulsion", "gxValRepulsion", true);
    bindSlider("gxSliderLinkDist", "linkDistance", "gxValLinkDist", true);

    const liveInp = byId("gxLiveSearch");
    liveInp?.addEventListener("input", () => {
      this.liveSearch = liveInp.value.trim().toLowerCase();
      this.focusDirty = true;
      this.renderLiveMatches();
    });

    const runSem = () => this.runSemanticSearch();
    byId("gxBtnSemantic")?.addEventListener("click", runSem);
    byId("gxSemanticInput")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") runSem();
    });
    byId("gxBtnSemanticClear")?.addEventListener("click", () => {
      const inp = byId("gxSemanticInput");
      if (inp) inp.value = "";
      this.semanticHitIds.clear();
      this.semanticHits = [];
      this.focusDirty = true;
      const box = byId("gxSemanticResults");
      if (box) box.innerHTML = "";
    });

    // Clics délégués dans tout le panneau graphe
    const root = byId("gxRoot");
    root?.addEventListener("click", (e) => {
      const jumpId = e.target.closest("[data-gx-jump-id]");
      if (jumpId) {
        this.focusNodeById(Number(jumpId.dataset.gxJumpId));
        return;
      }
      const jumpSym = e.target.closest("[data-gx-jump-name]");
      if (jumpSym) {
        this.focusOrInjectSymbol(jumpSym.dataset.gxJumpName, jumpSym.dataset.gxJumpRepo || null);
        return;
      }
      const semIdx = e.target.closest("[data-gx-sem-idx]");
      if (semIdx) {
        const hit = this.semanticHits[Number(semIdx.dataset.gxSemIdx)];
        if (hit?.symbol) this.focusOrInjectSymbolObj(hit.symbol);
        return;
      }
      const blastBtn = e.target.closest("[data-gx-blast-id]");
      if (blastBtn) {
        this.triggerBlastRadius(Number(blastBtn.dataset.gxBlastId));
        return;
      }
      const clearWave = e.target.closest("[data-gx-clear-wave]");
      if (clearWave) {
        this.wavefront = null;
        this.focusDirty = true;
        if (this.selectedId && this.nodeById.has(this.selectedId)) {
          this.renderDetailDrawer(this.nodeById.get(this.selectedId));
        }
        return;
      }
      const teleVec = e.target.closest("[data-gx-teleport-vec]");
      if (teleVec) {
        const n = this.nodeById.get(Number(teleVec.dataset.gxTeleportVec));
        if (n) this.onTeleportToVectors(n);
        return;
      }
      const openNote = e.target.closest("[data-gx-open-note]");
      if (openNote) {
        this.onOpenNote(openNote.dataset.gxVaultId || "", openNote.dataset.gxOpenNote);
        return;
      }
      const unpin = e.target.closest("[data-gx-unpin]");
      if (unpin) {
        const n = this.nodeById.get(Number(unpin.dataset.gxUnpin));
        if (n) {
          n.fx = null;
          n.fy = null;
          n.fz = null;
          this.alpha = Math.max(this.alpha, 0.35);
          this.renderDetailDrawer(n);
        }
        return;
      }
      const focusBridge = e.target.closest("[data-gx-focus-bridge]");
      if (focusBridge) {
        const src = focusBridge.dataset.gxBridgeSrc;
        const dst = focusBridge.dataset.gxBridgeDst;
        this.setLens("bridges");
        this.enabledRepos = new Set([src, dst]);
        this.renderFilterCheckboxes();
        this.gpuDirty = true;
        this.zoomToFit();
        return;
      }
      const reindexBtn = e.target.closest("[data-gx-reindex-repo]");
      if (reindexBtn) {
        this.reindexRepo(reindexBtn.dataset.gxReindexRepo, reindexBtn);
      }
    });

    // Pointeur (souris, stylet, doigt) attaché au conteneur `.gx-canvas-wrap` (survit à l'upgrade WebGL2 -> WebGPU)
    this.canvasWrap.addEventListener("contextmenu", (e) => e.preventDefault());
    this.canvasWrap.addEventListener("pointerdown", (e) => {
      if (e.target.closest(".gx-detail-drawer, .gx-overlay-foot")) return;
      this.onPointerDown(e);
    });
    window.addEventListener("pointermove", (e) => this.onPointerMove(e));
    window.addEventListener("pointerup", (e) => this.onPointerUp(e));
    window.addEventListener("pointercancel", (e) => this.onPointerUp(e));
    this.canvasWrap.addEventListener("dblclick", (e) => {
      if (e.target.closest(".gx-detail-drawer")) return;
      this.onDoubleClick(e);
    });
    this.canvasWrap.addEventListener("wheel", (e) => {
      if (e.target.closest(".gx-detail-drawer")) return;
      this.onWheel(e);
    }, { passive: false });
    window.addEventListener("resize", () => this.resizeCanvas());
  }

  syncControlsFromSettings() {
    const byId = (id) => document.getElementById(id);
    const s = this.settings;
    if (byId("gxLimitSelect")) byId("gxLimitSelect").value = String(s.limitNodes);
    if (byId("gxIncludeOrphans")) byId("gxIncludeOrphans").checked = Boolean(s.includeOrphans);
    if (byId("gxLodSelect")) byId("gxLodSelect").value = s.lod || "auto";
    if (byId("gxShowHulls")) byId("gxShowHulls").checked = Boolean(s.showHulls);
    if (byId("gxEdgeBundling")) byId("gxEdgeBundling").checked = Boolean(s.edgeBundling);
    if (byId("gxLabelsOnZoom")) byId("gxLabelsOnZoom").checked = Boolean(s.labelsOnZoom);
    if (byId("gxShowArrows")) byId("gxShowArrows").checked = Boolean(s.showArrows);
    if (byId("gxSliderNodeSize")) byId("gxSliderNodeSize").value = String(s.nodeScale);
    if (byId("gxValNodeSize")) byId("gxValNodeSize").textContent = String(s.nodeScale);
    if (byId("gxSliderEdgeWidth")) byId("gxSliderEdgeWidth").value = String(s.edgeWidth);
    if (byId("gxValEdgeWidth")) byId("gxValEdgeWidth").textContent = String(s.edgeWidth);
    if (byId("gxSliderCenter")) byId("gxSliderCenter").value = String(s.centerForce);
    if (byId("gxValCenter")) byId("gxValCenter").textContent = String(s.centerForce);
    if (byId("gxSliderRepulsion")) byId("gxSliderRepulsion").value = String(s.repulsion);
    if (byId("gxValRepulsion")) byId("gxValRepulsion").textContent = String(s.repulsion);
    if (byId("gxSliderLinkDist")) byId("gxSliderLinkDist").value = String(s.linkDistance);
    if (byId("gxValLinkDist")) byId("gxValLinkDist").textContent = String(s.linkDistance);
    this.updateLensButtons();
    this.updateModeButtons();
    this.applySettingsDrawerState();
  }

  setLens(lens) {
    if (!LENS_LABELS[lens]) return;
    this.settings.lens = lens;
    saveSettings(this.settings);
    this.updateLensButtons();
    this.renderColorLegend();
    this.gpuDirty = true;
  }

  updateLensButtons() {
    const bar = document.getElementById("gxLensBar");
    if (!bar) return;
    bar.querySelectorAll("[data-gx-lens]").forEach((btn) => {
      btn.classList.toggle("primary", btn.dataset.gxLens === this.settings.lens);
    });
  }

  applySettingsDrawerState() {
    const drawer = document.getElementById("gxSettingsDrawer");
    const btn = document.getElementById("gxBtnSettings");
    if (drawer) drawer.style.display = this.settings.settingsOpen ? "flex" : "none";
    if (btn) btn.classList.toggle("primary", this.settings.settingsOpen);
  }

  updateModeButtons() {
    const b2 = document.getElementById("gxBtn2d");
    const b3 = document.getElementById("gxBtn3d");
    if (b2) b2.classList.toggle("primary", this.settings.mode === "2d");
    if (b3) b3.classList.toggle("primary", this.settings.mode === "3d");
    const hint = document.getElementById("gxModeHint");
    if (hint) {
      const touch = window.matchMedia?.("(pointer: coarse)").matches;
      const is3d = this.settings.mode === "3d";
      if (touch) {
        hint.textContent = is3d
          ? "3D : un doigt = orbite • deux doigts = zoom et déplacement • toucher un nœud = fiche"
          : "2D : un doigt = déplacer • deux doigts = zoom • glisser un nœud = fixer • toucher un nœud = fiche";
      } else {
        hint.textContent = is3d
          ? "3D : glisser = orbite • Maj + glisser ou clic droit = déplacer • molette = zoom • glisser un nœud = fixer"
          : "2D : glisser le fond = déplacer • molette = zoom • glisser un nœud = fixer • double-clic = libérer";
      }
    }
  }

  setMode(mode) {
    if (mode !== "2d" && mode !== "3d") return;
    this.settings.mode = mode;
    saveSettings(this.settings);
    this.updateModeButtons();
    if (mode === "3d") {
      for (const n of this.nodes) {
        if (Math.abs(n.z) < 0.01) {
          const anchor = this.repoAnchors.get(n.repo_id) || this.commAnchors.get(n.community_id);
          const h = hashString(`${n.id}:z`);
          n.z = (anchor ? (anchor.z3 ?? anchor.z ?? 0) : 0) + ((h % 1000) / 1000 - 0.5) * 180;
        }
      }
    }
    this.gpuDirty = true;
    this.focusDirty = true;
    this.alpha = Math.max(this.alpha, 0.45);
    this.zoomToFit();
  }

  startLoop() {
    if (this.running) return;
    this.running = true;
    this.resizeCanvas();
    const tick = (ts) => {
      if (!this.running) return;
      this.stepPhysics();
      this.stepCamera();
      this.draw(ts || 0);
      this.rafId = requestAnimationFrame(tick);
    };
    this.rafId = requestAnimationFrame(tick);
  }

  stopLoop() {
    this.running = false;
    if (this.rafId != null) {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
  }

  resizeCanvas() {
    if (!this.canvasWrap) return;
    const rect = this.canvasWrap.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.floor(rect.width);
    const h = Math.floor(rect.height);
    this.width = w;
    this.height = h;
    this.dpr = dpr;

    if (this.renderer) {
      this.renderer.resize(w, h, dpr);
    }
    if (this.overlayCanvas) {
      const pw = Math.floor(w * dpr);
      const ph = Math.floor(h * dpr);
      if (this.overlayCanvas.width !== pw || this.overlayCanvas.height !== ph) {
        this.overlayCanvas.width = pw;
        this.overlayCanvas.height = ph;
        this.overlayCanvas.style.width = `${w}px`;
        this.overlayCanvas.style.height = `${h}px`;
      }
    }
  }

  async load(force = false) {
    const project = this.getProject();
    if (!project) return;
    if (!force && this.projectId === project && this.data) {
      this.startLoop();
      this.resizeCanvas();
      return;
    }
    if (this.projectId !== project) {
      this.projectId = project;
      this.enabledRepos = null;
      this.enabledKinds = null;
      this.enabledLangs = null;
      this.selectedId = null;
      this.wavefront = null;
      this.semanticHitIds.clear();
      this.semanticHits = [];
    }

    const seq = ++this.loadSeq;
    const statusEl = document.getElementById("gxStatusBadge");
    if (statusEl) statusEl.textContent = "Chargement graphe & Louvain…";

    try {
      const lim = this.settings.limitNodes || 1500;
      const params = new URLSearchParams({
        limit_nodes: String(lim),
        include_orphans: this.settings.includeOrphans ? "true" : "false",
        compact: lim > 3000 ? "true" : "false",
        include_cross_edges: "true",
      });
      if (
        this.enabledRepos &&
        this.enabledRepos.size > 0 &&
        this.data &&
        this.enabledRepos.size < (this.data.repos || []).length
      ) {
        params.set("repo_id", Array.from(this.enabledRepos).join(","));
      }
      const payload = await this.api(
        `/v1/projects/${encodeURIComponent(project)}/graph/network?${params.toString()}`
      );
      if (seq !== this.loadSeq) return;
      this.ingestData(payload);
      this.startLoop();
      this.resizeCanvas();
      this.zoomToFit();
    } catch (err) {
      if (statusEl) statusEl.textContent = "Erreur chargement";
      this.toast(`Graphe : ${err.message}`, "err");
    }
  }

  ingestData(payload) {
    this.data = payload;
    this.communityById.clear();
    for (const c of payload.communities || []) {
      this.communityById.set(c.id, c);
    }

    const repos = payload.repos || [];
    const allRepoIds = repos.map((r) => r.id);
    this.repoAnchors.clear();
    const m = Math.max(1, allRepoIds.length);
    const r2d = m === 1 ? 0 : Math.max(210, 130 * Math.sqrt(m));
    const r3d = m === 1 ? 0 : Math.max(230, 140 * Math.sqrt(m));
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));
    allRepoIds.forEach((rid, i) => {
      const ang = (2 * Math.PI * i) / m - Math.PI / 2;
      const y3 = m === 1 ? 0 : 1 - (i / Math.max(1, m - 1)) * 2;
      const rad = Math.sqrt(Math.max(0, 1 - y3 * y3));
      const theta = goldenAngle * i;
      this.repoAnchors.set(rid, {
        x: Math.cos(ang) * r2d,
        y: Math.sin(ang) * r2d,
        z: Math.sin(theta) * rad * r3d,
        x3: Math.cos(theta) * rad * r3d,
        y3: y3 * r3d,
        z3: Math.sin(theta) * rad * r3d,
        color: this.repoColor(rid),
        count: repos[i]?.nodes_count ?? 0,
      });
    });

    // Ancres par communauté Louvain (disposition orbitale autour des dépôts)
    this.commAnchors.clear();
    const comms = payload.communities || [];
    const mc = Math.max(1, comms.length);
    const rc2d = mc <= 1 ? 0 : Math.max(190, 115 * Math.sqrt(mc));
    comms.forEach((c, idx) => {
      const ang = (2 * Math.PI * idx) / mc;
      const y3 = mc === 1 ? 0 : 1 - (idx / Math.max(1, mc - 1)) * 2;
      const rad = Math.sqrt(Math.max(0, 1 - y3 * y3));
      const th = goldenAngle * idx;
      this.commAnchors.set(c.id, {
        x: Math.cos(ang) * rc2d,
        y: Math.sin(ang) * rc2d,
        z: Math.sin(th) * rad * rc2d,
        x3: Math.cos(th) * rad * rc2d,
        y3: y3 * rc2d,
        z3: Math.sin(th) * rad * rc2d,
      });
    });

    const prevMap = this.nodeById;
    this.nodes = [];
    this.nodeById = new Map();
    this.nodeIndexById = new Map();

    const rawNodes = payload.nodes || [];
    const largeMode = rawNodes.length > 3500;
    const is3dInit = this.settings.mode === "3d";
    const spread = largeMode ? 190 : 120;

    for (let i = 0; i < rawNodes.length; i++) {
      const raw = rawNodes[i];
      const prev = prevMap.get(raw.id);
      const rAnchor = this.repoAnchors.get(raw.repo_id) || { x: 0, y: 0, z: 0, x3: 0, y3: 0, z3: 0 };
      const cAnchor = this.commAnchors.get(raw.community_id ?? 0) || rAnchor;
      const rx = is3dInit ? rAnchor.x3 : rAnchor.x;
      const ry = is3dInit ? rAnchor.y3 : rAnchor.y;
      const rz = is3dInit ? rAnchor.z3 : rAnchor.z;
      const cx = is3dInit ? cAnchor.x3 : cAnchor.x;
      const cy = is3dInit ? cAnchor.y3 : cAnchor.y;
      const cz = is3dInit ? cAnchor.z3 : cAnchor.z;
      const ax = rx * 0.65 + cx * 0.35;
      const ay = ry * 0.65 + cy * 0.35;
      const az = rz * 0.65 + cz * 0.35;
      const h1 = hashString(`${raw.id}:x`);
      const h2 = hashString(`${raw.id}:y`);
      const h3 = hashString(`${raw.id}:z`);
      // Spirale déterministe par degré (les hubs au cœur de leur amas)
      const radialFactor = largeMode ? (0.2 + 0.8 / Math.log2((raw.degree || 0) + 2)) : 1.0;

      const node = {
        id: raw.id,
        repo_id: raw.repo_id,
        name: raw.name,
        qualified_name: raw.qualified_name,
        kind: raw.kind,
        language: raw.language,
        file_path: raw.file_path,
        start_line: raw.start_line,
        end_line: raw.end_line,
        signature: raw.signature || "",
        degree: raw.degree || 0,
        community_id: raw.community_id || 0,
        pagerank: raw.pagerank || 0,
        fan_in: raw.fan_in || 0,
        fan_out: raw.fan_out || 0,
        bridge_score: raw.bridge_score || 0,
        island_id: raw.island_id || 0,
        island_size: raw.island_size ?? 99,
        doc_covered: Boolean(raw.doc_covered),
        test_covered: Boolean(raw.test_covered),
        x: prev ? prev.x : ax + (((h1 % 1000) / 1000 - 0.5) * spread * radialFactor),
        y: prev ? prev.y : ay + (((h2 % 1000) / 1000 - 0.5) * spread * radialFactor),
        z: prev ? prev.z : az + (((h3 % 1000) / 1000 - 0.5) * spread * radialFactor),
        vx: 0,
        vy: 0,
        vz: 0,
        fx: prev ? prev.fx : null,
        fy: prev ? prev.fy : null,
        fz: prev ? prev.fz : null,
      };
      this.nodeIndexById.set(node.id, this.nodes.length);
      this.nodes.push(node);
      this.nodeById.set(node.id, node);
    }

    this.edges = [];
    this.adj = new Map();
    this.incidentEdgesByNode = new Map();
    const indexIncident = (src, dst, isCross, kind) => {
      if (!this.adj.has(src)) this.adj.set(src, new Set());
      if (!this.adj.has(dst)) this.adj.set(dst, new Set());
      this.adj.get(src).add(dst);
      this.adj.get(dst).add(src);
      let sList = this.incidentEdgesByNode.get(src);
      if (!sList) {
        sList = [];
        this.incidentEdgesByNode.set(src, sList);
      }
      sList.push({ otherId: dst, isCross, kind });
      let dList = this.incidentEdgesByNode.get(dst);
      if (!dList) {
        dList = [];
        this.incidentEdgesByNode.set(dst, dList);
      }
      dList.push({ otherId: src, isCross, kind });
    };

    for (const e of payload.edges || []) {
      if (!this.nodeById.has(e.source) || !this.nodeById.has(e.target)) continue;
      this.edges.push({ source: e.source, target: e.target, kind: e.kind, isCross: false });
      indexIncident(e.source, e.target, false, e.kind);
    }

    this.crossEdges = [];
    for (const ce of payload.cross_edges || []) {
      if (!this.nodeById.has(ce.source) || !this.nodeById.has(ce.target)) continue;
      this.crossEdges.push(ce);
      indexIncident(ce.source, ce.target, true, ce.kind || "bridge");
    }

    this.alpha = largeMode ? 0.35 : 1.0;
    this.gpuDirty = true;
    this.focusDirty = true;
    this.renderFilterCheckboxes();
    this.renderProvenance();
    this.renderBridgesPanel();
    this.renderColorLegend();
    this.updateStatusBadge();

    if (this.selectedId && this.nodeById.has(this.selectedId)) {
      this.renderDetailDrawer(this.nodeById.get(this.selectedId));
    } else {
      this.renderDetailDrawer(null);
    }
  }

  isNodeVisible(n) {
    if (this.enabledRepos && !this.enabledRepos.has(n.repo_id)) return false;
    if (this.enabledKinds && !this.enabledKinds.has(n.kind)) return false;
    if (this.enabledLangs && !this.enabledLangs.has(n.language)) return false;
    return true;
  }

  isNodeSearchMatch(n) {
    if (!this.liveSearch) return true;
    const q = this.liveSearch;
    return (
      n.name.toLowerCase().includes(q) ||
      n.qualified_name.toLowerCase().includes(q) ||
      n.file_path.toLowerCase().includes(q) ||
      n.repo_id.toLowerCase().includes(q)
    );
  }

  updateStatusBadge() {
    const badge = document.getElementById("gxStatusBadge");
    if (!badge || !this.data) return;
    const visCount = this.nodes.filter((n) => this.isNodeVisible(n)).length;
    const prov = this.data.provenance || {};
    const crossCnt = (this.data.bridges || []).reduce((acc, b) => acc + (b.edge_count || 0), 0);
    const engine = this.renderer ? this.renderer.backend.toUpperCase() : "2D";
    const trunc = this.data.truncated ? " • échantillon priorisé" : "";
    badge.textContent = `${fmtNum(visCount)} / ${fmtNum(prov.total_symbols ?? visCount)} nœuds • ${plural(this.edges.length, "arête", "arêtes")} • ${plural(crossCnt, "pont", "ponts")} • ${engine}${trunc}`;
    badge.className = this.data.truncated ? "badge warn" : "badge accent";
  }

  renderFilterCheckboxes() {
    if (!this.data) return;
    const reposBox = document.getElementById("gxFilterRepos");
    const kindsBox = document.getElementById("gxFilterKinds");
    const langsBox = document.getElementById("gxFilterLangs");

    if (reposBox) {
      const repos = this.data.repos || [];
      reposBox.innerHTML = repos.length
        ? repos
            .map((r) => {
              const checked = !this.enabledRepos || this.enabledRepos.has(r.id);
              const col = this.repoColor(r.id);
              return `<label class="gx-chip"><input type="checkbox" data-gx-repo="${escHtml(r.id)}" ${checked ? "checked" : ""}><span class="gx-swatch" style="background:${col}"></span><span>${escHtml(r.id)}</span><span class="gx-cnt">${fmtNum(r.nodes_count)}</span></label>`;
            })
            .join("")
        : '<span class="empty">Aucun dépôt indexé</span>';

      reposBox.querySelectorAll("input[data-gx-repo]").forEach((cb) => {
        cb.addEventListener("change", () => {
          const checked = Array.from(reposBox.querySelectorAll("input[data-gx-repo]:checked")).map(
            (x) => x.dataset.gxRepo
          );
          this.enabledRepos = checked.length === repos.length ? null : new Set(checked);
          this.gpuDirty = true;
          this.updateStatusBadge();
        });
      });
    }

    if (kindsBox) {
      const entries = Object.entries(this.data.kinds || {}).sort((a, b) => b[1] - a[1]);
      kindsBox.innerHTML = entries.length
        ? entries
            .map(([k, cnt]) => {
              const checked = !this.enabledKinds || this.enabledKinds.has(k);
              const col = KIND_COLORS[k] || "#94a3b8";
              return `<label class="gx-chip"><input type="checkbox" data-gx-kind="${escHtml(k)}" ${checked ? "checked" : ""}><span class="gx-swatch" style="background:${col}"></span><span>${escHtml(k)}</span><span class="gx-cnt">${fmtNum(cnt)}</span></label>`;
            })
            .join("")
        : '<span class="empty">—</span>';

      kindsBox.querySelectorAll("input[data-gx-kind]").forEach((cb) => {
        cb.addEventListener("change", () => {
          const checked = Array.from(kindsBox.querySelectorAll("input[data-gx-kind]:checked")).map(
            (x) => x.dataset.gxKind
          );
          this.enabledKinds = checked.length === entries.length ? null : new Set(checked);
          this.gpuDirty = true;
          this.updateStatusBadge();
        });
      });
    }

    if (langsBox) {
      const entries = Object.entries(this.data.languages || {}).sort((a, b) => b[1] - a[1]);
      langsBox.innerHTML = entries.length
        ? entries
            .map(([l, cnt]) => {
              const checked = !this.enabledLangs || this.enabledLangs.has(l);
              const col = LANG_COLORS[l] || deterministicColor(`lang:${l}`, isLightTheme());
              return `<label class="gx-chip"><input type="checkbox" data-gx-lang="${escHtml(l)}" ${checked ? "checked" : ""}><span class="gx-swatch" style="background:${col}"></span><span>${escHtml(l)}</span><span class="gx-cnt">${fmtNum(cnt)}</span></label>`;
            })
            .join("")
        : '<span class="empty">—</span>';

      langsBox.querySelectorAll("input[data-gx-lang]").forEach((cb) => {
        cb.addEventListener("change", () => {
          const checked = Array.from(langsBox.querySelectorAll("input[data-gx-lang]:checked")).map(
            (x) => x.dataset.gxLang
          );
          this.enabledLangs = checked.length === entries.length ? null : new Set(checked);
          this.gpuDirty = true;
          this.updateStatusBadge();
        });
      });
    }
  }

  renderColorLegend() {
    const box = document.getElementById("gxLegendBar");
    if (!box || !this.data) return;
    const lens = this.settings.lens;
    let items = [];
    if (lens === "repo") {
      items = (this.data.repos || []).map((r) => ({
        label: r.id,
        count: r.nodes_count,
        color: this.repoColor(r.id),
      }));
    } else if (lens === "community") {
      items = (this.data.communities || []).slice(0, 10).map((c) => ({
        label: c.llm_label || c.auto_label,
        count: c.size,
        color: deterministicColor(`comm:${c.id}`, isLightTheme()),
      }));
    } else if (lens === "coupling") {
      items = [
        { label: "Critique", count: "", color: "#ef4444" },
        { label: "Élevé", count: "", color: "#f97316" },
        { label: "Modéré", count: "", color: "#facc15" },
        { label: "Faible", count: "", color: "#38bdf8" },
      ];
    } else if (lens === "bridges") {
      items = [
        { label: "Pont fort (3+)", count: "", color: "#f472b6" },
        { label: "Pont inter-dépôt", count: "", color: "#22d3ee" },
      ];
    } else if (lens === "coverage") {
      items = [
        { label: "Doc + Tests", count: "", color: "#22c55e" },
        { label: "Testé", count: "", color: "#38bdf8" },
        { label: "Documenté", count: "", color: "#f59e0b" },
        { label: "Non couvert", count: "", color: "#ef4444" },
      ];
    } else if (lens === "islands") {
      items = [{ label: "Micro-îlots isolés (≤12 nœuds)", count: "", color: "#f59e0b" }];
    }

    box.innerHTML = items
      .slice(0, 10)
      .map(
        (it) =>
          `<span class="gx-leg-item"><span class="gx-swatch" style="background:${it.color}"></span>${escHtml(it.label)}${it.count !== "" ? ` <span class="gx-cnt">${fmtNum(it.count)}</span>` : ""}</span>`
      )
      .join("");
  }

  renderProvenance() {
    const metaEl = document.getElementById("gxProvenanceMeta");
    const reposEl = document.getElementById("gxProvenanceRepos");
    if (!this.data) return;
    const p = this.data.provenance || {};
    if (metaEl) {
      metaEl.innerHTML = `
        <span class="badge accent">Modèle : ${escHtml(p.model || "off")}</span>
        <span class="badge">Dimensions : ${p.dimensions != null ? fmtNum(p.dimensions) : "—"}</span>
        <span class="badge mono">Collection : ${escHtml(p.active_collection || p.collection_alias || "—")}</span>
        <span class="badge">${plural(p.total_files ?? 0, "fichier", "fichiers")} • ${plural(p.total_symbols ?? 0, "symbole", "symboles")} • ${plural(p.total_edges ?? 0, "arête", "arêtes")}</span>`;
    }
    if (reposEl) {
      const repos = this.data.repos || [];
      reposEl.innerHTML = repos.length
        ? repos
            .map((r) => {
              const col = this.repoColor(r.id);
              const sha = r.last_commit ? r.last_commit.slice(0, 10) : "non indexé";
              return `<div class="gx-repo-card">
                <div class="row"><span class="gx-swatch" style="background:${col}"></span><strong class="mono">${escHtml(r.id)}</strong></div>
                <div class="meta"><span>${plural(r.files_count ?? 0, "fichier", "fichiers")}</span><span>${plural(r.nodes_count ?? 0, "symbole", "symboles")}</span><span class="mono">commit : ${escHtml(sha)}</span></div>
                <button class="sm" data-gx-reindex-repo="${escHtml(r.id)}">↻ Réindexer ce dépôt</button>
              </div>`;
            })
            .join("")
        : '<div class="empty">Aucun dépôt configuré ou indexé.</div>';
    }
  }

  async toggleBridgesDriftPanel() {
    const panel = document.getElementById("gxBridgesPanel");
    if (!panel) return;
    const open = panel.style.display === "none";
    panel.style.display = open ? "block" : "none";
    if (!open) return;

    this.renderBridgesPanel();
    const driftBox = document.getElementById("gxDriftBox");
    const project = this.getProject();
    if (!driftBox || !project) return;
    driftBox.innerHTML = '<div class="meta">Analyse Radar Code ↔ Documentation en cours…</div>';
    try {
      const dr = await this.api(`/v1/projects/${encodeURIComponent(project)}/graph/semantic-drift`);
      const srcTag = dr.source === "qdrant_bi_space" ? "Bi-Espace Qdrant" : "Repli Lexical AST";
      driftBox.innerHTML = `
        <div class="between" style="margin-bottom:6px">
          <div class="row">
            <span class="badge accent">${srcTag}</span>
            <span class="badge ok">Code documenté : ${fmtNum(dr.code_documented_pct, 1)} %</span>
            <span class="badge ok">Docs liées : ${fmtNum(dr.docs_linked_pct, 1)} %</span>
          </div>
          <span class="meta">${plural(dr.total_code_sampled ?? 0, "symbole", "symboles")} • ${plural(dr.total_docs_sampled ?? 0, "note", "notes")}</span>
        </div>
        <div class="grid-2" style="gap:8px">
          <div>
            <div class="gx-sec-title">Jumeaux Code ↔ Doc (${(dr.twins || []).length})</div>
            <div class="gx-rel-list">${
              (dr.twins || []).length
                ? dr.twins
                    .slice(0, 12)
                    .map(
                      (t) => `<div class="gx-mini-item" data-gx-jump-name="${escHtml(t.qualified_name)}" data-gx-jump-repo="${escHtml(t.repo_id)}">
                        <span class="badge ok">${fmtScore(t.similarity)}</span>
                        <span class="mono" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(t.qualified_name)}</span>
                        <span class="meta">${escHtml(t.note_path.split("/").pop())}</span>
                      </div>`
                    )
                    .join("")
                : '<div class="meta">Aucun jumeau détecté.</div>'
            }</div>
          </div>
          <div>
            <div class="gx-sec-title">Îlots non documentés (${(dr.undocumented_islands || []).length}) &amp; Docs orphelines (${(dr.orphan_docs || []).length})</div>
            <div class="gx-rel-list">${
              (dr.undocumented_islands || [])
                .slice(0, 8)
                .map(
                  (u) => `<div class="gx-mini-item" data-gx-jump-name="${escHtml(u.qualified_name)}" data-gx-jump-repo="${escHtml(u.repo_id)}">
                    <span class="badge danger">no-doc</span>
                    <span class="mono" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(u.name)}</span>
                    <span class="badge">${escHtml(u.repo_id)}</span>
                  </div>`
                )
                .join("") +
              (dr.orphan_docs || [])
                .slice(0, 6)
                .map(
                  (o) => `<div class="gx-mini-item" data-gx-open-note="${escHtml(o.note_path)}" data-gx-vault-id="${escHtml(o.vault_id)}">
                    <span class="badge warn">${o.stale_refs?.length ? "drift" : "orpheline"}</span>
                    <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(o.heading)}</span>
                  </div>`
                )
                .join("")
            }</div>
          </div>
        </div>`;
    } catch (err) {
      driftBox.innerHTML = `<div class="meta" style="color:var(--danger)">${escHtml(err.message)}</div>`;
    }
  }

  renderBridgesPanel() {
    const box = document.getElementById("gxBridgesList");
    if (!box || !this.data) return;
    const bridges = this.data.bridges || [];
    box.innerHTML = bridges.length
      ? bridges
          .slice(0, 12)
          .map(
            (b) => `<div class="gx-repo-card" style="cursor:pointer" data-gx-focus-bridge="1" data-gx-bridge-src="${escHtml(b.src_repo)}" data-gx-bridge-dst="${escHtml(b.dst_repo)}">
              <div class="between">
                <strong class="mono">${escHtml(b.src_repo)} → ${escHtml(b.dst_repo)}</strong>
                <span class="badge accent">${plural(b.edge_count ?? 0, "lien", "liens")}</span>
              </div>
              <div class="meta"><span>Contrats partagés : ${b.contract_count}</span></div>
            </div>`
          )
          .join("")
      : '<div class="empty">Aucun pont inter-dépôts détecté sur cet échantillon.</div>';
  }

  async enrichCommunitiesLlm() {
    const project = this.getProject();
    if (!project) return;
    const btn = document.getElementById("gxBtnEnrichLlm");
    if (btn) btn.disabled = true;
    try {
      const res = await this.api(`/v1/projects/${encodeURIComponent(project)}/graph/communities/enrich`, {
        method: "POST",
        body: JSON.stringify({ scope: "ast" }),
      });
      if (!res.advisor_enabled) {
        this.toast("Conseiller LLM en mode off : étiquettes TF-IDF déterministes actives.", "info");
      } else {
        this.toast(
          `Territoires nommés (${res.model}) : ${plural(res.enriched_count, "communauté enrichie", "communautés enrichies")}.`,
          "ok"
        );
      }
      const byCid = new Map((res.communities || []).map((c) => [c.community_id, c]));
      for (const c of this.data?.communities || []) {
        const up = byCid.get(c.id);
        if (up) {
          c.llm_label = up.llm_label;
          c.llm_summary = up.llm_summary;
        }
      }
      this.renderColorLegend();
    } catch (err) {
      this.toast(err.message, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  renderLiveMatches() {
    const box = document.getElementById("gxLiveMatches");
    if (!box) return;
    if (!this.liveSearch) {
      box.innerHTML = "";
      return;
    }
    const matches = this.nodes
      .filter((n) => this.isNodeVisible(n) && this.isNodeSearchMatch(n))
      .slice(0, 12);
    box.innerHTML = matches.length
      ? matches
          .map(
            (n) => `<div class="gx-mini-item" data-gx-jump-id="${n.id}">
              <span class="gx-swatch" style="background:${this.nodeStyle(n).color}"></span>
              <span class="mono" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(n.name)}</span>
              <span class="badge">${escHtml(n.repo_id)}</span>
            </div>`
          )
          .join("")
      : '<div class="meta" style="padding:4px 0">Aucun nœud visible ne correspond.</div>';
  }

  async runSemanticSearch() {
    const inp = document.getElementById("gxSemanticInput");
    const box = document.getElementById("gxSemanticResults");
    const q = inp ? inp.value.trim() : "";
    if (!q) return;
    const project = this.getProject();
    if (!project) return;
    if (box) box.innerHTML = '<div class="meta">Recherche sémantique Qdrant…</div>';
    try {
      const res = await this.api(
        `/v1/projects/${encodeURIComponent(project)}/graph/semantic-search?q=${encodeURIComponent(q)}&limit=12`
      );
      this.semanticHits = res.hits || [];
      this.semanticHitIds = new Set(this.semanticHits.map((h) => h.symbol.id));
      this.focusDirty = true;
      const srcLabel = res.source === "qdrant_semantic" ? "Qdrant" : "Repli SQLite";
      if (box) {
        box.innerHTML = this.semanticHits.length
          ? `<div class="meta" style="margin-bottom:4px">Source : <span class="badge ok">${srcLabel}</span> (${plural(this.semanticHits.length, "résultat", "résultats")})</div>` +
            this.semanticHits
              .map(
                (h, idx) => `<div class="gx-mini-item" data-gx-sem-idx="${idx}">
                  <span class="badge ok">${fmtScore(h.score)}</span>
                  <span class="mono" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escHtml(h.symbol.qualified_name)}">${escHtml(h.symbol.name)}</span>
                  <span class="badge">${escHtml(h.symbol.repo_id)}</span>
                </div>`
              )
              .join("")
          : '<div class="meta">Aucun résultat sémantique.</div>';
      }
      if (this.semanticHits[0]?.symbol) {
        await this.focusOrInjectSymbolObj(this.semanticHits[0].symbol);
      }
    } catch (err) {
      if (box) box.innerHTML = `<div class="meta" style="color:var(--danger)">${escHtml(err.message)}</div>`;
      this.toast(err.message, "err");
    }
  }

  async focusOrInjectSymbol(name, repoId) {
    const found = this.nodes.find(
      (n) => (n.name === name || n.qualified_name === name) && (!repoId || n.repo_id === repoId)
    );
    if (found) {
      this.focusNodeById(found.id);
      return;
    }
    const project = this.getProject();
    if (!project) return;
    try {
      const params = new URLSearchParams({ name, limit: "3" });
      if (repoId) params.set("repo_id", repoId);
      const res = await this.api(`/v1/projects/${encodeURIComponent(project)}/graph/symbol?${params.toString()}`);
      const sym = (res.symbols || [])[0];
      if (sym) {
        await this.focusOrInjectSymbolObj(sym);
      } else {
        this.toast(`Symbole « ${name} » introuvable dans le graphe AST`, "info");
      }
    } catch (err) {
      this.toast(err.message, "err");
    }
  }

  injectSymbolObject(sym) {
    if (!sym || !sym.id) return null;
    let node = this.nodeById.get(sym.id);
    if (!node) {
      const anchor = this.repoAnchors.get(sym.repo_id) || { x: 0, y: 0, z: 0 };
      const h1 = hashString(`${sym.id}:injx`);
      const h2 = hashString(`${sym.id}:injy`);
      node = {
        id: sym.id,
        repo_id: sym.repo_id,
        name: sym.name,
        qualified_name: sym.qualified_name,
        kind: sym.kind,
        language: sym.language,
        file_path: sym.file_path,
        start_line: sym.start_line,
        end_line: sym.end_line,
        signature: sym.signature || "",
        degree: 1,
        community_id: 0,
        pagerank: 0,
        fan_in: 0,
        fan_out: 0,
        bridge_score: 0,
        island_id: 0,
        island_size: 1,
        doc_covered: Boolean(sym.doc_comment),
        test_covered: false,
        x: anchor.x + ((h1 % 100) - 50) * 1.4,
        y: anchor.y + ((h2 % 100) - 50) * 1.4,
        z: anchor.z + ((h1 % 80) - 40),
        vx: 0,
        vy: 0,
        vz: 0,
        fx: null,
        fy: null,
        fz: null,
      };
      this.nodeIndexById.set(node.id, this.nodes.length);
      this.nodes.push(node);
      this.nodeById.set(node.id, node);
      if (this.enabledRepos) this.enabledRepos.add(node.repo_id);
      if (this.enabledKinds) this.enabledKinds.add(node.kind);
      if (this.enabledLangs) this.enabledLangs.add(node.language);
      this.alpha = Math.max(this.alpha, 0.25);
      this.gpuDirty = true;
      this.updateStatusBadge();
    }
    return node;
  }

  async focusOrInjectSymbolObj(sym) {
    const node = this.injectSymbolObject(sym);
    if (!node) return;
    this.focusNodeById(node.id);
  }

  focusNodeById(id) {
    const n = this.nodeById.get(id);
    if (!n) return;
    this.selectedId = n.id;
    this.focusDirty = true;
    if (this.settings.mode === "2d") {
      this.cam2d.tx = n.x;
      this.cam2d.ty = n.y;
      this.cam2d.tzoom = Math.max(this.cam2d.zoom, 1.45);
      this.cam2d.flying = true;
    } else {
      this.cam3d.tcx = n.x;
      this.cam3d.tcy = n.y;
      this.cam3d.tcz = n.z;
      this.cam3d.tdist = Math.min(this.cam3d.dist, 340);
      this.cam3d.flying = true;
    }
    this.renderDetailDrawer(n);
  }

  async triggerBlastRadius(symbolId) {
    const project = this.getProject();
    if (!project || !symbolId) return;
    try {
      const rep = await this.api(
        `/v1/projects/${encodeURIComponent(project)}/graph/blast-radius?symbol_id=${symbolId}&depth=3&limit=200`
      );
      this.injectSymbolObject(rep.root);
      const hopById = new Map([[rep.root.id, 0]]);
      const dirById = new Map([[rep.root.id, "root"]]);
      for (const item of rep.upstream || []) {
        this.injectSymbolObject(item.symbol);
        hopById.set(item.symbol.id, item.hop);
        dirById.set(item.symbol.id, "upstream");
      }
      for (const item of rep.downstream || []) {
        this.injectSymbolObject(item.symbol);
        if (!hopById.has(item.symbol.id)) {
          hopById.set(item.symbol.id, item.hop);
          dirById.set(item.symbol.id, "downstream");
        }
      }
      for (const item of rep.tests || []) {
        this.injectSymbolObject(item.symbol);
        hopById.set(item.symbol.id, item.hop);
        dirById.set(item.symbol.id, "test");
      }
      for (const we of rep.wave_edges || []) {
        this.ensureEdge(we.source, we.target, we.kind);
      }
      this.wavefront = {
        rootId: rep.root.id,
        startTs: performance.now(),
        hopById,
        dirById,
        waveEdges: rep.wave_edges || [],
        report: rep,
      };
      this.focusDirty = true;
      const rootNode = this.nodeById.get(rep.root.id);
      if (rootNode) this.renderDetailDrawer(rootNode);
      this.toast(
        `Onde d'impact : ${plural((rep.upstream || []).length, "appelant", "appelants")}, ${plural((rep.downstream || []).length, "dépendance", "dépendances")}, ${plural((rep.tests || []).length, "test", "tests")}`,
        "ok"
      );
    } catch (err) {
      this.toast(err.message, "err");
    }
  }

  async renderDetailDrawer(node) {
    const drawer = document.getElementById("gxDetailDrawer");
    const body = document.getElementById("gxDetailBody");
    if (!drawer || !body) return;
    // Fiche ouverte : la légende de la scène se décale pour ne pas passer dessous.
    drawer.closest(".gx-canvas-wrap")?.classList.toggle("drawer-open", Boolean(node));
    if (!node) {
      drawer.style.display = "none";
      return;
    }
    drawer.style.display = "flex";
    const col = this.nodeStyle(node).color;
    const commTitle = this.communityLabel(node.community_id);
    const hasWave = this.wavefront && this.wavefront.rootId === node.id;

    body.innerHTML = `
      <div class="row"><span class="gx-swatch" style="background:${col}"></span><strong class="mono" style="font-size:13.5px;word-break:break-word">${escHtml(node.name)}</strong></div>
      <div class="meta mono" style="word-break:break-all">${escHtml(node.qualified_name)}</div>
      <div class="row">
        <span class="badge accent">${escHtml(node.repo_id)}</span>
        <span class="badge">${escHtml(node.kind)}</span>
        <span class="badge">${escHtml(node.language)}</span>
        <span class="badge" title="Degré du symbole dans le graphe">${plural(node.degree, "lien", "liens")} (${fmtNum(node.fan_in)} entrants, ${fmtNum(node.fan_out)} sortants)</span>
        ${node.bridge_score > 0 ? `<span class="badge warn">pont ×${node.bridge_score}</span>` : ""}
      </div>
      <div class="meta">Territoire : <strong>${escHtml(commTitle)}</strong></div>
      <div class="row">
        <button class="sm primary" data-gx-blast-id="${node.id}">◎ Onde d'impact</button>
        <button class="sm ok" data-gx-teleport-vec="${node.id}">✦ Carte Vectorielle</button>
        ${hasWave ? `<button class="sm ghost" data-gx-clear-wave="1">Effacer onde</button>` : ""}
        ${node.fx != null ? `<button class="sm" data-gx-unpin="${node.id}">Libérer</button>` : ""}
      </div>
      <div class="meta mono">${escHtml(node.file_path)}:${node.start_line}-${node.end_line}</div>
      ${node.signature ? `<pre style="max-height:76px;font-size:11px">${escHtml(node.signature)}</pre>` : ""}
      <div id="gxDetailWaveBox"></div>
      <div id="gxDetailRelations" class="meta">Chargement des relations…</div>`;

    if (hasWave) {
      this.renderWaveSummary(this.wavefront.report);
    }

    const project = this.getProject();
    if (!project) return;
    try {
      const [callersRes, calleesRes] = await Promise.all([
        this.api(`/v1/projects/${encodeURIComponent(project)}/graph/callers?symbol=${encodeURIComponent(node.name)}&limit=18`),
        this.api(`/v1/projects/${encodeURIComponent(project)}/graph/callees?symbol=${encodeURIComponent(node.name)}&limit=18`),
      ]);
      if (this.selectedId !== node.id) return;

      const callers = callersRes.callers || [];
      const callees = calleesRes.callees || [];
      for (const rel of callers) {
        if (rel.symbol && this.nodeById.has(rel.symbol.id) && rel.symbol.id !== node.id) {
          this.ensureEdge(rel.symbol.id, node.id, rel.edge_kind || "calls");
        }
      }
      for (const rel of callees) {
        if (rel.symbol && this.nodeById.has(rel.symbol.id) && rel.symbol.id !== node.id) {
          this.ensureEdge(node.id, rel.symbol.id, rel.edge_kind || "calls");
        }
      }

      const relBox = document.getElementById("gxDetailRelations");
      if (!relBox) return;
      const renderRelList = (list, emptyTxt) =>
        list.length
          ? list
              .map((r) => {
                const nm = r.symbol?.name || r.target_name || "?";
                const repo = r.symbol?.repo_id || "";
                const badge = r.edge_kind || "calls";
                return `<div class="gx-mini-item" data-gx-jump-name="${escHtml(nm)}" data-gx-jump-repo="${escHtml(repo)}">
                  <span class="mono" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escHtml(nm)}</span>
                  <span class="badge">${escHtml(badge)}</span>
                </div>`;
              })
              .join("")
          : `<div class="meta">${emptyTxt}</div>`;

      relBox.innerHTML = `
        <div class="gx-sec-title">Appelants (${callers.length})</div>
        <div class="gx-rel-list">${renderRelList(callers, "Aucun appelant détecté")}</div>
        <div class="gx-sec-title">Appelés (${callees.length})</div>
        <div class="gx-rel-list">${renderRelList(callees, "Aucune cible appelée")}</div>`;
    } catch (err) {
      const relBox = document.getElementById("gxDetailRelations");
      if (relBox) relBox.textContent = `Erreur relations : ${err.message}`;
    }
  }

  renderWaveSummary(rep) {
    const box = document.getElementById("gxDetailWaveBox");
    if (!box || !rep) return;
    const repos = (rep.summary_by_repo || [])
      .map(
        (r) =>
          `<span class="badge" title="Appelants ↑ • dépendances ↓ • tests ✓">${escHtml(r.repo_id)} ↑${r.upstream_count} ↓${r.downstream_count} ✓${r.test_count}</span>`
      )
      .join(" ");
    const hopGroups = [1, 2, 3].map((h) => {
      const items = (rep.upstream || []).filter((u) => u.hop === h);
      if (!items.length) return "";
      return `<p class="xp-note" style="margin-top:4px"><strong>Niveau ${h}</strong> (${items.length}) : ${items
        .slice(0, 6)
        .map((x) => `<a href="#" data-gx-jump-id="${x.symbol.id}" style="color:var(--accent)">${escHtml(x.symbol.name)}</a>`)
        .join(", ")}${items.length > 6 ? "…" : ""}</p>`;
    }).join("");

    box.innerHTML = `
      <div class="item-card" style="padding:8px;margin-top:4px;border-color:var(--accent)">
        <div class="between">
          <strong style="font-size:11.5px">Onde d'impact (profondeur ${rep.max_depth})</strong>
          <span class="badge ok">${plural((rep.tests || []).length, "test", "tests")}</span>
        </div>
        <div class="row" style="margin-top:4px">${repos}</div>
        ${hopGroups}
      </div>`;
  }

  ensureEdge(src, dst, kind) {
    if (!this.adj.has(src)) this.adj.set(src, new Set());
    if (!this.adj.has(dst)) this.adj.set(dst, new Set());
    if (!this.adj.get(src).has(dst)) {
      this.edges.push({ source: src, target: dst, kind, isCross: false });
      this.adj.get(src).add(dst);
      this.adj.get(dst).add(src);
      let sList = this.incidentEdgesByNode.get(src);
      if (!sList) {
        sList = [];
        this.incidentEdgesByNode.set(src, sList);
      }
      sList.push({ otherId: dst, isCross: false, kind });
      let dList = this.incidentEdgesByNode.get(dst);
      if (!dList) {
        dList = [];
        this.incidentEdgesByNode.set(dst, dList);
      }
      dList.push({ otherId: src, isCross: false, kind });
      this.gpuDirty = true;
    }
  }

  async reindexRepo(repoId, btn) {
    const project = this.getProject();
    if (!project || !repoId) return;
    if (btn) btn.disabled = true;
    try {
      // V1.9.0 : le serveur répond tout de suite avec un job ; l'avancement arrive par le flux SSE
      // et le graphe se recharge à la fin du job.
      const job = await this.api(`/v1/projects/${encodeURIComponent(project)}/graph/reindex`, {
        method: "POST",
        body: JSON.stringify({ repo_id: repoId }),
      });
      this.toast(job.already_running
        ? `Une réindexation est déjà en cours (${job.job_id})`
        : `Réindexation de « ${repoId} » lancée`, job.already_running ? "info" : "ok");
      this.onReindexed();
    } catch (err) {
      this.toast(err.message, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async reindexAll() {
    const project = this.getProject();
    if (!project) return;
    const btn = document.getElementById("gxBtnReindexAll");
    if (btn) btn.disabled = true;
    try {
      const job = await this.api(`/v1/projects/${encodeURIComponent(project)}/graph/reindex`, {
        method: "POST",
        body: JSON.stringify({ all: true }),
      });
      this.toast(job.already_running
        ? `Une réindexation est déjà en cours (${job.job_id})`
        : `Réindexation de ${plural((job.repo_ids || []).length, "dépôt", "dépôts")} lancée`, job.already_running ? "info" : "ok");
      this.onReindexed();
    } catch (err) {
      this.toast(err.message, "err");
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  exportJson() {
    if (!this.data) return;
    const visNodes = this.nodes.filter((n) => this.isNodeVisible(n));
    const visIds = new Set(visNodes.map((n) => n.id));
    const visEdges = this.edges.filter((e) => visIds.has(e.source) && visIds.has(e.target));
    const payload = {
      exported_at: new Date().toISOString(),
      project_id: this.data.project_id,
      revision: this.data.revision,
      communities: this.data.communities,
      bridges: this.data.bridges,
      nodes: visNodes,
      edges: visEdges,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `trimtab-graph-v14-${this.data.project_id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    this.toast(`Graphe exporté (${plural(visNodes.length, "nœud", "nœuds")}, ${plural(visEdges.length, "arête", "arêtes")})`, "ok");
  }

  zoomToFit() {
    const vis = this.nodes.filter((n) => this.isNodeVisible(n));
    if (!vis.length) {
      this.cam2d = { x: 0, y: 0, zoom: 1, tx: 0, ty: 0, tzoom: 1, flying: false };
      this.cam3d.tcx = 0;
      this.cam3d.tcy = 0;
      this.cam3d.tcz = 0;
      this.cam3d.tdist = 620;
      this.cam3d.flying = true;
      return;
    }
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const n of vis) {
      if (n.x < minX) minX = n.x;
      if (n.x > maxX) maxX = n.x;
      if (n.y < minY) minY = n.y;
      if (n.y > maxY) maxY = n.y;
    }
    const w = this.width || 800;
    const h = this.height || 520;
    // La légende et l'aide posées au bas de la scène restent libres.
    const foot = Math.min(h * 0.3, document.querySelector("#gxRoot .gx-overlay-foot")?.offsetHeight || 0);

    if (this.settings.mode === "2d") {
      const spanX = Math.max(80, maxX - minX + 120);
      const spanY = Math.max(80, maxY - minY + 120);
      // Plancher égal à celui de la molette : sur un petit écran, tout le graphe doit tenir dans la scène.
      const z = Math.min(2.2, Math.max(0.06, Math.min(w / spanX, (h - foot) / spanY) * 0.88));
      this.cam2d.tx = (minX + maxX) * 0.5;
      this.cam2d.ty = (minY + maxY) * 0.5 + foot / (2 * z);
      this.cam2d.tzoom = z;
      this.cam2d.flying = true;
    } else {
      // 3D : silhouette vue sous l'angle courant, ajustée au rectangle resté libre.
      const flat = new Float32Array(vis.length * 3);
      vis.forEach((n, i) => {
        flat[i * 3] = n.x;
        flat[i * 3 + 1] = n.y;
        flat[i * 3 + 2] = n.z || 0;
      });
      const fit = fitOrbitCamera(flat, this.cam3d.yaw, this.cam3d.pitch, Math.min(w, h) * 0.95, {
        cx: 0,
        cy: -foot * 0.5,
        halfW: w * 0.5 - 56,
        halfH: (h - foot) * 0.5 - 44,
      });
      this.cam3d.tcx = fit.cx;
      this.cam3d.tcy = fit.cy;
      this.cam3d.tcz = fit.cz;
      this.cam3d.tdist = Math.min(2600, Math.max(260, fit.dist));
      this.cam3d.flying = true;
    }
  }

  stepPhysics() {
    if (this.alpha < 0.004 && !this.draggingNode) return;
    const nodes = this.nodes;
    const nLen = nodes.length;
    if (nLen === 0) return;

    // Au-delà de 4000 nœuds : amortissement rapide borné en temps (< 6 ms) pour garder 60 fps
    const largeGraph = nLen > 4000;
    if (largeGraph && this.alpha < 0.08 && !this.draggingNode) {
      this.alpha = 0;
      return;
    }

    const is3d = this.settings.mode === "3d";
    const repStrength = 190 * (this.settings.repulsion || 1.0);
    const linkDist = this.settings.linkDistance || 68;
    const centerK = 0.014 * (this.settings.centerForce || 0.2);
    const clusterK = 0.024;
    const damping = 0.78;
    const dt = Math.min(1, this.alpha + 0.12);

    const cellSize = Math.max(64, linkDist * 1.35);
    const grid = new Map();
    const stride = largeGraph ? Math.max(1, Math.floor(nLen / 2500)) : 1;
    for (let i = 0; i < nLen; i += stride) {
      const n = nodes[i];
      if (!this.isNodeVisible(n)) continue;
      const key = `${Math.floor(n.x / cellSize)},${Math.floor(n.y / cellSize)}`;
      let bucket = grid.get(key);
      if (!bucket) {
        bucket = [];
        grid.set(key, bucket);
      }
      if (bucket.length < 32) bucket.push(n);
    }

    // Portée de répulsion = une cellule, soit la distance que le voisinage 3 × 3 couvre dans toutes les
    // directions. Plus loin, des voisins manqueraient selon l'axe et les nœuds s'aligneraient en quadrillage.
    const maxCellDistSq = cellSize * cellSize;
    for (let i = 0; i < nLen; i++) {
      const a = nodes[i];
      if (!this.isNodeVisible(a) || a.fx != null) continue;
      const gx = Math.floor(a.x / cellSize);
      const gy = Math.floor(a.y / cellSize);
      let fx = 0, fy = 0, fz = 0;

      if (!largeGraph || i % stride === 0) {
        for (let dx = -1; dx <= 1; dx++) {
          for (let dy = -1; dy <= 1; dy++) {
            const bucket = grid.get(`${gx + dx},${gy + dy}`);
            if (!bucket) continue;
            for (let j = 0; j < bucket.length; j++) {
              const b = bucket[j];
              if (b.id === a.id) continue;
              const rx = a.x - b.x;
              const ry = a.y - b.y;
              const rz = is3d ? a.z - b.z : 0;
              const dSq = rx * rx + ry * ry + rz * rz + 18;
              if (dSq > maxCellDistSq) continue;
              const f = repStrength / dSq;
              fx += rx * f;
              fy += ry * f;
              if (is3d) fz += rz * f;
            }
          }
        }
      }

      const anchor = this.repoAnchors.get(a.repo_id);
      if (anchor) {
        fx += ((is3d ? anchor.x3 : anchor.x) - a.x) * clusterK;
        fy += ((is3d ? anchor.y3 : anchor.y) - a.y) * clusterK;
        if (is3d) fz += (anchor.z3 - a.z) * clusterK;
      }
      fx += -a.x * centerK;
      fy += -a.y * centerK;
      if (is3d) fz += -a.z * centerK;

      a.vx = (a.vx + fx * dt) * damping;
      a.vy = (a.vy + fy * dt) * damping;
      if (is3d) a.vz = (a.vz + fz * dt) * damping;
    }

    const kEdge = 0.042 * dt;
    const edgeStep = largeGraph ? Math.max(1, Math.floor(this.edges.length / 8000)) : 1;
    for (let i = 0; i < this.edges.length; i += edgeStep) {
      const e = this.edges[i];
      const s = this.nodeById.get(e.source);
      const t = this.nodeById.get(e.target);
      if (!s || !t || !this.isNodeVisible(s) || !this.isNodeVisible(t)) continue;
      const dx = t.x - s.x;
      const dy = t.y - s.y;
      const dz = is3d ? t.z - s.z : 0;
      const dist = Math.sqrt(dx * dx + dy * dy + dz * dz) || 1;
      const pull = ((dist - linkDist) / dist) * kEdge;
      if (s.fx == null) {
        s.vx += dx * pull;
        s.vy += dy * pull;
        if (is3d) s.vz += dz * pull;
      }
      if (t.fx == null) {
        t.vx -= dx * pull;
        t.vy -= dy * pull;
        if (is3d) t.vz -= dz * pull;
      }
    }

    const maxStep = 24;
    for (let i = 0; i < nLen; i++) {
      const n = nodes[i];
      if (!this.isNodeVisible(n)) continue;
      if (n.fx != null) {
        n.x = n.fx;
        n.y = n.fy;
        if (is3d && n.fz != null) n.z = n.fz;
        n.vx = 0;
        n.vy = 0;
        n.vz = 0;
      } else {
        n.x += Math.max(-maxStep, Math.min(maxStep, n.vx));
        n.y += Math.max(-maxStep, Math.min(maxStep, n.vy));
        if (is3d) n.z += Math.max(-maxStep, Math.min(maxStep, n.vz));
      }
    }

    this.alpha *= largeGraph ? 0.91 : 0.985;
    this.syncGpuPositions();
  }

  syncGpuPositions() {
    if (!this.renderer || this.gpuDirty) {
      this.gpuDirty = true;
      return;
    }
    const nLen = this.nodes.length;
    if (this.posArr && this.posArr.length === nLen * 3) {
      for (let i = 0; i < nLen; i++) {
        const n = this.nodes[i];
        this.posArr[i * 3] = n.x;
        this.posArr[i * 3 + 1] = n.y;
        this.posArr[i * 3 + 2] = n.z;
      }
      this.renderer.updatePositions(this.posArr);
      this.rebuildBaseEdgeGpuBuffer();
      this.rebuildFocusEdgeGpuBuffer();
      this.refreshGroupCentroids();
    }
  }

  /** Pré-calcule les centroïdes 3D par dépôt ou communauté hors boucle frame (D015). */
  refreshGroupCentroids() {
    const byRepo = this.settings.lens === "repo";
    const acc = new Map();
    for (let i = 0; i < this.nodes.length; i++) {
      const n = this.nodes[i];
      if (!this.isNodeVisible(n)) continue;
      const gid = byRepo ? n.repo_id : n.community_id;
      let cc = acc.get(gid);
      if (!cc) {
        cc = {
          gid,
          x: 0,
          y: 0,
          z: 0,
          count: 0,
          label: byRepo ? n.repo_id : this.communityLabel(n.community_id),
          colorKey: byRepo ? `repo:${n.repo_id}` : `comm:${n.community_id}`,
        };
        acc.set(gid, cc);
      }
      cc.x += n.x;
      cc.y += n.y;
      cc.z += n.z;
      cc.count += 1;
    }
    const list = [];
    for (const cc of acc.values()) {
      if (cc.count === 0) continue;
      cc.x /= cc.count;
      cc.y /= cc.count;
      cc.z /= cc.count;
      list.push(cc);
    }
    list.sort((a, b) => b.count - a.count);
    this.cachedGroupCentroids = list;
  }

  /** Remplit en place colArr/radArr/ringArr sans réallouer de tableaux (O(N) rapide au survol). */
  fillNodeVisualBuffers() {
    const nLen = this.nodes.length;
    if (this.colArr.length !== nLen * 4) this.colArr = new Float32Array(nLen * 4);
    if (this.radArr.length !== nLen) this.radArr = new Float32Array(nLen);
    if (this.ringArr.length !== nLen) this.ringArr = new Float32Array(nLen);

    const colArr = this.colArr;
    const radArr = this.radArr;
    const ringArr = this.ringArr;

    const focusId = this.hoveredId ?? this.selectedId;
    const focusNeighbors = focusId != null ? this.adj.get(focusId) || null : null;
    const hasSearch = this.liveSearch.length > 0;

    for (let i = 0; i < nLen; i++) {
      const n = this.nodes[i];
      if (!this.isNodeVisible(n)) {
        colArr[i * 4 + 3] = 0.0;
        radArr[i] = 0.0;
        ringArr[i] = 0.0;
        continue;
      }

      const style = this.nodeStyle(n);
      let alpha = style.alpha;
      let colorCss = style.color;
      let ring = 0.0;

      const isSel = n.id === this.selectedId;
      const isHov = n.id === this.hoveredId;
      const isSem = this.semanticHitIds.has(n.id);
      const isNb = focusNeighbors ? focusNeighbors.has(n.id) : false;

      if (this.wavefront) {
        const hop = this.wavefront.hopById.get(n.id);
        const dir = this.wavefront.dirById.get(n.id);
        if (hop != null) {
          alpha = 1.0;
          if (dir === "root") {
            colorCss = "#ffffff";
            ring = 1.0;
          } else if (dir === "test") {
            colorCss = "#22c55e";
            ring = 2.0;
          } else if (dir === "upstream") {
            colorCss = hop === 1 ? "#f97316" : hop === 2 ? "#ef4444" : "#fb7185";
            ring = 1.0;
          } else {
            colorCss = "#38bdf8";
            ring = 1.0;
          }
        } else {
          alpha = 0.08;
        }
      } else {
        if (focusId != null && !isSel && !isHov && !isNb) alpha = Math.min(alpha, 0.10);
        if (hasSearch && !this.isNodeSearchMatch(n) && !isSel && !isHov) alpha = Math.min(alpha, 0.10);
        if (isSel || isHov || n.fx != null) ring = 1.0;
        if (isSem) ring = 2.0;
      }

      const rgba = parseColorToRgba(colorCss, alpha);
      colArr[i * 4] = rgba[0];
      colArr[i * 4 + 1] = rgba[1];
      colArr[i * 4 + 2] = rgba[2];
      colArr[i * 4 + 3] = rgba[3];

      const baseR = (3.2 + Math.min(7.8, Math.log1p(n.degree) * 1.85)) * style.scale;
      radArr[i] = isSel || isHov ? baseR * 1.32 : isNb && focusId != null ? baseR * 1.12 : baseR;
      ringArr[i] = ring;
    }
  }

  rebuildGpuBuffers() {
    if (!this.renderer) return;
    const nLen = this.nodes.length;
    if (this.posArr.length !== nLen * 3) this.posArr = new Float32Array(nLen * 3);
    for (let i = 0; i < nLen; i++) {
      const n = this.nodes[i];
      this.posArr[i * 3] = n.x;
      this.posArr[i * 3 + 1] = n.y;
      this.posArr[i * 3 + 2] = n.z;
    }
    this.fillNodeVisualBuffers();
    this.renderer.setNodes(nLen, this.posArr, this.colArr, this.radArr, this.ringArr);
    this.rebuildBaseEdgeGpuBuffer();
    this.rebuildFocusEdgeGpuBuffer();
    this.refreshGroupCentroids();
    this.gpuDirty = false;
    this.focusDirty = false;
  }

  /** Chemin rapide au survol/sélection : ne reconstruit jamais les 60k arêtes de fond. */
  updateFocusGpuBuffers() {
    if (!this.renderer) return;
    if (this.posArr.length !== this.nodes.length * 3) {
      this.rebuildGpuBuffers();
      return;
    }
    this.fillNodeVisualBuffers();
    this.renderer.updateNodeVisuals(this.colArr, this.radArr, this.ringArr);
    this.rebuildFocusEdgeGpuBuffer();
    this.focusDirty = false;
  }

  rebuildBaseEdgeGpuBuffer() {
    if (!this.renderer) return;
    const light = isLightTheme();
    const is3d = this.settings.mode === "3d";
    const nLen = this.nodes.length;
    // En 3D sur grands graphes (> 3000 nœuds), segments directs propres pour éviter tout pincement/éventail central
    const useBundle = Boolean(this.settings.edgeBundling) && (!is3d || nLen <= 3000);

    // Calcule les vrais centroïdes 3D des communautés et dépôts visibles
    const commCenters = new Map();
    const repoCenters = new Map();
    if (useBundle) {
      const accC = new Map();
      const accR = new Map();
      for (let i = 0; i < nLen; i++) {
        const n = this.nodes[i];
        if (!this.isNodeVisible(n)) continue;
        let ac = accC.get(n.community_id);
        if (!ac) {
          ac = { x: 0, y: 0, z: 0, cnt: 0 };
          accC.set(n.community_id, ac);
        }
        ac.x += n.x;
        ac.y += n.y;
        ac.z += n.z;
        ac.cnt += 1;

        let ar = accR.get(n.repo_id);
        if (!ar) {
          ar = { x: 0, y: 0, z: 0, cnt: 0 };
          accR.set(n.repo_id, ar);
        }
        ar.x += n.x;
        ar.y += n.y;
        ar.z += n.z;
        ar.cnt += 1;
      }
      for (const [cid, a] of accC.entries()) {
        commCenters.set(cid, { x: a.x / a.cnt, y: a.y / a.cnt, z: a.z / a.cnt });
      }
      for (const [rid, a] of accR.entries()) {
        repoCenters.set(rid, { x: a.x / a.cnt, y: a.y / a.cnt, z: a.z / a.cnt });
      }
    }

    // Calibrage d'opacité adaptatif à la densité : empêche toute saturation en nappe opaque sur 31k nœuds
    const edgeTotal = this.edges.length;
    const densityScale = edgeTotal > 20000 ? 0.28 : edgeTotal > 6000 ? 0.48 : edgeTotal > 1500 ? 0.72 : 1.0;
    const baseAlpha = Math.max(0.035, (light ? 0.24 : 0.20) * densityScale);

    const crossTotal = this.crossEdges.length;
    const crossDensity = crossTotal > 800 ? 0.24 : crossTotal > 250 ? 0.45 : 0.75;
    const isBridgeLens = this.settings.lens === "bridges";
    const crossAlpha = isBridgeLens
      ? Math.max(0.14, 0.50 * crossDensity)
      : Math.max(0.04, 0.20 * crossDensity);

    const baseCol = parseColorToRgba(light ? "#64748b" : "#475569", baseAlpha);
    const crossCol = parseColorToRgba("#f472b6", crossAlpha);

    const segsPos = [];
    const segsCol = [];

    const pushSeg = (ax, ay, az, bx, by, bz, col) => {
      segsPos.push(ax, ay, az, bx, by, bz);
      segsCol.push(col[0], col[1], col[2], col[3], col[0], col[1], col[2], col[3]);
    };

    const maxEdges = Math.min(edgeTotal, nLen > 12000 ? 32000 : 45000);
    const edgeStep = edgeTotal > maxEdges ? Math.max(1, Math.floor(edgeTotal / maxEdges)) : 1;
    for (let i = 0; i < edgeTotal; i += edgeStep) {
      const e = this.edges[i];
      const a = this.nodeById.get(e.source);
      const b = this.nodeById.get(e.target);
      if (!a || !b || !this.isNodeVisible(a) || !this.isNodeVisible(b)) continue;
      if (useBundle && a.community_id !== b.community_id && segsPos.length < 210000) {
        const ca = commCenters.get(a.community_id);
        const cb = commCenters.get(b.community_id);
        const wp = computeClusterWaypoints3d(a.x, a.y, a.z, b.x, b.y, b.z, ca, cb, 0.28);
        if (wp) {
          pushSeg(a.x, a.y, a.z, wp[0], wp[1], wp[2], baseCol);
          pushSeg(wp[0], wp[1], wp[2], wp[3], wp[4], wp[5], baseCol);
          pushSeg(wp[3], wp[4], wp[5], b.x, b.y, b.z, baseCol);
          continue;
        }
      }
      pushSeg(a.x, a.y, a.z, b.x, b.y, b.z, baseCol);
    }

    // Ponts inter-dépôts : jamais de pincement central (0,0) ; opacité maîtrisée & échantillonnage propre
    const maxCross = isBridgeLens ? 1500 : nLen > 10000 ? 600 : 1200;
    const crossStep = crossTotal > maxCross ? Math.max(1, Math.floor(crossTotal / maxCross)) : 1;
    for (let i = 0; i < crossTotal; i += crossStep) {
      const ce = this.crossEdges[i];
      const a = this.nodeById.get(ce.source);
      const b = this.nodeById.get(ce.target);
      if (!a || !b || !this.isNodeVisible(a) || !this.isNodeVisible(b)) continue;
      if (useBundle && segsPos.length < 240000) {
        const ra = repoCenters.get(a.repo_id);
        const rb = repoCenters.get(b.repo_id);
        const wp = computeClusterWaypoints3d(a.x, a.y, a.z, b.x, b.y, b.z, ra, rb, 0.30);
        if (wp) {
          pushSeg(a.x, a.y, a.z, wp[0], wp[1], wp[2], crossCol);
          pushSeg(wp[0], wp[1], wp[2], wp[3], wp[4], wp[5], crossCol);
          pushSeg(wp[3], wp[4], wp[5], b.x, b.y, b.z, crossCol);
          continue;
        }
      }
      pushSeg(a.x, a.y, a.z, b.x, b.y, b.z, crossCol);
    }

    this.renderer.setEdges(
      segsPos.length / 3,
      new Float32Array(segsPos),
      new Float32Array(segsCol)
    );
  }

  /** Construit le mini-buffer des seules arêtes directes du nœud focalisé ou de l'onde d'impact (O(degré)). */
  rebuildFocusEdgeGpuBuffer() {
    if (!this.renderer) return;
    const segsPos = [];
    const segsCol = [];
    const pushSeg = (ax, ay, az, bx, by, bz, col) => {
      segsPos.push(ax, ay, az, bx, by, bz);
      segsCol.push(col[0], col[1], col[2], col[3], col[0], col[1], col[2], col[3]);
    };

    if (this.wavefront) {
      const upCol = parseColorToRgba("#f97316", 0.78);
      const downCol = parseColorToRgba("#38bdf8", 0.72);
      const testCol = parseColorToRgba("#22c55e", 0.82);
      for (const we of this.wavefront.waveEdges || []) {
        const a = this.nodeById.get(we.source);
        const b = this.nodeById.get(we.target);
        if (!a || !b || !this.isNodeVisible(a) || !this.isNodeVisible(b)) continue;
        const dirA = this.wavefront.dirById.get(a.id);
        const dirB = this.wavefront.dirById.get(b.id);
        const col =
          dirA === "test" || dirB === "test"
            ? testCol
            : dirA === "upstream" || dirB === "upstream"
              ? upCol
              : downCol;
        pushSeg(a.x, a.y, a.z, b.x, b.y, b.z, col);
      }
      this.renderer.setFocusEdges(
        segsPos.length / 3,
        new Float32Array(segsPos),
        new Float32Array(segsCol)
      );
      return;
    }

    const focusId = this.hoveredId ?? this.selectedId;
    if (focusId == null) {
      this.renderer.setFocusEdges(0, EMPTY_F32, EMPTY_F32);
      return;
    }
    const focusNode = this.nodeById.get(focusId);
    if (!focusNode || !this.isNodeVisible(focusNode)) {
      this.renderer.setFocusEdges(0, EMPTY_F32, EMPTY_F32);
      return;
    }

    const incident = this.incidentEdgesByNode.get(focusId) || [];
    const totalInc = incident.length;
    if (totalInc === 0) {
      this.renderer.setFocusEdges(0, EMPTY_F32, EMPTY_F32);
      return;
    }

    // Opacité maîtrisée même sur un super-hub (ex. `new`, `get`) + plafond net à 240 liens directs
    const localAlpha = totalInc > 90 ? 0.34 : totalInc > 30 ? 0.56 : 0.86;
    const crossAlpha = totalInc > 90 ? 0.42 : totalInc > 30 ? 0.64 : 0.90;
    const localCol = parseColorToRgba("#38bdf8", localAlpha);
    const crossCol = parseColorToRgba("#f472b6", crossAlpha);

    const maxDraw = Math.min(totalInc, 240);
    const step = totalInc > maxDraw ? Math.max(1, Math.floor(totalInc / maxDraw)) : 1;
    for (let i = 0; i < totalInc; i += step) {
      const item = incident[i];
      const other = this.nodeById.get(item.otherId);
      if (!other || !this.isNodeVisible(other)) continue;
      pushSeg(
        focusNode.x,
        focusNode.y,
        focusNode.z,
        other.x,
        other.y,
        other.z,
        item.isCross ? crossCol : localCol
      );
    }

    this.renderer.setFocusEdges(
      segsPos.length / 3,
      new Float32Array(segsPos),
      new Float32Array(segsCol)
    );
  }

  stepCamera() {
    if (this.cam2d.flying) {
      this.cam2d.x += (this.cam2d.tx - this.cam2d.x) * 0.16;
      this.cam2d.y += (this.cam2d.ty - this.cam2d.y) * 0.16;
      this.cam2d.zoom += (this.cam2d.tzoom - this.cam2d.zoom) * 0.16;
      if (
        Math.abs(this.cam2d.tx - this.cam2d.x) < 0.4 &&
        Math.abs(this.cam2d.ty - this.cam2d.y) < 0.4 &&
        Math.abs(this.cam2d.tzoom - this.cam2d.zoom) < 0.004
      ) {
        this.cam2d.flying = false;
      }
    }
    if (this.cam3d.flying) {
      this.cam3d.cx += (this.cam3d.tcx - this.cam3d.cx) * 0.15;
      this.cam3d.cy += (this.cam3d.tcy - this.cam3d.cy) * 0.15;
      this.cam3d.cz += (this.cam3d.tcz - this.cam3d.cz) * 0.15;
      this.cam3d.dist += (this.cam3d.tdist - this.cam3d.dist) * 0.15;
      if (
        Math.abs(this.cam3d.tcx - this.cam3d.cx) < 0.4 &&
        Math.abs(this.cam3d.tcy - this.cam3d.cy) < 0.4 &&
        Math.abs(this.cam3d.tdist - this.cam3d.dist) < 0.5
      ) {
        this.cam3d.flying = false;
      }
    }
  }

  worldToScreen2d(wx, wy) {
    return {
      sx: (wx - this.cam2d.x) * this.cam2d.zoom + this.width * 0.5,
      sy: (wy - this.cam2d.y) * this.cam2d.zoom + this.height * 0.5,
    };
  }

  screenToWorld2d(sx, sy) {
    return {
      wx: (sx - this.width * 0.5) / this.cam2d.zoom + this.cam2d.x,
      wy: (sy - this.height * 0.5) / this.cam2d.zoom + this.cam2d.y,
    };
  }

  project3d(wx, wy, wz) {
    const dx = wx - this.cam3d.cx;
    const dy = wy - this.cam3d.cy;
    const dz = wz - this.cam3d.cz;
    const cy = Math.cos(this.cam3d.yaw);
    const sy = Math.sin(this.cam3d.yaw);
    const cp = Math.cos(this.cam3d.pitch);
    const sp = Math.sin(this.cam3d.pitch);
    const x1 = dx * cy - dz * sy;
    const z1 = dx * sy + dz * cy;
    const y2 = dy * cp - z1 * sp;
    const z2 = dy * sp + z1 * cp;
    const fov = Math.min(this.width || 800, this.height || 520) * 0.95;
    const zCam = z2 + this.cam3d.dist;
    if (zCam < 20) return null;
    const scale = fov / zCam;
    return { sx: this.width * 0.5 + x1 * scale, sy: this.height * 0.5 + y2 * scale, scale, depth: zCam };
  }

  draw(ts) {
    if (!this.renderer || !this.width || !this.height) return;
    const light = isLightTheme();
    if (this._lastLight !== light) {
      this._lastLight = light;
      this.gpuDirty = true;
    }
    if (this.gpuDirty) {
      this.rebuildGpuBuffers();
    } else if (this.focusDirty) {
      this.updateFocusGpuBuffers();
    }

    const is3d = this.settings.mode === "3d";
    const lod = computeLodLevel(this.settings.lod, this.cam2d.zoom, is3d, this.cam3d.dist);
    const focusId = this.hoveredId ?? this.selectedId;
    let baseEdgeAlphaScale = 1.0;
    if (this.wavefront) {
      baseEdgeAlphaScale = 0.03;
    } else if (focusId != null) {
      // Sur grands graphes : masquer totalement le bruit de fond au survol pour ne montrer que les liens directs
      baseEdgeAlphaScale = this.nodes.length > 2500 ? 0.0 : 0.09;
    } else if (this.nodes.length > 8000) {
      baseEdgeAlphaScale = lod === "macro" ? 0.55 : lod === "meso" ? 0.82 : 1.0;
    }

    const camState = {
      is3d,
      cam2d: this.cam2d,
      cam3d: this.cam3d,
      nodeScale: this.settings.nodeScale || 1.0,
      baseEdgeAlphaScale,
      bgRgb: light ? [0.961, 0.961, 0.969] : [0.039, 0.039, 0.051],
      bgHex: light ? "#f5f5f7" : "#0a0a0d",
    };
    this.renderer.render(camState);
    this.drawOverlay(ts, light, is3d);
    this.updateFps(ts, is3d);
  }

  updateFps(ts, is3d) {
    this.fpsStats.frames += 1;
    if (ts - this.fpsStats.lastTs >= 600) {
      const elapsed = Math.max(1, ts - this.fpsStats.lastTs);
      this.fpsStats.fps = Math.round((this.fpsStats.frames * 1000) / elapsed);
      this.fpsStats.frames = 0;
      this.fpsStats.lastTs = ts;
      const lod = computeLodLevel(this.settings.lod, this.cam2d.zoom, is3d, this.cam3d.dist);
      const badge = document.getElementById("gxPerfBadge");
      if (badge) {
        const eng = this.renderer?.backend?.toUpperCase() || "2D";
        badge.textContent = `${eng} • ${this.fpsStats.fps} fps • LOD ${lod.toUpperCase()}`;
      }
    }
  }

  drawOverlay(ts, light, is3d) {
    if (!this.overlayCtx) return;
    const ctx = this.overlayCtx;
    ctx.save();
    ctx.scale(this.dpr, this.dpr);
    ctx.clearRect(0, 0, this.width, this.height);

    const lod = computeLodLevel(this.settings.lod, this.cam2d.zoom, is3d, this.cam3d.dist);
    const fg = light ? "#1d1d1f" : "#f5f5f7";
    const muted = light ? "#6e6e73" : "#98989f";
    const pillBg = light ? "rgba(255,255,255,0.88)" : "rgba(22,22,26,0.88)";

    // Pré-calcule cos/sin caméra une seule fois par frame (au lieu de 124k appels/frame sur 31k nœuds)
    const cyCam = Math.cos(this.cam3d.yaw);
    const syCam = Math.sin(this.cam3d.yaw);
    const cpCam = Math.cos(this.cam3d.pitch);
    const spCam = Math.sin(this.cam3d.pitch);
    const fov = Math.min(this.width || 800, this.height || 520) * 0.95;
    const hw = this.width * 0.5;
    const hh = this.height * 0.5;

    const projXYZ = (wx, wy, wz) => {
      if (!is3d) {
        return {
          sx: (wx - this.cam2d.x) * this.cam2d.zoom + hw,
          sy: (wy - this.cam2d.y) * this.cam2d.zoom + hh,
          scale: this.cam2d.zoom,
        };
      }
      const dx = wx - this.cam3d.cx;
      const dy = wy - this.cam3d.cy;
      const dz = wz - this.cam3d.cz;
      const x1 = dx * cyCam - dz * syCam;
      const z1 = dx * syCam + dz * cyCam;
      const y2 = dy * cpCam - z1 * spCam;
      const z2 = dy * spCam + z1 * cpCam;
      const zCam = z2 + this.cam3d.dist;
      if (zCam < 20) return null;
      const sc = fov / zCam;
      return { sx: hw + x1 * sc, sy: hh + y2 * sc, scale: sc, depth: zCam };
    };
    const projNode = (n) => projXYZ(n.x, n.y, n.z);

    // 1. Enveloppes convexes douces par communauté ou dépôt (2D Macro/Méso uniquement)
    if (!is3d && this.settings.showHulls && lod !== "micro") {
      const byRepo = this.settings.lens === "repo";
      const commPts = new Map();
      const step = this.nodes.length > 6000 ? Math.max(1, Math.floor(this.nodes.length / 4000)) : 1;
      for (let i = 0; i < this.nodes.length; i += step) {
        const n = this.nodes[i];
        if (!this.isNodeVisible(n)) continue;
        const p = projNode(n);
        if (!p || p.sx < -80 || p.sx > this.width + 80 || p.sy < -80 || p.sy > this.height + 80) continue;
        const gid = byRepo ? n.repo_id : n.community_id;
        let arr = commPts.get(gid);
        if (!arr) {
          arr = [];
          commPts.set(gid, arr);
        }
        if (arr.length < 280) arr.push([p.sx, p.sy]);
      }
      for (const cc of this.cachedGroupCentroids) {
        const pts = commPts.get(cc.gid);
        if (!pts || pts.length < 4) continue;
        const hull = computeSmoothHull(pts, 16);
        if (hull.length < 3) continue;
        const col = deterministicColor(cc.colorKey, light);
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(hull[0][0], hull[0][1]);
        for (let i = 1; i < hull.length; i++) ctx.lineTo(hull[i][0], hull[i][1]);
        ctx.closePath();
        ctx.fillStyle = col;
        ctx.globalAlpha = light ? 0.055 : 0.065;
        ctx.fill();
        ctx.strokeStyle = col;
        ctx.globalAlpha = light ? 0.24 : 0.26;
        ctx.lineWidth = 1.2;
        ctx.stroke();
        ctx.restore();
      }
    }

    // 2. Onde d'impact animée (Blast-Radius Wavefront)
    if (this.wavefront) {
      const root = this.nodeById.get(this.wavefront.rootId);
      if (root) {
        const rp = projNode(root);
        if (rp) {
          const elapsed = ((ts - this.wavefront.startTs) / 1000) % 2.4;
          for (let ring = 0; ring < 3; ring++) {
            const phase = (elapsed - ring * 0.45 + 2.4) % 2.4;
            const r = phase * 110;
            const alpha = Math.max(0, 0.72 - phase * 0.3);
            ctx.save();
            ctx.strokeStyle = ring === 0 ? "#38bdf8" : "#f97316";
            ctx.globalAlpha = alpha;
            ctx.lineWidth = 2.0;
            ctx.beginPath();
            ctx.arc(rp.sx, rp.sy, r, 0, Math.PI * 2);
            ctx.stroke();
            ctx.restore();
          }
        }
      }
    }

    // 3. Labels LOD sans collision AABB exacte
    const grid = new LabelCollisionGrid(this.width, this.height, 92, 20);
    const focusId = this.hoveredId ?? this.selectedId;
    const focusNode = focusId != null ? this.nodeById.get(focusId) : null;

    const drawNodePill = (p, label, borderColor, isPrimary) => {
      ctx.save();
      ctx.font = isPrimary
        ? "600 11.5px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
        : "11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
      const tw = ctx.measureText(label).width + 12;
      const th = isPrimary ? 20 : 17;
      let lx = p.sx + 10;
      if (lx + tw > this.width - 8) lx = Math.max(8, p.sx - tw - 10);
      const ly = Math.max(16, Math.min(this.height - 12, p.sy + 3));
      if (isPrimary) {
        grid.forcePlace(lx, ly, tw, th, 4);
      } else if (!grid.tryPlace(lx, ly, tw, th, 4)) {
        ctx.restore();
        return;
      }
      ctx.fillStyle = pillBg;
      ctx.strokeStyle = borderColor;
      ctx.lineWidth = isPrimary ? 1.5 : 1.0;
      ctx.beginPath();
      ctx.roundRect(lx, ly - th * 0.7, tw, th, 6);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = fg;
      ctx.textAlign = "left";
      ctx.fillText(label, lx + 6, ly);
      ctx.restore();
    };

    // 3a. En mode survol / sélection : pilule prioritaire du nœud focalisé + voisins directs uniquement
    if (focusNode && this.isNodeVisible(focusNode)) {
      const fp = projNode(focusNode);
      if (fp && fp.sx > -20 && fp.sx < this.width + 20 && fp.sy > -20 && fp.sy < this.height + 20) {
        drawNodePill(fp, clip(focusNode.name, 34), this.nodeStyle(focusNode).color, true);
      }
      const nbSet = this.adj.get(focusId);
      if (nbSet && nbSet.size > 0) {
        const neighbors = [];
        for (const nid of nbSet) {
          const nb = this.nodeById.get(nid);
          if (nb && this.isNodeVisible(nb)) neighbors.push(nb);
        }
        neighbors.sort((a, b) => b.degree - a.degree);
        for (const nb of neighbors.slice(0, 14)) {
          const np = projNode(nb);
          if (!np || np.sx < 10 || np.sx > this.width - 30 || np.sy < 14 || np.sy > this.height - 14) continue;
          drawNodePill(np, clip(nb.name, 26), this.nodeStyle(nb).color, false);
        }
      }
    }

    // 3b. Badges dépôts / communautés (atténués pendant un survol, jamais empilés sur le nœud focalisé)
    if (lod === "macro" || lod === "meso") {
      ctx.font = "600 11.5px Inter, system-ui, sans-serif";
      const badgeAlpha = focusNode ? 0.42 : 0.94;
      for (const cc of this.cachedGroupCentroids.slice(0, 16)) {
        const cp = projXYZ(cc.x, cc.y, cc.z);
        if (!cp) continue;
        const cx = cp.sx;
        const cy = cp.sy;
        if (cx < 24 || cx > this.width - 24 || cy < 20 || cy > this.height - 20) continue;
        const txt = `${cc.label} (${cc.count})`;
        const tw = ctx.measureText(txt).width + 16;
        // La pastille reste entière dans la scène quand son territoire touche un bord.
        const lx = Math.min(Math.max(cx, tw * 0.5 + 6), this.width - tw * 0.5 - 6);
        if (!grid.tryPlace(lx - tw * 0.5, cy, tw, 22, 6)) continue;
        const col = deterministicColor(cc.colorKey, light);
        ctx.save();
        ctx.globalAlpha = badgeAlpha;
        ctx.fillStyle = pillBg;
        ctx.strokeStyle = col;
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.roundRect(lx - tw * 0.5, cy - 11, tw, 20, 9);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = fg;
        ctx.textAlign = "center";
        ctx.fillText(txt, lx, cy + 3);
        ctx.restore();
      }
    }

    // 3c. Labels des hubs / résultats de recherche (hors mode survol pour éviter la pollution `new`/`get`)
    if (!focusNode && this.settings.labelsOnZoom && (lod !== "macro" || this.liveSearch || this.semanticHitIds.size > 0)) {
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
      const minDeg = lod === "micro" ? 3 : this.nodes.length > 8000 ? 28 : 14;
      const priorityNodes = [];
      for (let i = 0; i < this.nodes.length; i++) {
        const n = this.nodes[i];
        if (!this.isNodeVisible(n)) continue;
        if (
          this.semanticHitIds.has(n.id) ||
          (this.liveSearch && this.isNodeSearchMatch(n)) ||
          n.degree >= minDeg
        ) {
          priorityNodes.push(n);
        }
      }
      priorityNodes.sort((a, b) => {
        const aSem = this.semanticHitIds.has(a.id) ? 1 : 0;
        const bSem = this.semanticHitIds.has(b.id) ? 1 : 0;
        if (aSem !== bSem) return bSem - aSem;
        return b.degree - a.degree;
      });

      const haloCol = light ? "rgba(245,245,247,0.90)" : "rgba(10,10,13,0.88)";
      for (const n of priorityNodes.slice(0, 42)) {
        const p = projNode(n);
        if (!p || p.sx < 10 || p.sx > this.width - 40 || p.sy < 14 || p.sy > this.height - 14) continue;
        const lbl = clip(n.name, 26);
        const tw = ctx.measureText(lbl).width + 8;
        const lx = p.sx + 8;
        const ly = p.sy + 3;
        if (!grid.tryPlace(lx, ly, tw, 16, 4)) continue;
        ctx.lineWidth = 3;
        ctx.strokeStyle = haloCol;
        ctx.strokeText(lbl, lx, ly);
        ctx.fillStyle = fg;
        ctx.fillText(lbl, lx, ly);
      }
    }

    if (this.nodes.length === 0) {
      ctx.fillStyle = muted;
      ctx.font = "13px Inter, system-ui, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText(
        "Aucun symbole visible — ajustez les filtres ou lancez une ré-indexation.",
        this.width * 0.5,
        this.height * 0.5
      );
    }

    ctx.restore();
  }

  canvasCoords(e) {
    const rect = this.canvasWrap.getBoundingClientRect();
    return { x: e.clientX - rect.left, y: e.clientY - rect.top };
  }

  hitTest(mx, my) {
    if (!this.renderer) return null;
    const idx = this.renderer.hitTest(mx, my, {
      is3d: this.settings.mode === "3d",
      cam2d: this.cam2d,
      cam3d: this.cam3d,
      nodeScale: this.settings.nodeScale || 1.0,
    });
    return idx >= 0 ? this.nodes[idx] || null : null;
  }

  onPointerDown(e) {
    const pos = this.canvasCoords(e);
    if (e.pointerType === "touch" && this.pinch.down(e.pointerId, pos)) {
      // Deuxième doigt : le glisser en cours laisse la place au pincement.
      this.pointerDown = false;
      this.draggingNode = null;
      this.pointerMode = null;
      this.cam2d.flying = false;
      this.cam3d.flying = false;
      return;
    }
    this.pointerDown = true;
    this.movedSinceDown = false;
    this.lastPtr = pos;
    this.downPtr = pos;
    this.cam2d.flying = false;
    this.cam3d.flying = false;

    const hit = this.hitTest(pos.x, pos.y);
    if (hit && e.button === 0) {
      this.draggingNode = hit;
      this.pointerMode = "node";
      this.canvasWrap.style.cursor = "grabbing";
    } else if (this.settings.mode === "3d") {
      this.pointerMode = e.button === 2 || e.shiftKey ? "pan3d" : "orbit";
      this.canvasWrap.style.cursor = "grabbing";
    } else {
      this.pointerMode = "pan2d";
      this.canvasWrap.style.cursor = "grabbing";
    }
  }

  onPointerMove(e) {
    if (!this.canvasWrap) return;
    const rect = this.canvasWrap.getBoundingClientRect();
    const inside =
      e.clientX >= rect.left &&
      e.clientX <= rect.right &&
      e.clientY >= rect.top &&
      e.clientY <= rect.bottom;
    const pos = { x: e.clientX - rect.left, y: e.clientY - rect.top };

    if (e.pointerType === "touch") {
      const gesture = this.pinch.move(e.pointerId, pos);
      if (gesture) {
        // Le milieu des doigts entraîne la vue, leur écartement zoome autour de ce milieu.
        this.panBy(gesture.dx, gesture.dy);
        this.zoomAt(gesture, gesture.scale);
        return;
      }
      // Pas de survol au doigt : seul un glisser en cours est suivi.
      if (this.pinch.active || !this.pointerDown) return;
    }

    if (!this.pointerDown) {
      if (!inside || e.target.closest?.(".gx-detail-drawer")) {
        if (this.hoveredId != null) {
          this.hoveredId = null;
          this.focusDirty = true;
        }
        this.hideTooltip();
        return;
      }
      const hit = this.hitTest(pos.x, pos.y);
      const nextHov = hit ? hit.id : null;
      if (nextHov !== this.hoveredId) {
        this.hoveredId = nextHov;
        this.focusDirty = true;
      }
      this.canvasWrap.style.cursor = hit ? "pointer" : "grab";
      if (hit) this.showTooltip(hit, pos.x, pos.y);
      else this.hideTooltip();
      return;
    }

    const dx = pos.x - this.lastPtr.x;
    const dy = pos.y - this.lastPtr.y;
    // Un doigt tremble plus qu'une souris : le seuil qui distingue un toucher d'un glisser s'élargit.
    const slop = e.pointerType === "touch" ? 10 : 4;
    if (Math.hypot(pos.x - this.downPtr.x, pos.y - this.downPtr.y) > slop) {
      this.movedSinceDown = true;
    }
    this.lastPtr = pos;

    if (this.pointerMode === "node" && this.draggingNode) {
      if (this.settings.mode === "2d") {
        const w = this.screenToWorld2d(pos.x, pos.y);
        this.draggingNode.x = w.wx;
        this.draggingNode.y = w.wy;
        this.draggingNode.fx = w.wx;
        this.draggingNode.fy = w.wy;
      } else {
        const fov = Math.min(this.width || 800, this.height || 520) * 0.95;
        const k = this.cam3d.dist / fov;
        const cy = Math.cos(this.cam3d.yaw);
        const sy = Math.sin(this.cam3d.yaw);
        this.draggingNode.x += dx * k * cy;
        this.draggingNode.z -= dx * k * sy;
        this.draggingNode.y += dy * k;
        this.draggingNode.fx = this.draggingNode.x;
        this.draggingNode.fy = this.draggingNode.y;
        this.draggingNode.fz = this.draggingNode.z;
      }
      this.alpha = Math.max(this.alpha, 0.28);
      this.syncGpuPositions();
    } else if (this.pointerMode === "pan2d" || this.pointerMode === "pan3d") {
      this.panBy(dx, dy);
    } else if (this.pointerMode === "orbit") {
      this.cam3d.yaw += dx * 0.0075;
      this.cam3d.pitch = Math.max(-1.45, Math.min(1.45, this.cam3d.pitch + dy * 0.0075));
    }
  }

  /** Déplace la vue de (dx, dy) pixels d'écran, en 2D comme en 3D. */
  panBy(dx, dy) {
    if (this.settings.mode === "2d") {
      this.cam2d.x -= dx / this.cam2d.zoom;
      this.cam2d.y -= dy / this.cam2d.zoom;
      return;
    }
    const k = this.cam3d.dist * 0.0014;
    const cy = Math.cos(this.cam3d.yaw);
    const sy = Math.sin(this.cam3d.yaw);
    this.cam3d.cx -= dx * k * cy;
    this.cam3d.cz += dx * k * sy;
    this.cam3d.cy -= dy * k;
  }

  onPointerUp(e) {
    if (e.pointerType === "touch") this.pinch.up(e.pointerId);
    if (!this.pointerDown) return;
    if (this.pointerMode === "node" && this.draggingNode && !this.movedSinceDown) {
      this.focusNodeById(this.draggingNode.id);
    }
    this.pointerDown = false;
    this.draggingNode = null;
    this.pointerMode = null;
    if (this.canvasWrap) this.canvasWrap.style.cursor = "grab";
  }

  onDoubleClick(e) {
    const pos = this.canvasCoords(e);
    const hit = this.hitTest(pos.x, pos.y);
    if (hit && hit.fx != null) {
      hit.fx = null;
      hit.fy = null;
      hit.fz = null;
      this.alpha = Math.max(this.alpha, 0.35);
      this.toast(`Position de « ${hit.name} » libérée`, "info");
    }
  }

  onWheel(e) {
    e.preventDefault();
    this.zoomAt(this.canvasCoords(e), e.deltaY < 0 ? 1.13 : 0.885);
  }

  /** Zoom d'un facteur donné autour d'un point de la scène (molette, ou pincement à deux doigts). */
  zoomAt(pos, factor) {
    if (this.settings.mode === "2d") {
      const before = this.screenToWorld2d(pos.x, pos.y);
      this.cam2d.zoom = Math.max(0.06, Math.min(10.0, this.cam2d.zoom * factor));
      const after = this.screenToWorld2d(pos.x, pos.y);
      this.cam2d.x += before.wx - after.wx;
      this.cam2d.y += before.wy - after.wy;
      this.cam2d.flying = false;
    } else {
      this.cam3d.dist = Math.max(80, Math.min(3600, this.cam3d.dist / factor));
      this.cam3d.flying = false;
    }
  }

  showTooltip(n, x, y) {
    if (!this.tooltip) return;
    this.tooltip.style.display = "block";
    const maxL = Math.max(8, (this.width || 600) - 298);
    const maxT = Math.max(8, (this.height || 400) - 96);
    this.tooltip.style.left = `${Math.max(8, Math.min(maxL, x + 14))}px`;
    this.tooltip.style.top = `${Math.max(8, Math.min(maxT, y - 10))}px`;
    const incCount = (this.incidentEdgesByNode.get(n.id) || []).length;
    this.tooltip.innerHTML = `
      <div class="mono"><strong>${escHtml(n.name)}</strong></div>
      <div class="meta">${escHtml(n.repo_id)} • ${escHtml(n.kind)} • ${escHtml(n.language)} • ${plural(n.degree, "lien", "liens")}${incCount ? ` (${fmtNum(incCount)} affichés)` : ""}</div>
      <div class="meta">${escHtml(this.communityLabel(n.community_id))}</div>
      <div class="meta mono">${escHtml(n.file_path)}:${n.start_line}</div>`;
  }

  hideTooltip() {
    if (this.tooltip) this.tooltip.style.display = "none";
  }
}

if (typeof window !== "undefined") {
  window.TrimtabGraphExplorer = ObsidianGraphExplorer;
}
