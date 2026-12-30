/* Memtwo Frontend Workbench: Icon-First Minimalist UI */

const _svg = (body, cls = "", sz = 14) =>
  `<svg class="${cls}" width="${sz}" height="${sz}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;

const ICONS = {
  play: _svg(`<polygon points="6 4 20 12 6 20 6 4"/>`),
  pause: _svg(`<rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/>`),
  check: _svg(`<polyline points="20 6 9 17 4 12"/>`),
  alert: _svg(`<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>`),
  help: _svg(`<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>`),
  xCircle: _svg(`<circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/>`),
  stop: _svg(`<rect x="6" y="6" width="12" height="12" rx="2"/>`),
  clock: _svg(`<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>`),
  spinner: _svg(`<path d="M21 12a9 9 0 1 1-6.219-8.56"/>`, "ico-spin"),
  refresh: _svg(`<polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>`),
  eye: _svg(`<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>`),
  copy: _svg(`<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>`),
  download: _svg(`<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>`),
  globe: _svg(`<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>`),
  fileText: _svg(`<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>`),
  sliders: _svg(`<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>`),
  userCheck: _svg(`<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><polyline points="17 11 19 13 23 9"/>`),
  reset: _svg(`<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><polyline points="3 3 3 8 8 8"/>`),
  layers: _svg(`<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>`),
  plus: _svg(`<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>`),
  minus: _svg(`<line x1="5" y1="12" x2="19" y2="12"/>`),
  zap: _svg(`<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>`),
  save: _svg(`<path d="M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z"/><polyline points="17 21 17 13 7 13 7 21"/><polyline points="7 3 7 8 15 8"/>`),
  x: _svg(`<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>`, "", 12),
};

const ROLE_COLORS = {
  SCOUT: "#38bdf8",
  BUILDER: "#818cf8",
  FALSIFIER: "#f87171",
  REFINER: "#fbbf24",
  ARBITER: "#34d399",
  REPORTER: "#c084fc",
};

const DIM_SHORT_ZH = {
  bounds: "算术边界",
  lifetime: "生命周期",
  state_atomicity: "状态原子性",
  type_aliasing: "类型重入",
};

const state = {
  meta: null,
  settings: null,
  scans: [],
  activeScanId: null,
  detail: null,
  view: "vulns", // "vulns" | "codewiki" | "workflow" | "overview" | "api"
  overviewRoleFilter: "all",
  overviewStatusFilter: "all",
  overviewSortBy: "total_tokens",
  overviewTaskLimit: 100,
  verdictFilter: "all",
  vulnSearch: "",
  wikiSubTab: "cards", // "cards" | "units"
  selectedFindingId: null,
  activeSource: null,
  openAction: null, // null | "followup" | "review"
  selectedNodeId: "SCOUT",
  selectedTaskSession: null,
  dagPan: { x: 20, y: 24, scale: 0.85 },
  nodePositions: {},
  _isDraggingDag: false,
  _hoveringRoleBar: false,
  _isComposingSearch: false,
  lastDetailFingerprint: "",
  lastCodeCache: { key: "", html: "", highlightStart: 1 },
  uploadMode: "zip",
  uploadedRepo: null,
  pollTimer: null,
  reportLang: "zh",
};

try {
  const savedLang = localStorage.getItem("memtwo.reportLang");
  if (savedLang === "zh" || savedLang === "en") state.reportLang = savedLang;
} catch (_) {}

function setReportLang(lang) {
  state.reportLang = lang === "en" ? "en" : "zh";
  try { localStorage.setItem("memtwo.reportLang", state.reportLang); } catch (_) {}
}

function hasChineseReport(vr) {
  return Boolean(vr && String(vr.description_markdown_zh || "").trim());
}

function esc(v) {
  if (v === null || v === undefined) return "";
  return String(v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtNum(n) {
  const num = Number(n || 0);
  if (num >= 1e9) return `${(num / 1e9).toFixed(2)}B`;
  if (num >= 1e6) return `${(num / 1e6).toFixed(1)}M`;
  if (num >= 1000) return `${(num / 1000).toFixed(1)}k`;
  return String(num);
}

function fmtInt(n) {
  return Number(n || 0).toLocaleString("en-US");
}

function fmtDuration(sec) {
  const s = Math.max(0, Number(sec || 0));
  if (s < 60) return `${s.toFixed(1)}s`;
  const m = Math.floor(s / 60);
  const remS = Math.round(s % 60);
  if (m < 60) return `${m}m ${remS}s`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  if (h < 24) return `${h}h ${remM}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}

function fmtCacheRate(cached, tracked) {
  const tr = Number(tracked || 0);
  if (tr <= 0) {
    return { text: "-", cls: "cache-na", pct: null, tip: "历史任务未采集缓存指标，新运行任务自动统计" };
  }
  const c = Math.min(Math.max(0, Number(cached || 0)), tr);
  const pct = (100 * c) / tr;
  const cls = pct >= 70 ? "cache-hi" : pct >= 40 ? "cache-mid" : "cache-lo";
  return { text: `${pct.toFixed(1)}%`, cls, pct, tip: `缓存命中 ${fmtNum(c)} / ${fmtNum(tr)} prompt tok` };
}

function fmtShortTime(iso) {
  if (!iso) return "-";
  try {
    const dt = new Date(iso);
    if (Number.isNaN(dt.getTime())) return iso.slice(0, 16);
    const pad = (x) => String(x).padStart(2, "0");
    return `${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())} ${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
  } catch (_) {
    return String(iso).slice(0, 16);
  }
}

async function api(url, opts = {}) {
  const headers = opts.body instanceof FormData ? {} : { "Content-Type": "application/json" };
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 40000);
  try {
    const resp = await fetch(url, {
      ...opts,
      headers: { ...headers, ...(opts.headers || {}) },
      signal: ctrl.signal,
    });
    if (!resp.ok) {
      let msg = `HTTP ${resp.status}`;
      try {
        const err = await resp.json();
        msg = err.detail || JSON.stringify(err);
      } catch (_) {}
      throw new Error(msg);
    }
    return await resp.json();
  } catch (err) {
    if (err && err.name === "AbortError") {
      throw new Error(`请求超时 (${Math.round((opts.timeoutMs || 40000) / 1000)}s)，大仓库解压/索引仍可能在进行中，请稍候重试或改用本地路径。`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

function verdictMeta(v) {
  if (v === "supported_risk") return { cls: "pill-risk", dot: "dot-risk", text: "已确认漏洞", icon: ICONS.alert, hl: "hl" };
  if (v === "excluded_on_path") return { cls: "pill-safe", dot: "dot-safe", text: "已排除", icon: ICONS.check, hl: "hl-safe" };
  return { cls: "pill-warn", dot: "dot-warn", text: "待确认", icon: ICONS.help, hl: "hl-warn" };
}

function scanStatusMeta(detail) {
  const status = detail.scan.status;
  const unfinished = detail.overview?.unfinished_tasks_count || 0;
  if (detail.worker_active) return { cls: "pill-accent", dot: "dot-accent", text: "运行中", icon: ICONS.spinner };
  if (detail.worker_error) return { cls: "pill-risk", dot: "dot-risk", text: "异常停止", icon: ICONS.xCircle };
  if (status === "running") return { cls: "pill-warn", dot: "dot-warn", text: "已中断", icon: ICONS.pause };
  if (status === "paused") return { cls: "pill-warn", dot: "dot-warn", text: "已暂停", icon: ICONS.pause };
  if (status === "completed" && unfinished > 0) {
    return { cls: "pill-warn", dot: "dot-warn", text: `已完成 (${unfinished} 未结)`, icon: ICONS.alert };
  }
  if (status === "completed") return { cls: "pill-safe", dot: "dot-safe", text: "已完成", icon: ICONS.check };
  if (status === "budget_exhausted") return { cls: "pill-warn", dot: "dot-warn", text: "预算停止", icon: ICONS.stop };
  if (status === "failed") return { cls: "pill-risk", dot: "dot-risk", text: "失败", icon: ICONS.xCircle };
  return { cls: "pill-risk", dot: "dot-risk", text: status, icon: ICONS.xCircle };
}

function taskStatusMeta(status) {
  if (status === "completed") return { cls: "pill-safe", color: "var(--safe)", text: "已完成", icon: ICONS.check };
  if (status === "running") return { cls: "pill-accent", color: "var(--accent)", text: "运行中", icon: ICONS.spinner };
  if (status === "failed") return { cls: "pill-risk", color: "var(--risk)", text: "失败", icon: ICONS.xCircle };
  if (status === "paused") return { cls: "pill-warn", color: "var(--warn)", text: "已暂停", icon: ICONS.pause };
  if (status === "pending") return { cls: "pill-warn", color: "var(--warn)", text: "等待中", icon: ICONS.clock };
  return { cls: "", color: "var(--text-muted)", text: status || "空闲", icon: ICONS.clock };
}

function formatVersionTag(version) {
  const raw = String(version || "").trim();
  if (!raw) return "";
  return /^[vV]/.test(raw) ? raw : `v${raw}`;
}

function applyProductVersion() {
  const meta = state.meta || {};
  const tag = formatVersionTag(meta.version);
  const product = String(meta.product || "Memtwo").trim() || "Memtwo";
  const badge = document.getElementById("brandVersion");
  if (badge) {
    if (tag) {
      badge.textContent = tag;
      badge.style.display = "";
      badge.title = `${product} ${tag}`;
    } else {
      badge.style.display = "none";
    }
  }
  const brand = document.querySelector(".brand");
  if (brand && tag) {
    brand.title = `${product} ${tag} · CEGAR Memory Safety Audit`;
  }
  if (tag) {
    document.title = `${product} ${tag}`;
  }
}

async function boot() {
  bindNavbarAndModal();
  try {
    state.meta = await api("/api/meta");
    applyProductVersion();
    state.settings = state.meta.settings;
    if (state.settings && state.settings.max_prompt_context_tokens) {
      document.getElementById("inpPromptCap").value = state.settings.max_prompt_context_tokens;
    }
    if (state.settings && state.settings.max_session_context_tokens && document.getElementById("inpSessionCap")) {
      document.getElementById("inpSessionCap").value = state.settings.max_session_context_tokens;
    }
    populatePresets();
    await loadScans(true);
  } catch (err) {
    console.error(err);
  }
}

function populatePresets() {
  const sel = document.getElementById("selBuildPreset");
  const presets = (state.meta && state.meta.preset_build_configs) || [];
  sel.innerHTML =
    `<option value="">标准默认配置 (自动探测运行时公理)</option>` +
    presets.map((p, i) => `<option value="${i}">${esc(p.config_id)}</option>`).join("");
}

function applyPreset(idx) {
  if (idx === null || idx === undefined || Number.isNaN(idx)) {
    document.getElementById("inpConfigId").value = "default";
    document.getElementById("inpTarget").value = "";
    document.getElementById("inpDefines").value = "{}";
    document.getElementById("inpUnknown").value = "";
    return;
  }
  const p = ((state.meta && state.meta.preset_build_configs) || [])[idx];
  if (!p) return;
  document.getElementById("inpConfigId").value = p.config_id || "default";
  document.getElementById("inpTarget").value = p.target || "";
  document.getElementById("inpDefines").value = JSON.stringify(p.defines || {});
  document.getElementById("inpUnknown").value = (p.unknown_conditions || []).join(", ");
}

function computeDetailFingerprint(d) {
  if (!d || !d.scan) return "";
  const sc = d.scan;
  const ov = d.overview || {};
  const tSig = (d.tasks || []).map((t) => `${t.task_id}:${t.status}:${t.attempt_count}`).join("|");
  const fSig = (d.findings || []).map((f) => `${f.finding_id}:${f.verdict}:${f.vuln_report ? f.vuln_report.updated_at : "0"}:${f.human_review ? f.human_review.status : ""}`).join("|");
  return [sc.scan_id, sc.status, String(d.worker_active), String(sc.elapsed_wall_seconds || 0), ov.contracts_count, ov.challenges_count, tSig, fSig].join("::");
}

function captureScrolls() {
  const saved = {};
  for (const s of [".vuln-list", ".vuln-detail-pane", "#embeddedCodeScroll", "#nodeDrawer", ".wiki-layout", ".overview-layout"]) {
    const el = document.querySelector(s);
    if (el) saved[s] = el.scrollTop;
  }
  return saved;
}

function restoreScrolls(saved) {
  if (!saved) return;
  for (const [s, top] of Object.entries(saved)) {
    const el = document.querySelector(s);
    if (el && typeof top === "number") el.scrollTop = top;
  }
}

async function loadScans(autoSelect = false, isPoll = false) {
  const data = await api("/api/scans");
  state.scans = data.scans || [];
  renderScanPicker();

  if (autoSelect && !state.activeScanId && state.scans.length > 0) {
    state.activeScanId = state.scans[0].scan_id;
    document.getElementById("scanSelect").value = state.activeScanId;
  }

  if (state.activeScanId && !(isPoll && state.view === "api")) {
    await loadActiveDetail(isPoll);
  } else if (!isPoll && !state.activeScanId) {
    renderWorkspace();
  }

  const anyActive = state.scans.some((s) => s.worker_active);
  if (anyActive && !state.pollTimer) {
    state.pollTimer = setInterval(() => loadScans(false, true), 2500);
  } else if (!anyActive && state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

function renderScanPicker() {
  const sel = document.getElementById("scanSelect");
  if (document.activeElement === sel) return;
  if (!state.scans.length) {
    sel.innerHTML = `<option value="">无扫描记录</option>`;
    return;
  }
  const html = state.scans
    .map((s) => {
      const vc = s.verdict_counts || {};
      return `<option value="${esc(s.scan_id)}">${esc(s.repo_id)} · ${esc(s.build_config_id)} (${vc.supported_risk || 0}/${vc.to_be_confirmed || 0})</option>`;
    })
    .join("");
  if (sel.innerHTML !== html) sel.innerHTML = html;
  if (state.activeScanId && sel.value !== state.activeScanId) sel.value = state.activeScanId;
}

async function loadActiveDetail(isPoll = false) {
  if (!state.activeScanId) return;
  const fresh = await api(`/api/scans/${encodeURIComponent(state.activeScanId)}`);
  const fp = computeDetailFingerprint(fresh);
  state.detail = fresh;
  updateNavbarStatus();

  if (isPoll) {
    if (fp === state.lastDetailFingerprint) return;
    if (state.view === "api" || state.openAction !== null || state._isDraggingDag || (state.view === "overview" && state._hoveringRoleBar)) {
      state.lastDetailFingerprint = fp;
      return;
    }
    state.lastDetailFingerprint = fp;
    const sc = captureScrolls();
    renderWorkspace();
    restoreScrolls(sc);
    return;
  }
  state.lastDetailFingerprint = fp;
  renderWorkspace();
}

function updateNavbarStatus() {
  const d = state.detail;
  const stEl = document.getElementById("navScanStatus");
  const btnPR = document.getElementById("btnPauseResume");
  const btnDel = document.getElementById("btnDeleteScan");
  if (!d) {
    stEl.style.display = "none";
    btnPR.style.display = "none";
    btnDel.style.display = "none";
    return;
  }
  btnDel.style.display = "inline-flex";
  const m = scanStatusMeta(d);
  stEl.style.display = "inline-flex";
  stEl.className = `pill pill-icon ${m.cls}`;
  stEl.title = m.text;
  stEl.setAttribute("aria-label", m.text);
  stEl.innerHTML = m.icon;

  if (d.worker_active) {
    btnPR.style.display = "inline-flex";
    btnPR.innerHTML = ICONS.pause;
    btnPR.title = "暂停";
    btnPR.setAttribute("aria-label", "暂停");
    btnPR.dataset.action = "pause";
  } else if (d.scan.status === "paused" || d.scan.status === "running") {
    btnPR.style.display = "inline-flex";
    btnPR.innerHTML = ICONS.play;
    btnPR.title = "继续";
    btnPR.setAttribute("aria-label", "继续");
    btnPR.dataset.action = "resume";
  } else {
    btnPR.style.display = "none";
  }
}

function renderWorkspace() {
  const root = document.getElementById("workspace");
  if (state.view === "api") {
    renderApiView(root);
    return;
  }
  if (state.view === "workflow") {
    renderWorkflowView(root);
    return;
  }
  if (!state.detail) {
    root.innerHTML = `
      <div class="empty-box">
        <div style="font-size:15px; font-weight:600; color:var(--text);">暂无审计记录</div>
        <button id="btnEmptyUpload" class="btn btn-primary" style="margin-top:4px;">${ICONS.plus}<span>新建审计</span></button>
      </div>
    `;
    const b = document.getElementById("btnEmptyUpload");
    if (b) b.addEventListener("click", openUploadModal);
    return;
  }
  if (state.view === "overview") {
    renderOverviewView(root);
    return;
  }
  if (state.view === "codewiki") {
    renderCodeWikiView(root);
    return;
  }
  renderVulnsView(root);
}

/* ==========================================================================
   VIEW 1: FINDINGS, ASSUME-GUARANTEE CONFLICTS & CEGAR DEBATE
   ========================================================================== */
function renderVulnsView(root) {
  const d = state.detail;
  const ov = d.overview;
  const vb = ov.verdict_breakdown || {};
  const allFindings = d.findings || [];

  const q = (state.vulnSearch || "").trim().toLowerCase();
  const matchesQuery = (f) => {
    if (!q) return true;
    const hay = `${f.finding_id || ""} ${f.contract_id || ""} ${f.challenge_id || ""} ${f.cwe_id || ""} ${f.title || ""} ${f.primary_symbol || ""} ${f.primary_file || ""} ${f.perturbation_kind || ""}`.toLowerCase();
    return hay.includes(q);
  };
  const filtered = allFindings.filter((f) => {
    if (state.verdictFilter !== "all" && f.verdict !== state.verdictFilter) return false;
    return matchesQuery(f);
  });
  const otherVerdictMatchCount =
    q && state.verdictFilter !== "all"
      ? allFindings.filter((f) => f.verdict !== state.verdictFilter && matchesQuery(f)).length
      : 0;

  if (filtered.length > 0 && !filtered.some((f) => f.finding_id === state.selectedFindingId)) {
    state.selectedFindingId = filtered[0].finding_id;
    state.activeSource = null;
    state.openAction = null;
  }
  const activeItem = filtered.find((f) => f.finding_id === state.selectedFindingId) || null;
  const reportItems = allFindings.filter((f) => f.vuln_report);
  const zhMissingCount = reportItems.filter((f) => !hasChineseReport(f.vuln_report)).length;

  root.innerHTML = `
    <div class="vuln-layout">
      <div class="summary-strip">
        <div class="stat-group">
          <div class="stat-item" title="已确认漏洞"><span class="stat-ico" style="color:var(--risk);">${ICONS.alert}</span><span class="stat-num" style="color:var(--risk);">${vb.supported_risk || 0}</span></div>
          <span class="stat-sep"></span>
          <div class="stat-item" title="待确认"><span class="stat-ico" style="color:var(--warn);">${ICONS.help}</span><span class="stat-num" style="color:var(--warn);">${vb.to_be_confirmed || 0}</span></div>
          <span class="stat-sep"></span>
          <div class="stat-item" title="已排除"><span class="stat-ico" style="color:var(--safe);">${ICONS.check}</span><span class="stat-num" style="color:var(--safe);">${vb.excluded_on_path || 0}</span></div>
          <span class="stat-sep"></span>
          <div class="stat-item" title="契约 / 公理 / 焦点单元"><span class="stat-ico" style="color:var(--text-secondary);">${ICONS.layers}</span><span class="stat-num">${ov.contracts_count}</span><span class="stat-label">/ ${ov.runtime_axioms_count} / ${ov.focus_units_count}</span></div>
        </div>
        <div style="display:flex; gap:6px; align-items:center;">
          <span class="pill pill-accent mono" title="平均开局 Prompt / 上限 (Tokens)">
            ${fmtNum(ov.avg_prompt_context_tokens)}/${fmtNum(ov.prompt_context_cap)}
          </span>
          <span class="mono" style="font-size:11px; color:var(--text-muted);" title="${esc(d.scan.git_commit)} · ${esc(d.scan.build_config_id)}">${esc(d.scan.git_commit.slice(0, 8))}</span>
          ${
            reportItems.length && zhMissingCount > 0
              ? `<button id="btnTranslateAll" class="btn btn-sm" title="批量中文化 (${zhMissingCount})">${ICONS.globe}<span>${zhMissingCount}</span></button>`
              : ""
          }
          <a class="btn btn-sm" href="/api/scans/${encodeURIComponent(d.scan.scan_id)}/export/markdown" target="_blank" title="导出 Markdown">${ICONS.download}<span>MD</span></a>
          <a class="btn btn-sm" href="/api/scans/${encodeURIComponent(d.scan.scan_id)}/export/json" target="_blank" title="导出 JSON">${ICONS.download}<span>JSON</span></a>
        </div>
      </div>

      <div class="vuln-split">
        <aside class="vuln-list-pane">
          <div class="list-search-wrap">
            <input id="inpVulnSearch" class="list-search mono" value="${esc(state.vulnSearch)}" placeholder="find_ID / 文件 / 函数 / CWE..." />
            ${state.vulnSearch ? `<button type="button" id="btnClearVulnSearch" class="list-search-clear" title="清空">${ICONS.x}</button>` : ""}
          </div>
          <div class="list-filters">
            ${[
              ["all", `<span>全部</span><span class="mono">${allFindings.length}</span>`, "全部"],
              ["supported_risk", `${ICONS.alert}<span class="mono">${vb.supported_risk || 0}</span>`, "已确认漏洞"],
              ["to_be_confirmed", `${ICONS.help}<span class="mono">${vb.to_be_confirmed || 0}</span>`, "待确认"],
              ["excluded_on_path", `${ICONS.check}<span class="mono">${vb.excluded_on_path || 0}</span>`, "已排除"],
            ]
              .map(([k, inner, tip]) => `<button class="filter-tab ${state.verdictFilter === k ? "active" : ""}" data-vf="${k}" title="${tip}">${inner}</button>`)
              .join("")}
          </div>
          <div class="vuln-list">
            ${
              filtered.length === 0
                ? `<div class="empty-box" style="padding:24px;">
                    <div>无匹配项</div>
                    ${otherVerdictMatchCount > 0 ? `<button type="button" id="btnSearchAllVerdicts" class="btn btn-sm" style="margin-top:4px;">全部状态中匹配 ${otherVerdictMatchCount} 项</button>` : ""}
                  </div>`
                : filtered
                    .map((f) => {
                      const vm = verdictMeta(f.verdict);
                      const sel = f.finding_id === state.selectedFindingId ? "active" : "";
                      const dimTxt = DIM_SHORT_ZH[f.dimension] || f.dimension;
                      const hr = f.human_review && f.human_review.status !== "unreviewed" ? f.human_review.status_zh : "";
                      const idMatched = Boolean(q && String(f.finding_id || "").toLowerCase().includes(q));
                      return `
                        <div class="vuln-row ${sel}" data-fid="${esc(f.finding_id)}" title="${esc(f.finding_id)}">
                          <div class="vuln-row-top">
                            <span class="vuln-row-title"><span class="dot ${vm.dot}"></span>${esc(f.cwe_id)} · ${esc(dimTxt)}</span>
                            <span class="pill pill-icon ${vm.cls}" title="${esc(vm.text)}">${vm.icon}</span>
                          </div>
                          ${idMatched ? `<div class="vuln-row-fid">${esc(f.finding_id)}</div>` : ""}
                          <div class="vuln-row-route">${esc(f.primary_symbol)} (${esc(f.perturbation_kind)})</div>
                          <div class="vuln-row-loc">
                            <span>${esc(f.primary_file)}:${f.primary_line}</span>
                            <span>${hr ? esc(hr) : f.vuln_report ? `<span class="stat-ico" title="含双语报告">${ICONS.fileText}</span>` : ""}</span>
                          </div>
                        </div>`;
                    })
                    .join("")
            }
          </div>
        </aside>
        <section id="vulnDetailPane" class="vuln-detail-pane"></section>
      </div>
    </div>
  `;

  const inpSearch = document.getElementById("inpVulnSearch");
  if (inpSearch) {
    const applySearch = (val, pos) => {
      state.vulnSearch = val;
      renderVulnsView(root);
      const next = document.getElementById("inpVulnSearch");
      if (next) {
        next.focus();
        try { next.setSelectionRange(pos, pos); } catch (_) {}
      }
    };
    inpSearch.addEventListener("compositionstart", () => { state._isComposingSearch = true; });
    inpSearch.addEventListener("compositionend", (e) => {
      state._isComposingSearch = false;
      applySearch(e.target.value, e.target.selectionStart || e.target.value.length);
    });
    inpSearch.addEventListener("input", (e) => {
      if (state._isComposingSearch) return;
      applySearch(e.target.value, e.target.selectionStart || 0);
    });
  }
  const btnClearSearch = document.getElementById("btnClearVulnSearch");
  if (btnClearSearch) {
    btnClearSearch.addEventListener("click", () => {
      state.vulnSearch = "";
      renderVulnsView(root);
      const next = document.getElementById("inpVulnSearch");
      if (next) next.focus();
    });
  }
  const btnSearchAll = document.getElementById("btnSearchAllVerdicts");
  if (btnSearchAll) {
    btnSearchAll.addEventListener("click", () => {
      state.verdictFilter = "all";
      renderVulnsView(root);
    });
  }
  root.querySelectorAll("[data-vf]").forEach((b) =>
    b.addEventListener("click", () => {
      state.verdictFilter = b.dataset.vf;
      renderVulnsView(root);
    })
  );
  root.querySelectorAll(".vuln-row").forEach((r) =>
    r.addEventListener("click", () => {
      state.selectedFindingId = r.dataset.fid;
      state.activeSource = null;
      state.openAction = null;
      renderVulnsView(root);
    })
  );
  const btnTrAll = document.getElementById("btnTranslateAll");
  if (btnTrAll) btnTrAll.addEventListener("click", (e) => triggerTranslateAll(e.currentTarget));

  if (activeItem) {
    renderFindingDetail(document.getElementById("vulnDetailPane"), activeItem);
  } else {
    document.getElementById("vulnDetailPane").innerHTML = `<div class="empty-box">暂无选中项</div>`;
  }
}

async function renderFindingDetail(container, f, { revealSource = false } = {}) {
  const vm = verdictMeta(f.verdict);
  const d = state.detail;
  const ctr = f.contract || {};
  const chal = f.challenge || {};
  const steps = chal.witness_steps || [];
  const rounds = chal.cegar_rounds || [];
  const vr = f.vuln_report || null;
  const hr = f.human_review || { status: "unreviewed", reviewer: "memory-auditor", note: "" };

  const unknownMacros = (d.scan.build_config && d.scan.build_config.unknown_conditions) || [];
  const defaultMacro = unknownMacros[0] || ctr.build_condition || "MEMTWO_HARDENED_GUARDS";

  const codeTarget = state.activeSource || {
    file_path: f.primary_file,
    start_line: Math.max(1, f.primary_line - 2),
    end_line: f.primary_line + 2,
    hl: vm.hl,
  };

  const witnessBarHtml = steps
    .map((ws, i) => {
      const isAct = codeTarget.file_path === ws.file_path && codeTarget.start_line <= ws.line && codeTarget.end_line >= ws.line;
      return `
        <button class="chain-step ${isAct ? "active" : ""}" data-cfile="${esc(ws.file_path)}" data-cline="${ws.line}" title="${esc(ws.state_effect)}">
          #${ws.step_index} [${esc(ws.phase)}] ${esc(ws.file_path.split("/").pop())}:${ws.line} (${esc(ws.symbol)})
        </button>
        ${i < steps.length - 1 ? `<span class="chain-sep">→</span>` : ""}
      `;
    })
    .join("");

  const cegarHtml = rounds.length
    ? `<div class="cegar-box">
        <div class="fact-k" style="margin:0;">CEGAR (${rounds.length})</div>
        ${rounds
          .map(
            (r) => `
          <div class="cegar-round role-${esc(r.actor_role)}">
            <div style="display:flex; justify-content:space-between; margin-bottom:2px;">
              <span class="mono" style="font-size:11px; font-weight:600; color:var(--text);">R${r.round_number} · ${esc(r.actor_role)}</span>
              <span class="pill" style="font-size:10.5px;">${esc(r.stance)}</span>
            </div>
            <div style="color:var(--text-secondary);">${esc(r.summary)}</div>
            ${r.blocking_guard_expr ? `<div class="mono" style="margin-top:4px; font-size:11px; color:var(--safe);">Guard: ${esc(r.blocking_guard_expr)}</div>` : ""}
          </div>`
          )
          .join("")}
      </div>`
    : "";

  const vrHasZh = hasChineseReport(vr);
  const reportLang = vrHasZh && state.reportLang === "zh" ? "zh" : "en";
  const isZh = reportLang === "zh";
  const vTitle = vr ? (isZh ? vr.title_zh || vr.title : vr.title) : "";
  const vAsset = vr ? (isZh ? vr.asset_zh || vr.asset : vr.asset) : "";
  const vReason = vr ? (isZh ? vr.weakness_primary_reason_zh || vr.weakness_primary_reason : vr.weakness_primary_reason) : "";
  const vDesc = vr ? (isZh ? vr.description_markdown_zh || vr.description_markdown : vr.description_markdown) : "";
  const vImpact = vr ? (isZh ? vr.impact_markdown_zh || vr.impact_markdown : vr.impact_markdown) : "";

  const reportHtml = vr
    ? `<div id="h1ReportCard" class="h1-report-card">
        <div class="h1-report-head">
          <div>
            <div style="display:flex; align-items:center; gap:8px;">
              <span class="fact-k" style="margin:0;">HackerOne Report</span>
              <span class="pill ${vr.cvss30_score >= 7.0 ? "pill-risk" : "pill-warn"}">CVSS ${esc(vr.cvss30_score)} · ${esc(vr.severity_rating)}</span>
            </div>
            <div class="h1-report-title">${esc(vTitle)}</div>
          </div>
          <div style="display:flex; gap:6px; flex-shrink:0;">
            <button id="btnCopyFullReport" class="btn btn-icon btn-primary" title="复制${isZh ? "中文" : "英文"}报告">${ICONS.copy}</button>
            <button id="btnRegenReport" class="btn btn-icon" title="重新生成报告">${ICONS.refresh}</button>
            <button id="btnTranslateReport" class="btn btn-icon" title="${vrHasZh ? "重新翻译" : "生成中文译文"}">${ICONS.globe}</button>
          </div>
        </div>
        <div class="h1-lang-tabs">
          <div class="h1-lang-switch">
            <button class="h1-lang-tab ${isZh ? "active" : ""}" data-rlang="zh" ${vrHasZh ? "" : "disabled"}>ZH</button>
            <button class="h1-lang-tab ${isZh ? "" : "active"}" data-rlang="en">EN</button>
          </div>
          <span class="h1-lang-meta">${vrHasZh ? esc(vr.translated_by || "REPORTER") : ""}</span>
        </div>
        ${vr.chinese_summary ? `<div class="h1-summary-banner">${esc(vr.chinese_summary)}</div>` : ""}
        <div class="h1-meta-grid">
          <div class="h1-meta-box">
            <div class="fact-k">Asset & CVSS</div>
            <div class="mono" style="font-size:12px; margin-bottom:4px;">${esc(vAsset)}</div>
            <div class="mono" style="font-size:11.5px; color:var(--accent);">${esc(vr.cvss30_vector)}</div>
          </div>
          <div class="h1-meta-box">
            <div class="fact-k">CWE</div>
            <div style="font-size:12px; font-weight:600;">${esc(vr.weakness_primary)}</div>
            ${vReason ? `<div class="h1-cwe-item">${esc(vReason)}</div>` : ""}
            ${(vr.weakness_candidates || [])
              .map((c, idx) => `<div class="h1-cwe-item">#${idx + 1} <span class="mono">${esc(c.cwe_id)}</span> (${esc(isZh ? c.name_zh || c.name : c.name)}) — ${esc(isZh ? c.reason_zh || c.reason : c.reason)}</div>`)
              .join("")}
          </div>
        </div>
        <div>
          <div class="h1-block-head">
            <span class="fact-k" style="margin:0;">Description</span>
            <button id="btnCopyDesc" class="btn btn-icon btn-ghost" title="复制描述">${ICONS.copy}</button>
          </div>
          <pre class="h1-md-pre">${esc(vDesc)}</pre>
        </div>
        <div>
          <div class="h1-block-head">
            <span class="fact-k" style="margin:0;">Impact</span>
            <button id="btnCopyImpact" class="btn btn-icon btn-ghost" title="复制影响">${ICONS.copy}</button>
          </div>
          <pre class="h1-md-pre">${esc(vImpact)}</pre>
        </div>
      </div>`
    : "";

  container.innerHTML = `<div class="vuln-detail-inner">
    <div class="detail-header">
      <div>
        <h2 class="detail-title">${esc(f.title)}</h2>
        <div class="detail-sub">
          <span class="pill pill-icon ${vm.cls}" title="${esc(vm.text)}">${vm.icon}</span>
          <button type="button" id="btnCopyFindingId" class="pill mono pill-copy" title="点击复制 Finding ID">${esc(f.finding_id)}</button>
          <span class="pill">${esc(f.cwe_id)} · ${esc(f.dimension_zh)}</span>
          <span class="pill">${esc(f.perturbation_zh)}</span>
          ${ctr.memory_object ? `<span class="pill mono">${esc(ctr.memory_object)}</span>` : ""}
          ${hr.status !== "unreviewed" ? `<span class="pill pill-accent">${esc(hr.status_zh)}</span>` : ""}
        </div>
      </div>
      <div style="display:flex; gap:6px; flex-shrink:0;">
        <button id="btnGenOrScrollReport" class="btn btn-icon ${vr ? "" : "btn-primary"}" title="${vr ? "查看报告" : "生成报告"}">${ICONS.fileText}</button>
        <button id="btnToggleFollowup" class="btn btn-icon" title="宏条件 CEGAR 重验">${ICONS.sliders}</button>
        <button id="btnToggleReview" class="btn btn-icon" title="人工复核">${ICONS.userCheck}</button>
      </div>
    </div>

    ${witnessBarHtml ? `<div class="chain-bar">${witnessBarHtml}</div>` : ""}

    <div class="facts-row">
      <div class="fact-card tone-guarantee">
        <div class="fact-k">Guarantee</div>
        <div class="fact-v">${esc(ctr.guarantee || "-")}</div>
        <div class="fact-sub">${esc(ctr.lifecycle_scope || "-")}</div>
      </div>
      <div class="fact-card tone-assumption">
        <div class="fact-k">Assumption</div>
        <div class="fact-v">${esc(ctr.assumption || "-")}</div>
        <div class="fact-sub">${esc((ctr.active_guards || []).join(", ") || "-")}</div>
      </div>
      <div class="fact-card tone-trigger">
        <div class="fact-k">Trigger</div>
        <div class="fact-v">${esc(chal.perturbation_trigger || f.falsifier_stance)}</div>
        <div class="fact-sub">${esc(chal.trust_boundary_entry || f.primary_symbol)}</div>
      </div>
    </div>

    ${
      state.openAction === "followup"
        ? `<div class="action-panel">
            <div class="form-grid">
              <div class="field">
                <label>构建宏覆盖 (JSON)</label>
                <input id="inpHitlDef" class="mono" value='{"${esc(defaultMacro)}": 1}' />
              </div>
              <div class="field">
                <label>快捷切换</label>
                <div style="display:flex; gap:6px;">
                  <button type="button" class="btn btn-sm js-qmacro" data-v="0">${esc(defaultMacro)}=0</button>
                  <button type="button" class="btn btn-sm js-qmacro" data-v="1">${esc(defaultMacro)}=1</button>
                </div>
              </div>
              <div class="field full" style="margin-bottom:4px;">
                <label>补充证伪/反驳追问 (可选)</label>
                <input id="inpHitlQ" placeholder="留空则按新宏定义重新执行 CEGAR 守卫核查与独立裁决" />
              </div>
            </div>
            <div style="display:flex; justify-content:flex-end; gap:8px; margin-top:8px;">
              <button id="btnRunLocalReverify" class="btn btn-sm">当前扫描局部 CEGAR 重验</button>
              <button id="btnRunForkScan" class="btn btn-sm btn-primary">分叉为新构建配置扫描</button>
            </div>
          </div>`
        : ""
    }

    ${
      state.openAction === "review"
        ? `<div class="action-panel">
            <div class="form-grid">
              <div class="field">
                <label>人工裁决</label>
                <select id="selHrStatus">
                  <option value="confirmed_risk" ${hr.status === "confirmed_risk" ? "selected" : ""}>人工确认漏洞</option>
                  <option value="confirmed_safe" ${hr.status === "confirmed_safe" ? "selected" : ""}>人工确认安全</option>
                  <option value="needs_fix" ${hr.status === "needs_fix" ? "selected" : ""}>已转修复单</option>
                  <option value="accepted_gap" ${hr.status === "accepted_gap" ? "selected" : ""}>已知缺口归档</option>
                </select>
              </div>
              <div class="field">
                <label>复核人</label>
                <input id="inpHrUser" value="${esc(hr.reviewer || "memory-auditor")}" />
              </div>
              <div class="field full" style="margin-bottom:4px;">
                <label>复核备注</label>
                <input id="inpHrNote" value="${esc(hr.note || "")}" placeholder="填写复核结论或补丁 PR 编号" />
              </div>
            </div>
            <div style="display:flex; justify-content:flex-end; margin-top:8px;">
              <button id="btnSaveReview" class="btn btn-sm btn-primary">保存复核</button>
            </div>
          </div>`
        : ""
    }

    ${cegarHtml}

    <div class="code-box">
      <div class="code-box-head">
        <span>${esc(codeTarget.file_path)}</span>
        <span>@ ${esc(d.scan.git_commit.slice(0, 8))}</span>
      </div>
      <div id="embeddedCodeScroll" class="code-scroll">
        <div style="padding:14px; color:var(--text-muted);">${ICONS.spinner}</div>
      </div>
    </div>

    ${reportHtml}

    <div class="fact-card">
      <div class="fact-k">Arbiter</div>
      <div style="font-size:12.5px; color:var(--text); line-height:1.55;">${esc(f.arbiter_rationale)}</div>
      ${
        (f.unresolved_conditions || []).length
          ? `<div style="margin-top:6px; font-size:12px; color:#fcd34d;">待确认条件: ${esc(f.unresolved_conditions.join(" ; "))}</div>`
          : ""
      }
      ${
        (f.remediation_guidance || []).length
          ? `<div style="margin-top:6px; font-size:12px; color:#6ee7b7;">修复建议: ${esc(f.remediation_guidance.join(" ; "))}</div>`
          : ""
      }
    </div>
  </div>`;

  container.querySelectorAll(".chain-step").forEach((btn) =>
    btn.addEventListener("click", () => {
      const ln = Number(btn.dataset.cline || 1);
      state.activeSource = { file_path: btn.dataset.cfile, start_line: Math.max(1, ln - 1), end_line: ln + 2, hl: vm.hl };
      renderFindingDetail(container, f, { revealSource: true });
    })
  );

  const btnCopyFid = document.getElementById("btnCopyFindingId");
  if (btnCopyFid) {
    btnCopyFid.addEventListener("click", async () => {
      const orig = btnCopyFid.textContent;
      try {
        await navigator.clipboard.writeText(f.finding_id);
        btnCopyFid.textContent = "已复制";
      } catch (_) {}
      setTimeout(() => { if (btnCopyFid.isConnected) btnCopyFid.textContent = orig; }, 1100);
    });
  }

  document.getElementById("btnToggleFollowup").addEventListener("click", () => {
    state.openAction = state.openAction === "followup" ? null : "followup";
    renderFindingDetail(container, f);
  });
  document.getElementById("btnToggleReview").addEventListener("click", () => {
    state.openAction = state.openAction === "review" ? null : "review";
    renderFindingDetail(container, f);
  });

  container.querySelectorAll(".js-qmacro").forEach((b) =>
    b.addEventListener("click", () => {
      document.getElementById("inpHitlDef").value = JSON.stringify({ [defaultMacro]: Number(b.dataset.v) });
    })
  );

  const btnLocal = document.getElementById("btnRunLocalReverify");
  if (btnLocal) btnLocal.addEventListener("click", () => runFollowup(f.finding_id, false));
  const btnFork = document.getElementById("btnRunForkScan");
  if (btnFork) btnFork.addEventListener("click", () => runFollowup(f.finding_id, true));
  const btnSaveHr = document.getElementById("btnSaveReview");
  if (btnSaveHr) btnSaveHr.addEventListener("click", () => saveHumanReview(f.finding_id));

  const btnGen = document.getElementById("btnGenOrScrollReport");
  if (btnGen) {
    btnGen.addEventListener("click", async (ev) => {
      if (vr) {
        const card = document.getElementById("h1ReportCard");
        if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
        return;
      }
      await triggerGenerateReport(f.finding_id, ev.currentTarget);
    });
  }
  const btnRegen = document.getElementById("btnRegenReport");
  if (btnRegen) btnRegen.addEventListener("click", (ev) => triggerGenerateReport(f.finding_id, ev.currentTarget));

  container.querySelectorAll(".h1-lang-tab").forEach((b) =>
    b.addEventListener("click", () => {
      if (b.disabled) return;
      setReportLang(b.dataset.rlang);
      renderFindingDetail(container, f);
    })
  );
  const btnTr = document.getElementById("btnTranslateReport");
  if (btnTr) btnTr.addEventListener("click", (ev) => triggerTranslateSingle(f.finding_id, ev.currentTarget));

  if (vr) {
    const bindCopy = (id, txt) => {
      const b = document.getElementById(id);
      if (!b) return;
      b.addEventListener("click", async () => {
        const orig = b.innerHTML;
        try {
          await navigator.clipboard.writeText(txt);
          b.innerHTML = ICONS.check;
        } catch (_) {
          b.innerHTML = ICONS.xCircle;
        }
        setTimeout(() => (b.innerHTML = orig), 1400);
      });
    };
    const fullText = isZh
      ? [vr.title_zh || vr.title, `资产: ${vAsset}`, `弱点: ${vr.weakness_primary}`, `严重程度: ${vr.cvss30_vector} (${vr.cvss30_score} ${vr.severity_rating})`, "", vDesc, "", "## 影响 (Impact):", vImpact].join("\n")
      : [vr.title, `Asset: ${vr.asset}`, `Weakness: ${vr.weakness_primary}`, `Severity: ${vr.cvss30_vector} (${vr.cvss30_score} ${vr.severity_rating})`, "", vr.description_markdown, "", "## Impact:", vr.impact_markdown].join("\n");
    bindCopy("btnCopyFullReport", fullText);
    bindCopy("btnCopyDesc", vDesc);
    bindCopy("btnCopyImpact", vImpact);
  }

  // Load embedded pinned-commit source lines
  const codeKey = `${d.scan.scan_id}:${codeTarget.file_path}:${codeTarget.start_line}:${codeTarget.end_line}:${codeTarget.hl}`;
  const scEl = container.querySelector("#embeddedCodeScroll");
  try {
    if (state.lastCodeCache.key !== codeKey) {
      const src = await api(
        `/api/scans/${encodeURIComponent(d.scan.scan_id)}/source?file_path=${encodeURIComponent(codeTarget.file_path)}&start_line=${codeTarget.start_line}&end_line=${codeTarget.end_line}&context=12`
      );
      if (!scEl.isConnected) return;
      const html = src.lines
        .map(
          (ln) => `<div class="code-ln-row ${ln.highlighted ? codeTarget.hl : ""}" id="emb-ln-${ln.line}">
            <span class="code-num">${ln.line}</span><span class="code-content">${esc(ln.text)}</span>
          </div>`
        )
        .join("");
      state.lastCodeCache = { key: codeKey, html, highlightStart: src.highlight_start };
    }
    scEl.innerHTML = state.lastCodeCache.html;
    const targetLn = scEl.querySelector(`#emb-ln-${state.lastCodeCache.highlightStart}`);
    if (targetLn) {
      const lineTop = targetLn.getBoundingClientRect().top - scEl.getBoundingClientRect().top;
      scEl.scrollTop += lineTop - (scEl.clientHeight - targetLn.offsetHeight) / 2;
      if (revealSource) scEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  } catch (err) {
    scEl.innerHTML = `<div style="padding:12px; color:#fca5a5;">${esc(err.message)}</div>`;
  }
}

async function runFollowup(findingId, forkNew) {
  let defs = {};
  try {
    defs = JSON.parse(document.getElementById("inpHitlDef").value || "{}");
  } catch (_) {
    alert("宏定义 JSON 格式错误");
    return;
  }
  const q = document.getElementById("inpHitlQ").value.trim();
  const res = await api(
    `/api/scans/${encodeURIComponent(state.activeScanId)}/findings/${encodeURIComponent(findingId)}/followup`,
    { method: "POST", body: JSON.stringify({ question: q, updated_defines: defs, fork_new_scan: forkNew }) }
  );
  state.openAction = null;
  if (res.forked && res.scan_id) state.activeScanId = res.scan_id;
  await loadScans(false);
}

async function saveHumanReview(findingId) {
  await api(
    `/api/scans/${encodeURIComponent(state.activeScanId)}/findings/${encodeURIComponent(findingId)}/human-review`,
    {
      method: "POST",
      body: JSON.stringify({
        status: document.getElementById("selHrStatus").value,
        reviewer: document.getElementById("inpHrUser").value,
        note: document.getElementById("inpHrNote").value,
      }),
    }
  );
  state.openAction = null;
  await loadScans(false);
}

async function triggerGenerateReport(findingId, btn) {
  const orig = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = ICONS.spinner;
  try {
    await api(
      `/api/scans/${encodeURIComponent(state.activeScanId)}/findings/${encodeURIComponent(findingId)}/generate-report`,
      { method: "POST", body: JSON.stringify({ force: true }) }
    );
    await loadScans(false);
  } catch (err) {
    alert(`生成报告失败: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.innerHTML = orig;
  }
}

async function triggerTranslateSingle(findingId, btn) {
  const orig = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = ICONS.spinner;
  try {
    await api(
      `/api/scans/${encodeURIComponent(state.activeScanId)}/findings/${encodeURIComponent(findingId)}/translate-report`,
      { method: "POST", body: JSON.stringify({ force: true }), timeoutMs: 240000 }
    );
    setReportLang("zh");
    await loadScans(false);
  } catch (err) {
    alert(`翻译失败: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.innerHTML = orig;
  }
}

async function triggerTranslateAll(btn) {
  const orig = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = ICONS.spinner;
  try {
    await api(`/api/scans/${encodeURIComponent(state.activeScanId)}/translate-reports`, {
      method: "POST",
      body: JSON.stringify({ force: false }),
      timeoutMs: 600000,
    });
    setReportLang("zh");
    await loadScans(false);
  } catch (err) {
    alert(`批量翻译失败: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.innerHTML = orig;
  }
}

/* ==========================================================================
   VIEW 2: LIVING CODEWIKI (RUNTIME AXIOMS + SEMANTIC MEMORY CARDS)
   ========================================================================== */
function renderCodeWikiView(root) {
  const d = state.detail;
  const cw = d.codewiki || { runtime_axioms: [], wiki_cards: [] };
  const units = d.focus_units || [];

  root.innerHTML = `
    <div class="wiki-layout">
      <div class="wiki-col">
        <div class="wiki-sec-title">
          <span>Runtime Axioms · ${cw.runtime_axioms.length}</span>
        </div>
        ${
          cw.runtime_axioms.length === 0
            ? `<div class="fact-card">暂无公理</div>`
            : cw.runtime_axioms
                .map(
                  (ax) => `
              <div class="axiom-card">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                  <span style="font-weight:600; font-size:13px;">${esc(ax.title)}</span>
                  <span class="pill mono">${esc(ax.category)}</span>
                </div>
                <div style="font-size:12.3px; color:var(--text); line-height:1.55; margin-bottom:6px;">${esc(ax.statement)}</div>
                ${ax.security_implication ? `<div style="font-size:12px; color:#fcd34d; line-height:1.5;">${esc(ax.security_implication)}</div>` : ""}
                <div class="mono" style="margin-top:7px; font-size:11px; color:var(--text-muted);">
                  ${esc((ax.anchor_symbols || []).join(", ") || "-")} · ${esc((ax.anchor_files || []).join(", ") || "-")}
                </div>
              </div>`
                )
                .join("")
        }
      </div>

      <div class="wiki-col">
        <div class="wiki-sec-title">
          <div class="ov-filter-bar">
            <button class="filter-tab ${state.wikiSubTab === "cards" ? "active" : ""}" data-wikitab="cards" style="flex:none; padding:5px 12px;">卡片 (${cw.wiki_cards.length})</button>
            <button class="filter-tab ${state.wikiSubTab === "units" ? "active" : ""}" data-wikitab="units" style="flex:none; padding:5px 12px;">单元 (${units.length})</button>
          </div>
        </div>
        ${
          state.wikiSubTab === "cards"
            ? cw.wiki_cards.length === 0
              ? `<div class="fact-card">暂无卡片</div>`
              : cw.wiki_cards
                  .map(
                    (c) => `
          <div class="fact-card">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px;">
              <span style="font-weight:600;">${esc(c.subject)}</span>
              <span class="pill">${esc(c.card_type)} · ${esc(c.author_role)}</span>
            </div>
            <div style="font-size:12.2px; color:var(--text-secondary); line-height:1.55;">${esc(c.summary)}</div>
            ${
              (c.invariants_noted || []).length
                ? `<div style="margin-top:7px; font-size:11.5px; color:#7dd3fc;">${esc(c.invariants_noted.join(" | "))}</div>`
                : ""
            }
            ${
              (c.open_risks || []).length
                ? `<div style="margin-top:4px; font-size:11.5px; color:#fca5a5;">${esc(c.open_risks.join(" | "))}</div>`
                : ""
            }
          </div>`
                  )
                  .join("")
            : units.length === 0
            ? `<div class="fact-card">暂无单元</div>`
            : units
                .map((u) => {
                  const sm = taskStatusMeta(u.status);
                  return `
          <div class="fact-card">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:5px;">
              <span class="mono" style="font-weight:600;">${esc(u.name)} <span style="color:var(--accent);">P${u.priority_score}</span></span>
              <span class="pill pill-icon ${sm.cls}" title="${esc(sm.text)}">${sm.icon}</span>
            </div>
            <div style="font-size:12px; color:var(--text-secondary); line-height:1.5;">${esc(u.rationale)}</div>
            <div class="mono" style="margin-top:6px; font-size:11px; color:var(--text-muted);">
              ${esc((u.primary_files || []).join(", "))} · ${esc((u.focal_symbols || []).join(", "))}
            </div>
          </div>`;
                })
                .join("")
        }
      </div>
    </div>
  `;

  root.querySelectorAll("[data-wikitab]").forEach((b) =>
    b.addEventListener("click", () => {
      state.wikiSubTab = b.dataset.wikitab;
      renderCodeWikiView(root);
    })
  );
}

/* ==========================================================================
   VIEW 3: DRAGGABLE & ZOOMABLE COLLABORATION WORKFLOW DAG
   ========================================================================== */
function getDefaultWorkflow() {
  const empty = {
    task_total: 0, task_completed: 0, task_running: 0, task_pending: 0, task_failed: 0,
    lines_read: 0, files_read: 0, model_calls: 0, prompt_tokens: 0, completion_tokens: 0, total_tokens: 0, max_prompt_ctx: 0, wall_seconds: 0,
  };
  const mk = (id, title, subtitle, x, y) => ({
    id, role: id, title, subtitle, x, y, status: "idle", parameters: {}, metrics: empty, outputs: {}, tasks: [],
  });
  return {
    nodes: [
      mk("SCOUT", "运行时公理侦察", "内存域 · 非局部跳栈 · 焦点切片", 36, 170),
      mk("CODEWIKI", "安全语义 CodeWiki", "按需上下文切片与共享活记忆", 270, 60),
      mk("BUILDER", "构建者 (契约建模)", "四维 Assume-Guarantee 不变量", 505, 170),
      mk("FALSIFIER", "证伪者 (对抗扰动)", "OOM跳栈 · 跨请求残留 · 溢出反例", 750, 170),
      mk("REFINER", "CEGAR 守卫反驳", "核查上游保护与宏条件精化契约", 995, 170),
      mk("ARBITER", "独立源码裁决", "净室会话重读反例行号验真", 1235, 170),
      mk("REPORTER", "双语漏洞报告", "HackerOne 标准可读报告", 1470, 170),
    ],
    edges: [
      { from: "SCOUT", to: "CODEWIKI", label: "运行时公理" },
      { from: "SCOUT", to: "BUILDER", label: "焦点内存单元" },
      { from: "CODEWIKI", to: "BUILDER", label: "受限上下文切片" },
      { from: "BUILDER", to: "FALSIFIER", label: "Assume-Guarantee 契约" },
      { from: "CODEWIKI", to: "FALSIFIER", label: "公理扰动规则" },
      { from: "FALSIFIER", to: "REFINER", label: "具体反例轨迹" },
      { from: "REFINER", to: "BUILDER", label: "CEGAR 契约精化回环", is_loop: true },
      { from: "REFINER", to: "ARBITER", label: "待裁决反例" },
      { from: "ARBITER", to: "REPORTER", label: "已确认内存漏洞" },
    ],
  };
}

function buildEdgesSvg(wf, nodeMap, W, H) {
  return wf.edges
    .map((e) => {
      const s = nodeMap[e.from];
      const t = nodeMap[e.to];
      if (!s || !t) return "";
      const sx = (state.nodePositions[s.id] && state.nodePositions[s.id].x) ?? s.x;
      const sy = (state.nodePositions[s.id] && state.nodePositions[s.id].y) ?? s.y;
      const dx = (state.nodePositions[t.id] && state.nodePositions[t.id].x) ?? t.x;
      const dy = (state.nodePositions[t.id] && state.nodePositions[t.id].y) ?? t.y;
      if (e.is_loop) {
        const x1 = sx + W / 2;
        const y1 = sy + H;
        const x2 = dx + W / 2;
        const y2 = dy + H;
        const cy = Math.max(y1, y2) + 68;
        return `
          <path class="dag-edge loop" d="M ${x1} ${y1} C ${x1} ${cy}, ${x2} ${cy}, ${x2} ${y2}" marker-end="url(#arrow-accent)" />
          <text class="dag-edge-label" x="${(x1 + x2) / 2}" y="${cy - 8}" text-anchor="middle">${esc(e.label)}</text>
        `;
      }
      const x1 = sx + W;
      const y1 = sy + H / 2;
      const x2 = dx;
      const y2 = dy + H / 2;
      const mx = (x1 + x2) / 2;
      const act = s.status === "completed" || s.status === "running";
      return `<path class="dag-edge ${act ? "active" : ""}" d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" marker-end="url(#${act ? "arrow-accent" : "arrow-muted"})" />`;
    })
    .join("");
}

function renderWorkflowView(root) {
  const wf = (state.detail && state.detail.workflow) || getDefaultWorkflow();
  const nodeMap = {};
  wf.nodes.forEach((n) => {
    nodeMap[n.id] = n;
    if (!state.nodePositions[n.id]) state.nodePositions[n.id] = { x: n.x, y: n.y };
  });
  if (!nodeMap[state.selectedNodeId]) state.selectedNodeId = wf.nodes[0].id;
  const NODE_W = 196;
  let NODE_H = 104;

  const nodesHtml = wf.nodes
    .map((n) => {
      const pos = state.nodePositions[n.id] || { x: n.x, y: n.y };
      const sm = taskStatusMeta(n.status);
      const sel = n.id === state.selectedNodeId ? "selected" : "";
      return `
        <div class="dag-node status-${esc(n.status)} ${sel}" data-nid="${esc(n.id)}" style="left:${pos.x}px; top:${pos.y}px;">
          <div class="dag-node-top"><span class="dag-role">${esc(n.role)}</span><span class="stat-ico" style="color:${sm.color};" title="${esc(sm.text)}">${sm.icon}</span></div>
          <div class="dag-title">${esc(n.title)}</div>
          <div class="dag-metrics">
            <span>${n.id === "CODEWIKI" ? `${n.metrics.task_total}` : `${n.metrics.task_completed}/${n.metrics.task_total}`}</span>
            <span>${fmtNum(n.metrics.total_tokens)} tok</span>
          </div>
        </div>`;
    })
    .join("");

  root.innerHTML = `
    <div class="workflow-layout">
      <div id="dagStage" class="dag-stage">
        <div id="dagViewport" class="dag-viewport" style="transform: translate(${state.dagPan.x}px, ${state.dagPan.y}px) scale(${state.dagPan.scale});">
          <svg class="dag-svg" width="1750" height="600">
            <defs>
              <marker id="arrow-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#52525b" />
              </marker>
              <marker id="arrow-accent" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
              </marker>
            </defs>
            <g id="dagEdgesGroup">${buildEdgesSvg(wf, nodeMap, NODE_W, NODE_H)}</g>
          </svg>
          ${nodesHtml}
        </div>
        <div class="dag-controls">
          <button id="btnZoomOut" class="btn btn-icon btn-ghost" title="缩小">${ICONS.minus}</button>
          <span id="zoomPct" class="mono" style="font-size:11.5px; color:var(--text-secondary); min-width:38px; text-align:center;">${Math.round(state.dagPan.scale * 100)}%</span>
          <button id="btnZoomIn" class="btn btn-icon btn-ghost" title="放大">${ICONS.plus}</button>
          <button id="btnResetDag" class="btn btn-icon btn-ghost" title="重置视图">${ICONS.reset}</button>
        </div>
      </div>
      <aside id="nodeDrawer" class="node-drawer"></aside>
    </div>
  `;

  const stage = document.getElementById("dagStage");
  const viewport = document.getElementById("dagViewport");
  const edgesGroup = document.getElementById("dagEdgesGroup");
  const zoomLabel = document.getElementById("zoomPct");
  const sampleNode = root.querySelector(".dag-node");
  if (sampleNode && sampleNode.offsetHeight > 0) {
    NODE_H = sampleNode.offsetHeight;
    edgesGroup.innerHTML = buildEdgesSvg(wf, nodeMap, sampleNode.offsetWidth || NODE_W, NODE_H);
  }

  const applyTf = () => {
    viewport.style.transform = `translate(${state.dagPan.x}px, ${state.dagPan.y}px) scale(${state.dagPan.scale})`;
    zoomLabel.textContent = `${Math.round(state.dagPan.scale * 100)}%`;
  };

  let panDrag = null;
  stage.addEventListener("mousedown", (e) => {
    if (e.target.closest(".dag-node") || e.target.closest(".dag-controls")) return;
    panDrag = { sx: e.clientX, sy: e.clientY, ox: state.dagPan.x, oy: state.dagPan.y };
    state._isDraggingDag = true;
    stage.classList.add("panning");
  });

  let nodeDrag = null;
  root.querySelectorAll(".dag-node").forEach((el) =>
    el.addEventListener("mousedown", (e) => {
      e.stopPropagation();
      const nid = el.dataset.nid;
      const cur = state.nodePositions[nid] || { x: 0, y: 0 };
      nodeDrag = { nid, el, sx: e.clientX, sy: e.clientY, ox: cur.x, oy: cur.y, moved: false };
      state._isDraggingDag = true;
      el.classList.add("dragging");
    })
  );

  const onMove = (e) => {
    if (panDrag) {
      state.dagPan.x = panDrag.ox + (e.clientX - panDrag.sx);
      state.dagPan.y = panDrag.oy + (e.clientY - panDrag.sy);
      applyTf();
    } else if (nodeDrag) {
      const dx = (e.clientX - nodeDrag.sx) / state.dagPan.scale;
      const dy = (e.clientY - nodeDrag.sy) / state.dagPan.scale;
      if (Math.hypot(e.clientX - nodeDrag.sx, e.clientY - nodeDrag.sy) >= 5) nodeDrag.moved = true;
      const nx = Math.round(nodeDrag.ox + dx);
      const ny = Math.round(nodeDrag.oy + dy);
      state.nodePositions[nodeDrag.nid] = { x: nx, y: ny };
      nodeDrag.el.style.left = `${nx}px`;
      nodeDrag.el.style.top = `${ny}px`;
      edgesGroup.innerHTML = buildEdgesSvg(wf, nodeMap, NODE_W, NODE_H);
    }
  };
  const onUp = () => {
    if (panDrag) {
      stage.classList.remove("panning");
      panDrag = null;
      state._isDraggingDag = false;
    }
    if (nodeDrag) {
      nodeDrag.el.classList.remove("dragging");
      const clicked = !nodeDrag.moved ? nodeDrag.nid : null;
      nodeDrag = null;
      state._isDraggingDag = false;
      if (clicked) {
        state.selectedNodeId = clicked;
        state.selectedTaskSession = null;
        root.querySelectorAll(".dag-node").forEach((el) => el.classList.toggle("selected", el.dataset.nid === clicked));
        renderNodeDrawer(document.getElementById("nodeDrawer"), nodeMap[clicked]);
      }
    }
  };
  if (state._dagCleanup) state._dagCleanup();
  window.addEventListener("mousemove", onMove);
  window.addEventListener("mouseup", onUp);
  state._dagCleanup = () => {
    window.removeEventListener("mousemove", onMove);
    window.removeEventListener("mouseup", onUp);
  };

  stage.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      state.dagPan.scale = Math.min(1.5, Math.max(0.45, Number((state.dagPan.scale + (e.deltaY > 0 ? -0.08 : 0.08)).toFixed(2))));
      applyTf();
    },
    { passive: false }
  );
  document.getElementById("btnZoomIn").addEventListener("click", () => {
    state.dagPan.scale = Math.min(1.5, Number((state.dagPan.scale + 0.1).toFixed(2)));
    applyTf();
  });
  document.getElementById("btnZoomOut").addEventListener("click", () => {
    state.dagPan.scale = Math.max(0.45, Number((state.dagPan.scale - 0.1).toFixed(2)));
    applyTf();
  });
  document.getElementById("btnResetDag").addEventListener("click", () => {
    state.dagPan = { x: 20, y: 24, scale: 0.85 };
    wf.nodes.forEach((n) => (state.nodePositions[n.id] = { x: n.x, y: n.y }));
    renderWorkflowView(root);
  });

  renderNodeDrawer(document.getElementById("nodeDrawer"), nodeMap[state.selectedNodeId]);
}

function renderNodeDrawer(drawer, node) {
  const m = node.metrics;
  const paramRows = Object.entries(node.parameters || {})
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(String(v))}</td></tr>`)
    .join("");
  const outRows = Object.entries(node.outputs || {})
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(String(v))}</td></tr>`)
    .join("");

  const tasksHtml = (node.tasks || []).length
    ? `<div>
        <div class="fact-k" style="margin-bottom:8px;">Tasks (${node.tasks.length})</div>
        <div style="display:flex; flex-direction:column; gap:6px;">
          ${node.tasks
            .map((t) => {
              const tsm = taskStatusMeta(t.status);
              return `
            <div class="task-mini-card js-node-task" data-tid="${esc(t.task_id)}">
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <span class="mono" style="font-size:11px; color:var(--text-secondary);">${esc(t.task_id.slice(0, 22))}</span>
                <span class="pill pill-icon ${tsm.cls}" title="${esc(tsm.text)}">${tsm.icon}</span>
              </div>
              <div style="font-size:12px; color:var(--text); margin-bottom:5px; line-height:1.4;">${esc(t.question)}</div>
              ${t.error_message ? `<div style="font-size:11.5px; color:#fca5a5; margin-bottom:4px;">${esc(t.error_message)}</div>` : ""}
              <div class="mono" style="font-size:11px; color:var(--text-muted); display:flex; justify-content:space-between;">
                <span>Prompt ${t.prompt_context_tokens}</span>
                <span>${t.lines_read}L · ${fmtNum(t.total_tokens)} tok</span>
              </div>
            </div>`;
            })
            .join("")}
        </div>
      </div>`
    : "";

  const sessHtml = state.selectedTaskSession
    ? `<div class="action-panel">
        <div class="fact-k">${esc(state.selectedTaskSession.task.task_id)}</div>
        <div style="font-size:11.5px; color:var(--text-secondary); margin-bottom:4px;">
          Prompt: <b>${state.selectedTaskSession.task.prompt_context_tokens}</b> tok · SHA256 证据: ${(state.selectedTaskSession.produced_evidences || []).length}
        </div>
        <div class="mono" style="font-size:11px; color:var(--text-muted);">
          ${(state.selectedTaskSession.task.read_ranges || []).map((r) => `${r.file_path}:${r.start_line}-${r.end_line}`).join(", ") || "-"}
        </div>
      </div>`
    : "";

  const nsm = taskStatusMeta(node.status);
  const nodeCache = fmtCacheRate(m.cached_prompt_tokens, m.cache_tracked_prompt_tokens);
  drawer.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center;">
      <div>
        <div class="mono" style="font-size:11px; color:var(--text-muted);">${esc(node.role)}</div>
        <div style="font-size:15px; font-weight:600;">${esc(node.title)}</div>
      </div>
      <span class="pill pill-icon ${nsm.cls}" title="${esc(nsm.text)}">${nsm.icon}</span>
    </div>
    <div class="metric-grid-4">
      <div class="fact-card"><div class="fact-k">进度</div><div class="fact-v">${m.task_completed} / ${m.task_total}</div></div>
      <div class="fact-card"><div class="fact-k">Tokens</div><div class="fact-v">${fmtNum(m.total_tokens)}</div></div>
      <div class="fact-card" title="${esc(nodeCache.tip)}"><div class="fact-k">缓存命中</div><div class="fact-v mono ${nodeCache.cls}">${nodeCache.text}</div></div>
      <div class="fact-card"><div class="fact-k">耗时 / 读行</div><div class="fact-v">${fmtDuration(m.wall_seconds)} · ${fmtNum(m.lines_read)}L</div></div>
    </div>
    ${paramRows ? `<div><div class="fact-k">参数</div><table class="kv-table">${paramRows}</table></div>` : ""}
    ${outRows ? `<div><div class="fact-k">产出</div><table class="kv-table">${outRows}</table></div>` : ""}
    ${sessHtml}
    ${tasksHtml}
  `;

  drawer.querySelectorAll(".js-node-task").forEach((c) =>
    c.addEventListener("click", async () => {
      if (!state.activeScanId) return;
      state.selectedTaskSession = await api(
        `/api/scans/${encodeURIComponent(state.activeScanId)}/tasks/${encodeURIComponent(c.dataset.tid)}/session`
      );
      renderNodeDrawer(drawer, node);
    })
  );
}

/* ==========================================================================
   VIEW 3.5: CURRENT SCAN OVERVIEW & SUB-TASK CONSUMPTION DASHBOARD
   ========================================================================== */
const ROLE_ORDER = ["SCOUT", "BUILDER", "FALSIFIER", "REFINER", "ARBITER", "REPORTER"];

function renderOverviewView(root) {
  const d = state.detail;
  if (!d || !d.scan) {
    root.innerHTML = `<div class="empty-box">暂无选中扫描</div>`;
    return;
  }

  const sc = d.scan;
  const u = sc.usage || {};
  const b = sc.budget || {};
  const ov = d.overview || {};
  const vb = ov.verdict_breakdown || {};
  const sm = scanStatusMeta(d);

  const wfNodes = (d.workflow && d.workflow.nodes) || [];
  const nodeByRole = {};
  wfNodes.forEach((n) => { nodeByRole[n.role] = n; });

  const roles = ROLE_ORDER.map((roleName) => {
    const node = nodeByRole[roleName];
    const m = (node && node.metrics) || {};
    return {
      role: roleName,
      tasks_total: Number(m.task_total || 0),
      tasks_completed: Number(m.task_completed || 0),
      tasks_running: Number(m.task_running || 0),
      tasks_pending: Number(m.task_pending || 0),
      tasks_failed: Number(m.task_failed || 0),
      model_calls: Number(m.model_calls || 0),
      prompt_tokens: Number(m.prompt_tokens || 0),
      completion_tokens: Number(m.completion_tokens || 0),
      total_tokens: Number(m.total_tokens || 0),
      cached_prompt_tokens: Number(m.cached_prompt_tokens || 0),
      cache_tracked_prompt_tokens: Number(m.cache_tracked_prompt_tokens || 0),
      lines_read: Number(m.lines_read || 0),
      wall_seconds: Number(m.wall_seconds || 0),
      max_prompt_ctx: Number(m.max_prompt_ctx || 0),
    };
  });

  const allTasks = [];
  ROLE_ORDER.forEach((roleName) => {
    const node = nodeByRole[roleName];
    if (!node || !Array.isArray(node.tasks)) return;
    node.tasks.forEach((t, idx) => {
      allTasks.push({
        ...t,
        role: roleName,
        _order: allTasks.length,
        _roleOrder: idx,
      });
    });
  });

  const totalRoleTokRaw = roles.reduce((acc, r) => acc + r.total_tokens, 0);
  const totalRoleTok = Math.max(1, totalRoleTokRaw);
  const totalRoleCalls = roles.reduce((acc, r) => acc + r.model_calls, 0);
  const totalRoleCached = roles.reduce((acc, r) => acc + r.cached_prompt_tokens, 0);
  const totalRoleCacheTracked = roles.reduce((acc, r) => acc + r.cache_tracked_prompt_tokens, 0);
  const scanCached = Number(u.cached_prompt_tokens || totalRoleCached || 0);
  const scanCacheTracked = Number(u.cache_tracked_prompt_tokens || totalRoleCacheTracked || 0);
  const scanCache = fmtCacheRate(scanCached, scanCacheTracked);
  const totalRoleCache = fmtCacheRate(totalRoleCached, totalRoleCacheTracked);
  const totalRoleLines = roles.reduce((acc, r) => acc + r.lines_read, 0);
  const totalRoleWall = roles.reduce((acc, r) => acc + r.wall_seconds, 0);
  const totalRoleDone = roles.reduce((acc, r) => acc + r.tasks_completed, 0);
  const totalRoleRun = roles.reduce((acc, r) => acc + r.tasks_running, 0);
  const totalRolePend = roles.reduce((acc, r) => acc + r.tasks_pending, 0);
  const totalRoleTasks = roles.reduce((acc, r) => acc + r.tasks_total, 0);
  const totalRoleFailed = roles.reduce((acc, r) => acc + r.tasks_failed, 0);

  const builderRole = roles.find((r) => r.role === "BUILDER") || { tasks_completed: 0, tasks_total: 0 };
  const workerWall = Number(u.wall_seconds || totalRoleWall || 0);
  const maxW = Math.max(1, Number(b.max_workers || 1));
  const recordedElapsed = Number(sc.elapsed_wall_seconds || 0);
  let elapsedWall;
  if (recordedElapsed > 0) {
    elapsedWall = recordedElapsed;
  } else {
    const tStart = sc.created_at ? Date.parse(sc.created_at) : NaN;
    const tEnd = sc.updated_at ? Date.parse(sc.updated_at) : NaN;
    const spanSec = !Number.isNaN(tStart) && !Number.isNaN(tEnd) && tEnd >= tStart ? (tEnd - tStart) / 1000 : 0;
    elapsedWall = spanSec > 0 ? Math.min(spanSec, workerWall) : workerWall / maxW;
    if (workerWall > 0 && maxW > 1 && elapsedWall > (workerWall / maxW) * 2.5) {
      elapsedWall = workerWall / maxW;
    }
  }

  const totalCalls = Number(u.model_calls || totalRoleCalls || 0);
  const avgSecPerCall = totalCalls > 0 ? (workerWall / totalCalls).toFixed(1) : "0.0";
  const settledFindings = (vb.supported_risk || 0) + (vb.excluded_on_path || 0);
  const confirmRate = settledFindings > 0 ? ((100 * (vb.supported_risk || 0)) / settledFindings).toFixed(1) : "0.0";

  const filteredTasks = allTasks.filter((t) => {
    if (state.overviewRoleFilter !== "all" && t.role !== state.overviewRoleFilter) return false;
    const sf = state.overviewStatusFilter;
    if (sf === "all") return true;
    if (sf === "running") return t.status === "running";
    if (sf === "completed") return t.status === "completed";
    if (sf === "pending") return t.status === "pending" || t.status === "paused";
    if (sf === "failed") return t.status === "failed";
    return true;
  });

  const sortedTasks = [...filteredTasks].sort((a, bItem) => {
    const k = state.overviewSortBy;
    if (k === "total_tokens") return (bItem.total_tokens || 0) - (a.total_tokens || 0);
    if (k === "wall_seconds") return (bItem.wall_seconds || 0) - (a.wall_seconds || 0);
    if (k === "model_calls") return (bItem.model_calls || 0) - (a.model_calls || 0);
    if (k === "lines_read") return (bItem.lines_read || 0) - (a.lines_read || 0);
    if (k === "prompt_context_tokens") return (bItem.prompt_context_tokens || 0) - (a.prompt_context_tokens || 0);
    return a._order - bItem._order;
  });

  const visibleTasks = sortedTasks.slice(0, state.overviewTaskLimit);
  const hiddenCount = Math.max(0, sortedTasks.length - visibleTasks.length);

  root.innerHTML = `
    <div class="overview-layout">
      <div class="ov-header">
        <div class="ov-title-group">
          <h2 class="ov-title">${esc(sc.repo_id)}</h2>
          <span class="pill pill-icon ${sm.cls}" title="${esc(sm.text)}">${sm.icon}</span>
          <span class="mono ov-scan-meta">${esc(sc.scan_id)} · ${esc(sc.build_config_id)} · ${esc((sc.git_commit || "").slice(0, 8))} · ${maxW}W · ${esc(fmtShortTime(sc.updated_at))}</span>
        </div>
        <button id="btnOvRefresh" class="btn btn-icon" title="刷新">${ICONS.refresh}</button>
      </div>

      <div class="ov-kpi-grid">
        <div class="ov-kpi-card" title="${esc(scanCache.tip)}">
          <div class="fact-k">Tokens</div>
          <div class="ov-kpi-val">${fmtNum(u.total_tokens)}</div>
          <div class="ov-kpi-sub">${fmtNum(u.prompt_tokens)} in · ${fmtNum(u.completion_tokens)} out · KV <span class="${scanCache.cls}">${scanCache.text}</span></div>
        </div>
        <div class="ov-kpi-card">
          <div class="fact-k">耗时</div>
          <div class="ov-kpi-val">${fmtDuration(elapsedWall)}</div>
          <div class="ov-kpi-sub">Worker ${fmtDuration(workerWall)} · ${maxW}W</div>
        </div>
        <div class="ov-kpi-card">
          <div class="fact-k">调用</div>
          <div class="ov-kpi-val">${fmtInt(totalCalls)}</div>
          <div class="ov-kpi-sub">${avgSecPerCall}s/call · ${fmtNum(u.lines_read)}L · ${fmtInt(u.files_read)}F</div>
        </div>
        <div class="ov-kpi-card">
          <div class="fact-k">漏洞</div>
          <div class="ov-kpi-val" style="color:var(--risk);">${fmtInt(vb.supported_risk || 0)}</div>
          <div class="ov-kpi-sub">${vb.to_be_confirmed || 0} 待定 · ${vb.excluded_on_path || 0} 排除 · ${confirmRate}%</div>
        </div>
        <div class="ov-kpi-card">
          <div class="fact-k">子任务</div>
          <div class="ov-kpi-val">${fmtInt(totalRoleDone)}/${fmtInt(totalRoleTasks)}</div>
          <div class="ov-kpi-sub">${totalRoleRun} 运行 · ${totalRolePend} 待跑${totalRoleFailed ? ` · <span style="color:var(--risk);">${totalRoleFailed} 失败</span>` : " · 0 失败"}</div>
        </div>
        <div class="ov-kpi-card">
          <div class="fact-k">覆盖</div>
          <div class="ov-kpi-val">B ${builderRole.tasks_completed}/${builderRole.tasks_total}</div>
          <div class="ov-kpi-sub">${ov.focus_units_count || 0} FU · ${ov.contracts_count || 0} C · ${ov.challenges_count || 0} Ch</div>
        </div>
      </div>

      <div class="ov-panel">
        <div class="ov-panel-head">
          <span class="ov-panel-title">Roles</span>
          <span class="mono" style="font-size:11px; color:var(--text-muted);" title="${esc(totalRoleCache.tip)}">${fmtNum(totalRoleTokRaw)} tok · KV <span class="${totalRoleCache.cls}">${totalRoleCache.text}</span> · ${fmtInt(ov.focus_units_count || 0)} FU · ${fmtInt(ov.contracts_count || 0)} C · ${fmtInt(ov.challenges_count || 0)} Ch</span>
        </div>
        <div id="ovRoleBarWrap" class="ov-role-bar-wrap">
          <div id="ovStackedBar" class="ov-stacked-bar" role="img" aria-label="Agent token share">
            ${
              totalRoleTokRaw > 0
                ? roles
                    .filter((r) => r.total_tokens > 0)
                    .map((r) => {
                      const pct = ((100 * r.total_tokens) / totalRoleTok).toFixed(1);
                      const col = ROLE_COLORS[r.role] || "#94a3b8";
                      return `<div class="ov-stacked-seg" data-role="${esc(r.role)}" style="flex:${r.total_tokens} 0 0; min-width:8px; background:${col};" aria-label="${esc(r.role)} ${pct}%"></div>`;
                    })
                    .join("")
                : `<div class="ov-stacked-empty"></div>`
            }
          </div>
          <div class="ov-role-legend">
            ${roles
              .map((r) => {
                const pct = totalRoleTokRaw > 0 ? ((100 * r.total_tokens) / totalRoleTok).toFixed(1) : "0.0";
                const col = ROLE_COLORS[r.role] || "#94a3b8";
                const rc = fmtCacheRate(r.cached_prompt_tokens, r.cache_tracked_prompt_tokens);
                return `
                  <div class="ov-role-legend-item ${r.total_tokens === 0 ? "is-zero" : ""}" data-role="${esc(r.role)}" title="${esc(rc.tip)}">
                    <span class="ov-role-swatch" style="background:${col};"></span>
                    <span class="mono ov-role-name">${esc(r.role)}</span>
                    <span class="mono ov-role-pct">${pct}%</span>
                    ${rc.pct !== null ? `<span class="mono ov-role-kv ${rc.cls}">KV ${rc.text}</span>` : ""}
                  </div>`;
              })
              .join("")}
          </div>
          <div id="ovRolePopover" class="ov-role-popover" aria-hidden="true"></div>
        </div>
      </div>

      <div class="ov-panel">
        <div class="ov-panel-head">
          <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
            <span class="ov-panel-title">Tasks (${sortedTasks.length}/${allTasks.length})</span>
            <div class="ov-filter-bar">
              <button class="filter-tab ${state.overviewRoleFilter === "all" ? "active" : ""}" data-ovrole="all" style="flex:none; padding:4px 8px;">全部</button>
              ${ROLE_ORDER.map((r) => {
                const col = ROLE_COLORS[r] || "#94a3b8";
                return `<button class="filter-tab ${state.overviewRoleFilter === r ? "active" : ""}" data-ovrole="${r}" style="flex:none; padding:4px 8px;"><span class="ov-role-swatch" style="background:${col}; width:6px; height:6px;"></span><span class="mono" style="font-size:11px;">${r}</span></button>`;
              }).join("")}
            </div>
            <div class="ov-filter-bar">
              ${[
                ["all", "全部", "全部状态"],
                ["running", ICONS.spinner, "运行中"],
                ["completed", ICONS.check, "已完成"],
                ["pending", ICONS.clock, "等待/暂停"],
                ["failed", ICONS.xCircle, "失败"],
              ]
                .map(
                  ([k, inner, tip]) =>
                    `<button class="filter-tab ${state.overviewStatusFilter === k ? "active" : ""}" data-ovf="${k}" title="${tip}" style="flex:none; padding:4px 8px;">${inner}</button>`
                )
                .join("")}
            </div>
          </div>
          <select id="selOvSort" style="padding:4px 8px; font-size:12px;" aria-label="排序">
            <option value="total_tokens" ${state.overviewSortBy === "total_tokens" ? "selected" : ""}>Tokens</option>
            <option value="wall_seconds" ${state.overviewSortBy === "wall_seconds" ? "selected" : ""}>耗时</option>
            <option value="model_calls" ${state.overviewSortBy === "model_calls" ? "selected" : ""}>调用</option>
            <option value="lines_read" ${state.overviewSortBy === "lines_read" ? "selected" : ""}>读行</option>
            <option value="prompt_context_tokens" ${state.overviewSortBy === "prompt_context_tokens" ? "selected" : ""}>初始 Prompt</option>
            <option value="default" ${state.overviewSortBy === "default" ? "selected" : ""}>默认顺序</option>
          </select>
        </div>

        <div class="ov-table-wrap">
          ${
            visibleTasks.length === 0
              ? `<div class="empty-box" style="padding:28px;">无匹配子任务</div>`
              : `<table class="ov-table">
                  <thead>
                    <tr>
                      <th>Agent</th>
                      <th>状态</th>
                      <th>任务</th>
                      <th>调用</th>
                      <th>耗时</th>
                      <th>缓存</th>
                      <th>Tokens</th>
                      <th>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${visibleTasks
                      .map((t) => {
                        const tsm = taskStatusMeta(t.status);
                        const col = ROLE_COLORS[t.role] || "#94a3b8";
                        const tc = fmtCacheRate(t.cached_prompt_tokens, t.cache_tracked_prompt_tokens);
                        const callsNum = Number(t.model_calls || 0);
                        const wallNum = Number(t.wall_seconds || 0);
                        return `
                          <tr>
                            <td>
                              <span class="ov-pop-role-cell">
                                <span class="ov-role-swatch" style="background:${col};"></span>
                                <span class="dag-role">${esc(t.role)}</span>
                              </span>
                            </td>
                            <td>
                              <div style="display:inline-flex; align-items:center; gap:5px;">
                                <span class="pill pill-icon ${tsm.cls}" title="${esc(tsm.text)}">${tsm.icon}</span>
                                ${t.attempt_count > 1 ? `<span class="mono" style="font-size:10.5px; color:var(--warn);" title="尝试次数">×${t.attempt_count}</span>` : ""}
                              </div>
                            </td>
                            <td class="ov-task-cell">
                              <div class="ov-task-q">${esc(t.question || "-")}</div>
                              <div class="mono ov-task-sub">${esc(t.task_id)}${t.lines_read ? ` · ${fmtNum(t.lines_read)}L` : ""}${t.stop_reason && t.stop_reason !== "none" && t.stop_reason !== "completed" ? ` · ${esc(t.stop_reason)}` : ""}</div>
                              ${t.error_message ? `<div class="ov-task-err">${esc(t.error_message)}</div>` : ""}
                            </td>
                            <td class="mono">${callsNum ? fmtInt(callsNum) : "-"}</td>
                            <td class="mono">${wallNum > 0 ? fmtDuration(wallNum) : "-"}</td>
                            <td class="mono ${tc.cls}" title="${esc(tc.tip)}">${tc.text}</td>
                            <td class="mono" style="font-weight:600;">${t.total_tokens ? fmtNum(t.total_tokens) : "-"}</td>
                            <td>
                              <button class="btn btn-icon btn-ghost js-ov-task-open" data-role="${esc(t.role)}" data-tid="${esc(t.task_id)}" title="在流程中查看">${ICONS.eye}</button>
                            </td>
                          </tr>`;
                      })
                      .join("")}
                  </tbody>
                </table>
                ${
                  hiddenCount > 0
                    ? `<div style="display:flex; justify-content:center; padding-top:12px;">
                        <button id="btnOvMoreTasks" class="btn btn-sm">显示更多 (剩余 ${hiddenCount} 项)</button>
                      </div>`
                    : ""
                }`
          }
        </div>
      </div>
    </div>
  `;

  const btnRef = document.getElementById("btnOvRefresh");
  if (btnRef) btnRef.addEventListener("click", () => loadActiveDetail(false));

  // Interactive stacked Roles bar + hover floating detail card
  const roleWrap = document.getElementById("ovRoleBarWrap");
  const stackedBar = document.getElementById("ovStackedBar");
  const rolePop = document.getElementById("ovRolePopover");
  if (roleWrap && stackedBar && rolePop) {
    const roleByName = Object.fromEntries(roles.map((r) => [r.role, r]));
    const renderRolePop = (activeRole) => {
      const ar = activeRole ? roleByName[activeRole] : null;
      const arCol = activeRole ? ROLE_COLORS[activeRole] || "#94a3b8" : "var(--accent)";
      const arPct = ar && totalRoleTokRaw > 0 ? ((100 * ar.total_tokens) / totalRoleTok).toFixed(1) : null;
      const arCache = ar ? fmtCacheRate(ar.cached_prompt_tokens, ar.cache_tracked_prompt_tokens) : totalRoleCache;
      const headLeft = ar
        ? `<span class="ov-pop-focus"><span class="ov-role-swatch" style="background:${arCol};"></span><span class="mono">${esc(ar.role)}</span><span class="mono" style="color:${arCol};">${arPct}%</span></span>`
        : `<span class="ov-pop-focus"><span class="mono">Roles</span></span>`;
      const headRight = ar
        ? `<span class="mono" style="font-size:11px; color:var(--text-secondary);">${fmtNum(ar.total_tokens)} tok · KV <span class="${arCache.cls}">${arCache.text}</span> · ${fmtInt(ar.model_calls)} calls · ${fmtDuration(ar.wall_seconds)}</span>`
        : `<span class="mono" style="font-size:11px; color:var(--text-secondary);">${fmtNum(totalRoleTokRaw)} tok · KV <span class="${totalRoleCache.cls}">${totalRoleCache.text}</span> · ${fmtInt(totalRoleCalls)} calls</span>`;

      const rowsHtml = roles
        .map((r) => {
          const pct = totalRoleTokRaw > 0 ? ((100 * r.total_tokens) / totalRoleTok).toFixed(1) : "0.0";
          const avg = r.model_calls > 0 ? fmtNum(Math.round(r.total_tokens / r.model_calls)) : "-";
          const rc = fmtCacheRate(r.cached_prompt_tokens, r.cache_tracked_prompt_tokens);
          const col = ROLE_COLORS[r.role] || "#94a3b8";
          const act = r.role === activeRole ? "is-active" : "";
          return `
            <tr class="${act}">
              <td><span class="ov-pop-role-cell"><span class="ov-role-swatch" style="background:${col};"></span><span class="mono">${esc(r.role)}</span></span></td>
              <td class="mono">${pct}%</td>
              <td class="mono">${fmtNum(r.total_tokens)}</td>
              <td class="mono ${rc.cls}">${rc.text}</td>
              <td class="mono">${fmtInt(r.model_calls)}</td>
              <td class="mono">${avg}</td>
              <td class="mono">${r.tasks_completed}/${r.tasks_total}${r.tasks_failed ? `<span class="ov-pop-fail">!${r.tasks_failed}</span>` : ""}</td>
              <td class="mono">${fmtNum(r.lines_read)}</td>
              <td class="mono">${fmtDuration(r.wall_seconds)}</td>
            </tr>`;
        })
        .join("");

      const avgAll = totalRoleCalls > 0 ? fmtNum(Math.round(totalRoleTokRaw / totalRoleCalls)) : "-";
      rolePop.innerHTML = `
        <div class="ov-pop-head">${headLeft}${headRight}</div>
        <table class="ov-pop-table">
          <thead>
            <tr>
              <th>Agent</th>
              <th>占比</th>
              <th>Tokens</th>
              <th>缓存命中</th>
              <th>Calls</th>
              <th>Avg/Call</th>
              <th>Tasks</th>
              <th>读行</th>
              <th>耗时</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
          <tfoot>
            <tr>
              <td class="mono">Total</td>
              <td class="mono">${totalRoleTokRaw > 0 ? "100%" : "0%"}</td>
              <td class="mono">${fmtNum(totalRoleTokRaw)}</td>
              <td class="mono ${totalRoleCache.cls}">${totalRoleCache.text}</td>
              <td class="mono">${fmtInt(totalRoleCalls)}</td>
              <td class="mono">${avgAll}</td>
              <td class="mono">${totalRoleDone}/${totalRoleTasks}${totalRoleFailed ? `<span class="ov-pop-fail">!${totalRoleFailed}</span>` : ""}</td>
              <td class="mono">${fmtNum(totalRoleLines)}</td>
              <td class="mono">${fmtDuration(totalRoleWall)}</td>
            </tr>
          </tfoot>
        </table>
      `;
    };

    const setHighlight = (activeRole) => {
      stackedBar.classList.toggle("has-hover", Boolean(activeRole));
      roleWrap.querySelectorAll(".ov-stacked-seg").forEach((el) => {
        el.classList.toggle("is-hovered", Boolean(activeRole) && el.dataset.role === activeRole);
      });
      roleWrap.querySelectorAll(".ov-role-legend-item").forEach((el) => {
        el.classList.toggle("is-hovered", Boolean(activeRole) && el.dataset.role === activeRole);
      });
    };

    const positionPop = (anchorX) => {
      const wrapRect = roleWrap.getBoundingClientRect();
      const popW = rolePop.offsetWidth || 560;
      const popH = rolePop.offsetHeight || 250;
      const pad = 16;
      const left = Math.max(pad, Math.min(window.innerWidth - popW - pad, anchorX - popW / 2));
      const belowTop = wrapRect.bottom + 10;
      const aboveTop = wrapRect.top - popH - 10;
      const top = belowTop + popH <= window.innerHeight - pad ? belowTop : Math.max(pad, aboveTop);
      rolePop.style.left = `${Math.round(left)}px`;
      rolePop.style.top = `${Math.round(top)}px`;
    };

    let lastPopRole = "__unset__";
    const showPop = (activeRole, anchorX) => {
      state._hoveringRoleBar = true;
      if (activeRole !== lastPopRole) {
        lastPopRole = activeRole;
        setHighlight(activeRole);
        renderRolePop(activeRole);
      }
      rolePop.classList.add("open");
      rolePop.setAttribute("aria-hidden", "false");
      positionPop(anchorX);
    };

    const hidePop = () => {
      state._hoveringRoleBar = false;
      lastPopRole = "__unset__";
      setHighlight(null);
      rolePop.classList.remove("open");
      rolePop.setAttribute("aria-hidden", "true");
    };

    const ovScrollEl = root.querySelector(".overview-layout");
    if (ovScrollEl) ovScrollEl.addEventListener("scroll", hidePop, { passive: true });

    stackedBar.addEventListener("mousemove", (e) => {
      const seg = e.target.closest(".ov-stacked-seg");
      showPop(seg ? seg.dataset.role : null, e.clientX);
    });
    stackedBar.addEventListener("mouseenter", (e) => {
      const seg = e.target.closest(".ov-stacked-seg");
      showPop(seg ? seg.dataset.role : null, e.clientX);
    });

    roleWrap.querySelectorAll(".ov-role-legend-item").forEach((item) => {
      item.addEventListener("mouseenter", () => {
        const rect = item.getBoundingClientRect();
        showPop(item.dataset.role, rect.left + rect.width / 2);
      });
      item.addEventListener("mousemove", (e) => {
        positionPop(e.clientX);
      });
    });

    roleWrap.addEventListener("mouseleave", hidePop);
  }

  root.querySelectorAll("[data-ovrole]").forEach((bEl) =>
    bEl.addEventListener("click", () => {
      state.overviewRoleFilter = bEl.dataset.ovrole;
      state.overviewTaskLimit = 100;
      renderOverviewView(root);
    })
  );

  root.querySelectorAll("[data-ovf]").forEach((bEl) =>
    bEl.addEventListener("click", () => {
      state.overviewStatusFilter = bEl.dataset.ovf;
      state.overviewTaskLimit = 100;
      renderOverviewView(root);
    })
  );

  const selSort = document.getElementById("selOvSort");
  if (selSort) {
    selSort.addEventListener("change", (e) => {
      state.overviewSortBy = e.target.value;
      renderOverviewView(root);
    });
  }

  const btnMore = document.getElementById("btnOvMoreTasks");
  if (btnMore) {
    btnMore.addEventListener("click", () => {
      state.overviewTaskLimit += 150;
      renderOverviewView(root);
    });
  }

  root.querySelectorAll(".js-ov-task-open").forEach((bEl) =>
    bEl.addEventListener("click", async () => {
      state._hoveringRoleBar = false;
      state.selectedNodeId = bEl.dataset.role || "SCOUT";
      state.selectedTaskSession = null;
      state.view = "workflow";
      document.querySelectorAll(".nav-btn").forEach((nb) => nb.classList.toggle("active", nb.dataset.view === "workflow"));
      try {
        state.selectedTaskSession = await api(
          `/api/scans/${encodeURIComponent(sc.scan_id)}/tasks/${encodeURIComponent(bEl.dataset.tid)}/session`
        );
      } catch (_) {}
      renderWorkspace();
    })
  );
}

/* ==========================================================================
   VIEW 4: API & CONTEXT BUDGET CONFIGURATION
   ========================================================================== */
async function renderApiView(root) {
  const cfg = (state.settings = await api("/api/settings"));
  const needsModel = cfg.adapter === "llm-agent" || cfg.adapter === "pi";
  const versionTag = formatVersionTag(state.meta && state.meta.version);
  const productName = (state.meta && state.meta.product) || "Memtwo";

  root.innerHTML = `
    <div class="settings-wrap">
      <div class="settings-card">
        <div style="display:flex; align-items:center; justify-content:space-between; gap:12px; margin-bottom:16px;">
          <h2 class="settings-title" style="margin:0;">API 与上下文配置</h2>
          ${versionTag ? `<span id="settingsVersion" class="brand-tag" title="当前运行版本">${esc(productName)} ${esc(versionTag)}</span>` : ""}
        </div>

        <div class="form-grid">
          <div class="field">
            <label>Adapter</label>
            <select id="cfgAdapter">
              <option value="llm-agent" ${cfg.adapter === "llm-agent" ? "selected" : ""}>Native LLM</option>
              <option value="pi" ${cfg.adapter === "pi" ? "selected" : ""}>Pi RPC</option>
            </select>
          </div>
          <div class="field">
            <label>Prompt 上限 (Tokens)</label>
            <input id="cfgPromptCap" type="number" class="mono" value="${cfg.max_prompt_context_tokens || 10000}" />
          </div>
          <div class="field full">
            <label>单 Worker 会话上限 (Tokens)</label>
            <input id="cfgSessionCap" type="number" class="mono" value="${cfg.max_session_context_tokens || 128000}" />
          </div>
        </div>

        <div id="cfgModelBlock" style="display:${needsModel ? "block" : "none"};">
          <div class="form-grid">
            <div class="field">
              <label>Provider</label>
              <select id="cfgProvider">
                ${["openai", "anthropic", "google", "deepseek", "ollama", "custom"]
                  .map((p) => `<option value="${p}" ${cfg.provider === p ? "selected" : ""}>${p}</option>`)
                  .join("")}
              </select>
            </div>
            <div class="field">
              <label>Model</label>
              <input id="cfgModel" class="mono" value="${esc(cfg.model)}" placeholder="gpt-4.1 / deepseek-chat" />
            </div>
          </div>

          <div class="field">
            <label id="cfgKeyLbl">API Key ${cfg.has_api_key ? `(${esc(cfg.api_key_masked)})` : ""}</label>
            <input id="cfgApiKey" type="password" class="mono" placeholder="${cfg.has_api_key ? "留空不变" : "sk-..."}" />
          </div>

          <div class="field">
            <label>Base URL</label>
            <input id="cfgBaseUrl" class="mono" value="${esc(cfg.base_url)}" placeholder="可选" />
          </div>
        </div>

        <div style="display:flex; justify-content:flex-end; gap:8px; margin-top:14px;">
          <button id="btnTestApi" class="btn" title="测试连通性">${ICONS.zap}<span>测试</span></button>
          <button id="btnSaveApi" class="btn btn-primary" title="保存配置">${ICONS.save}<span>保存</span></button>
        </div>
        <div id="apiToast" class="toast-bar"></div>
      </div>
    </div>
  `;

  document.getElementById("cfgAdapter").addEventListener("change", (e) => {
    document.getElementById("cfgModelBlock").style.display =
      e.target.value === "llm-agent" || e.target.value === "pi" ? "block" : "none";
  });

  const collect = () => ({
    adapter: document.getElementById("cfgAdapter").value,
    max_prompt_context_tokens: Number(document.getElementById("cfgPromptCap").value || 10000),
    max_session_context_tokens: Number(document.getElementById("cfgSessionCap")?.value || 128000),
    provider: document.getElementById("cfgProvider") ? document.getElementById("cfgProvider").value : cfg.provider,
    model: document.getElementById("cfgModel") ? document.getElementById("cfgModel").value.trim() : cfg.model,
    api_key: document.getElementById("cfgApiKey") ? document.getElementById("cfgApiKey").value.trim() : "",
    base_url: document.getElementById("cfgBaseUrl") ? document.getElementById("cfgBaseUrl").value.trim() : "",
    pi_bin: cfg.pi_bin || "",
    pi_mode: cfg.pi_mode || "rpc",
  });

  const toast = (ok, msg) => {
    const el = document.getElementById("apiToast");
    el.className = `toast-bar ${ok ? "ok" : "err"}`;
    el.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
  };

  document.getElementById("btnSaveApi").addEventListener("click", async (ev) => {
    const b = ev.currentTarget;
    b.disabled = true;
    try {
      const res = await api("/api/settings", { method: "POST", body: JSON.stringify(collect()) });
      state.settings = res.settings;
      document.getElementById("inpPromptCap").value = res.settings.max_prompt_context_tokens;
      if (document.getElementById("inpSessionCap")) {
        document.getElementById("inpSessionCap").value = res.settings.max_session_context_tokens;
      }
      toast(true, `配置已保存 (${res.settings.adapter} · 开局 ${res.settings.max_prompt_context_tokens} / 单会话上限 ${fmtNum(res.settings.max_session_context_tokens)} tok)`);
    } catch (err) {
      toast(false, err.message);
    } finally {
      b.disabled = false;
    }
  });

  document.getElementById("btnTestApi").addEventListener("click", async (ev) => {
    const b = ev.currentTarget;
    const orig = b.innerHTML;
    b.disabled = true;
    b.innerHTML = ICONS.spinner;
    try {
      const res = await api("/api/settings/test", { method: "POST", body: JSON.stringify(collect()) });
      toast(res.ok, res.message);
    } catch (err) {
      toast(false, err.message);
    } finally {
      b.disabled = false;
      b.innerHTML = orig;
    }
  });
}

/* ==========================================================================
   MODAL & NAVBAR BINDINGS
   ========================================================================== */
function openUploadModal() {
  state.uploadedRepo = null;
  document.getElementById("zipDropText").textContent = "拖拽或选择 .zip 源码包";
  const zs = document.getElementById("zipStatus");
  zs.className = "toast-bar";
  zs.textContent = "";
  document.getElementById("uploadModal").classList.add("open");
}

function closeUploadModal() {
  document.getElementById("uploadModal").classList.remove("open");
}

async function handleZipFile(file) {
  if (!file) return;
  const zs = document.getElementById("zipStatus");
  zs.className = "toast-bar ok";
  zs.textContent = `初始化快照: ${file.name}...`;
  try {
    const fd = new FormData();
    fd.append("file", file);
    const res = await api("/api/upload-source", { method: "POST", body: fd, timeoutMs: 600000 });
    state.uploadedRepo = res;
    document.getElementById("zipDropText").textContent = `${file.name} (${res.file_count} files)`;
    zs.className = "toast-bar ok";
    zs.textContent = `commit ${res.git_commit.slice(0, 10)}`;
  } catch (err) {
    state.uploadedRepo = null;
    zs.className = "toast-bar err";
    zs.textContent = err.message;
  }
}

function bindNavbarAndModal() {
  document.querySelectorAll(".nav-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state._hoveringRoleBar = false;
      state.view = btn.dataset.view;
      renderWorkspace();
    })
  );

  document.getElementById("scanSelect").addEventListener("change", async (e) => {
    state.activeScanId = e.target.value || null;
    state.selectedFindingId = null;
    state.activeSource = null;
    state.overviewRoleFilter = "all";
    state.overviewStatusFilter = "all";
    state.overviewTaskLimit = 100;
    state._hoveringRoleBar = false;
    await loadActiveDetail();
  });

  document.getElementById("btnDeleteScan").addEventListener("click", async () => {
    if (!state.activeScanId) return;
    if (!confirm(`确定删除扫描记录 ${state.activeScanId} 吗？`)) return;
    await api(`/api/scans/${encodeURIComponent(state.activeScanId)}`, { method: "DELETE" });
    state.activeScanId = null;
    state.detail = null;
    updateNavbarStatus();
    await loadScans(true);
  });

  document.getElementById("btnPauseResume").addEventListener("click", async (e) => {
    if (!state.activeScanId) return;
    const act = e.currentTarget.dataset.action;
    if (act === "pause") {
      await api(`/api/scans/${encodeURIComponent(state.activeScanId)}/pause`, { method: "POST", body: "{}" });
    } else {
      await api(`/api/scans/${encodeURIComponent(state.activeScanId)}/resume`, { method: "POST", body: "{}" });
    }
    await loadScans(false);
  });

  document.getElementById("btnOpenUpload").addEventListener("click", openUploadModal);
  document.getElementById("btnCloseUpload").addEventListener("click", closeUploadModal);
  document.getElementById("btnCancelUpload").addEventListener("click", closeUploadModal);
  document.getElementById("uploadModal").addEventListener("click", (e) => {
    if (e.target && e.target.id === "uploadModal") closeUploadModal();
  });
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeUploadModal();
  });

  document.querySelectorAll("[data-srcmode]").forEach((tab) =>
    tab.addEventListener("click", () => {
      document.querySelectorAll("[data-srcmode]").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      state.uploadMode = tab.dataset.srcmode;
      document.getElementById("srcPaneZip").style.display = state.uploadMode === "zip" ? "block" : "none";
      document.getElementById("srcPaneLocal").style.display = state.uploadMode === "local" ? "block" : "none";
    })
  );

  const dz = document.getElementById("zipDropzone");
  const fi = document.getElementById("zipFileInput");
  dz.addEventListener("click", () => fi.click());
  fi.addEventListener("change", (e) => handleZipFile(e.target.files[0]));
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) handleZipFile(e.dataTransfer.files[0]);
  });

  document.getElementById("selBuildPreset").addEventListener("change", (e) => {
    applyPreset(e.target.value === "" ? null : Number(e.target.value));
  });

  document.getElementById("btnStartScan").addEventListener("click", async () => {
    let repoPath = "";
    let commitRef = "HEAD";
    if (state.uploadMode === "zip") {
      if (!state.uploadedRepo) {
        alert("请先上传 .zip 源码包，或切换到本地 Git 仓库。");
        return;
      }
      repoPath = state.uploadedRepo.repo_path;
      commitRef = state.uploadedRepo.git_commit;
    } else {
      repoPath = document.getElementById("inpLocalRepo").value.trim();
      commitRef = document.getElementById("inpCommitRef").value.trim() || "HEAD";
      if (!repoPath) {
        alert("请输入本地 Git 仓库路径。");
        return;
      }
    }

    let defines = {};
    try {
      defines = JSON.parse(document.getElementById("inpDefines").value || "{}");
    } catch (_) {
      alert("defines 必须为合法 JSON 对象");
      return;
    }
    const unknowns = document.getElementById("inpUnknown").value.split(",").map((s) => s.trim()).filter(Boolean);

    const startBtn = document.getElementById("btnStartScan");
    const origHtml = startBtn.innerHTML;
    startBtn.disabled = true;
    startBtn.innerHTML = ICONS.spinner;
    try {
      const res = await api("/api/scans", {
        method: "POST",
        timeoutMs: 180000,
        body: JSON.stringify({
          repo_path: repoPath,
          commit_ref: commitRef,
          adapter: document.getElementById("selScanAdapter").value || null,
          invariant_focus: [document.getElementById("selDimScope").value || "all"],
          budget: {
            max_prompt_context_tokens: Number(document.getElementById("inpPromptCap").value || 10000),
            max_session_context_tokens: Number(document.getElementById("inpSessionCap")?.value || 128000),
            tool_read_window_lines: Number(document.getElementById("inpWindowLines").value || 140),
            max_workers: Math.max(1, Math.min(16, Number(document.getElementById("inpMaxWorkers")?.value || 6))),
          },
          build_config: {
            config_id: document.getElementById("inpConfigId").value.trim() || "default",
            target: document.getElementById("inpTarget").value.trim() || null,
            defines,
            unknown_conditions: unknowns,
          },
        }),
      });
      closeUploadModal();
      state.activeScanId = res.scan_id;
      state.selectedFindingId = null;
      await loadScans(false);
    } catch (err) {
      alert(`启动失败: ${err.message}`);
    } finally {
      startBtn.disabled = false;
      startBtn.innerHTML = origHtml;
    }
  });
}

window.addEventListener("DOMContentLoaded", boot);
