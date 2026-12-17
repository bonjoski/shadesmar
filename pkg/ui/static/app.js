(function () {
  'use strict';

  const STORAGE_KEY = 'shadesmar_session_token';
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const MAX_SLICE_NODES = 2000;
  const MAX_SLICE_EDGES = 5000;
  const CALLFLOW_NODE_W = 248;
  const CALLFLOW_NODE_H = 92;
  const CALLFLOW_ROW_GAP = 28;
  const CALLFLOW_BASE_COL_GAP = 160;
  const CALLFLOW_MIN_SCALE = 0.2;
  const CALLFLOW_MAX_SCALE = 2.5;

  const state = {
    token: '',
    meta: null,
    graph: null,
    delta: null,
    mode: 'architecture',
    securityView: 'dashboard',
    canvasView: 'swimlane',
    matrixMode: 'classes',
    trustTier: 'all',
    groupByTrustTier: true,
    activeSliceId: '',
    filter: '',
    secFilters: {
      severity: 'all',
      tier: 'all',
      sinkClass: 'all',
      query: '',
    },
    secSort: {
      col: 'severity',
      dir: 'ascending',
    },
    secShowAllRows: false,
    selectedNodeId: '',
    selectedEdgeKey: '',
    hoveredNodeId: '',
    rafEdgePending: false,
    blastReqSeq: 0,
    blastRadius: null,
    explanations: new Map(),
    nodeCardMap: new Map(),
    edgeList: [],
    edgePaths: [],
    dagNodeMap: new Map(),
    dagEdgePaths: [],
    dagEdgeLabels: [],
    callflowLayout: null,
    callflowViewportEl: null,
    callflowTransform: {
      x: 24,
      y: 24,
      scale: 1,
      fittedSliceId: '',
      hadLayoutBox: false,
    },
    callflowSuppressClick: false,
  };

  const dom = {
    repoMeta: document.getElementById('repo-meta'),
    tabs: Array.from(document.querySelectorAll('.mode-tab')),
    tierBtns: Array.from(document.querySelectorAll('.tier-btn[data-tier]')),
    groupTrustBtn: document.getElementById('group-trust-btn'),
    filterInput: document.getElementById('filter-input'),
    tokenGate: document.getElementById('token-gate'),
    tokenForm: document.getElementById('token-form'),
    tokenInput: document.getElementById('token-input'),
    tokenError: document.getElementById('token-error'),
    workspace: document.getElementById('workspace'),
    sliceCountBadge: document.getElementById('slice-count-badge'),
    sliceList: document.getElementById('slice-list'),
    sinkCountBadge: document.getElementById('sink-count-badge'),
    sinkList: document.getElementById('sink-list'),
    findingsSection: document.getElementById('findings-sidebar-section'),
    findingCountBadge: document.getElementById('finding-count-badge'),
    findingList: document.getElementById('finding-list'),
    kpiSlices: document.getElementById('kpi-slices'),
    kpiNodes: document.getElementById('kpi-nodes'),
    kpiEdges: document.getElementById('kpi-edges'),
    kpiUnguarded: document.getElementById('kpi-unguarded'),
    kpiUnguardedBtn: document.getElementById('kpi-unguarded-btn'),
    kpiFindings: document.getElementById('kpi-findings'),
    kpiFindingsBtn: document.getElementById('kpi-findings-btn'),
    kpiDiffCard: document.getElementById('kpi-diff-card'),
    kpiDiff: document.getElementById('kpi-diff'),
    modeBanner: document.getElementById('mode-banner'),
    modeBannerTitle: document.getElementById('mode-banner-title'),
    modeBannerDetail: document.getElementById('mode-banner-detail'),
    clearBlastBtn: document.getElementById('clear-blast-btn'),
    securitySubviewBar: document.getElementById('security-subview-bar'),
    secViewDashboardBtn: document.getElementById('sec-view-dashboard-btn'),
    secViewSwimlaneBtn: document.getElementById('sec-view-swimlane-btn'),
    secPosturePills: document.getElementById('sec-posture-pills'),
    securityDashboard: document.getElementById('security-dashboard'),
    matrixModeClassesBtn: document.getElementById('matrix-mode-classes'),
    matrixModeSinksBtn: document.getElementById('matrix-mode-sinks'),
    matrixOrphanPill: document.getElementById('matrix-orphan-pill'),
    secMatrixWrap: document.getElementById('sec-matrix-wrap'),
    secMatrixHead: document.getElementById('sec-matrix-head'),
    secMatrixBody: document.getElementById('sec-matrix-body'),
    secMatrixNote: document.getElementById('sec-matrix-note'),
    secMatrixEmpty: document.getElementById('sec-matrix-empty'),
    secFindingsCountBadge: document.getElementById('sec-findings-count-badge'),
    secFilterSeverity: document.getElementById('sec-filter-severity'),
    secFilterTier: document.getElementById('sec-filter-tier'),
    secFilterSinkClass: document.getElementById('sec-filter-sink-class'),
    secFilterQuery: document.getElementById('sec-filter-query'),
    secFilterReset: document.getElementById('sec-filter-reset'),
    secFindingsWrap: document.getElementById('sec-findings-wrap'),
    secFindingsTable: document.getElementById('sec-findings-table'),
    secFindingsBody: document.getElementById('sec-findings-body'),
    secFindingsEmpty: document.getElementById('sec-findings-empty'),
    secFindingsFooter: document.getElementById('sec-findings-footer'),
    secFindingsLimitNote: document.getElementById('sec-findings-limit-note'),
    secFindingsShowAll: document.getElementById('sec-findings-show-all'),
    sliceToolbar: document.getElementById('slice-toolbar'),
    canvasViewTabs: Array.from(document.querySelectorAll('.canvas-view-tab')),
    edgeLegend: document.getElementById('edge-legend'),
    activeSliceTitle: document.getElementById('active-slice-title'),
    activeSliceSubtitle: document.getElementById('active-slice-subtitle'),
    activeSliceBadges: document.getElementById('active-slice-badges'),
    swimlaneStage: document.getElementById('swimlane-stage'),
    edgeLayer: document.getElementById('edge-layer'),
    callflowStage: document.getElementById('callflow-stage'),
    callflowDepthBadge: document.getElementById('callflow-depth-badge'),
    callflowCycleBadge: document.getElementById('callflow-cycle-badge'),
    callflowZoomOutBtn: document.getElementById('callflow-zoom-out'),
    callflowZoomInBtn: document.getElementById('callflow-zoom-in'),
    callflowZoomFitBtn: document.getElementById('callflow-zoom-fit'),
    callflowZoomResetBtn: document.getElementById('callflow-zoom-reset'),
    callflowZoomReadout: document.getElementById('callflow-zoom-readout'),
    callflowViewportWrap: document.getElementById('callflow-viewport-wrap'),
    callflowSvg: document.getElementById('callflow-svg'),
    callflowEmpty: document.getElementById('callflow-empty'),
    lanes: {
      surface: document.getElementById('lane-surface'),
      middleware: document.getElementById('lane-middleware'),
      domain: document.getElementById('lane-domain'),
      sink: document.getElementById('lane-sink'),
    },
    laneCounts: {
      surface: document.getElementById('count-surface'),
      middleware: document.getElementById('count-middleware'),
      domain: document.getElementById('count-domain'),
      sink: document.getElementById('count-sink'),
    },
    diffPanel: document.getElementById('diff-panel'),
    diffRefBadge: document.getElementById('diff-ref-badge'),
    diffPanelBody: document.getElementById('diff-panel-body'),
    inspectorDrawer: document.getElementById('inspector-drawer'),
    inspectorTypePill: document.getElementById('inspector-type-pill'),
    inspectorTitle: document.getElementById('inspector-title'),
    inspectorClose: document.getElementById('inspector-close'),
    inspectorBody: document.getElementById('inspector-body'),
    statusLive: document.getElementById('status-live'),
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function pill(text, variant) {
    return el('span', variant ? 'pill ' + variant : 'pill', text);
  }

  function announce(msg) {
    dom.statusLive.textContent = msg;
  }

  function edgeKey(e) {
    return e.from + '->' + e.to + ':' + e.kind;
  }

  function readTokenFromHashOrStorage() {
    if (window.location.hash && window.location.hash.length > 1) {
      const params = new URLSearchParams(window.location.hash.slice(1));
      const hashToken = (params.get('token') || '').trim();
      if (hashToken) {
        try {
          window.sessionStorage.setItem(STORAGE_KEY, hashToken);
        } catch (_) {
          // sessionStorage may be disabled in strict private contexts.
        }
        window.history.replaceState(null, '', window.location.pathname + window.location.search);
        return hashToken;
      }
    }
    try {
      return (window.sessionStorage.getItem(STORAGE_KEY) || '').trim();
    } catch (_) {
      return '';
    }
  }

  async function apiGet(path) {
    const resp = await fetch(path, {
      method: 'GET',
      credentials: 'same-origin',
      headers: {
        'X-Shadesmar-Token': state.token,
        Accept: 'application/json',
      },
    });
    if (resp.status === 401 || resp.status === 403) {
      const err = new Error('Session token rejected (' + resp.status + ')');
      err.status = resp.status;
      throw err;
    }
    if (!resp.ok) {
      throw new Error('Request failed: ' + resp.status);
    }
    return resp.json();
  }

  async function apiPost(path, payload) {
    const resp = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'X-Shadesmar-Token': state.token,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok) {
      const msg = (data && data.error) ? data.error : ('Request failed: ' + resp.status);
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  async function requestNodeExplanation(nodeId, provider) {
    state.explanations.set(nodeId, { loading: true });
    renderInspector();
    try {
      const params = new URLSearchParams({ id: nodeId });
      if (provider) params.set('provider', provider);
      if (state.activeSliceId) params.set('slice', state.activeSliceId);
      const data = await apiGet('/api/explain?' + params.toString());
      state.explanations.set(nodeId, { loading: false, data: data });
      announce('Loaded node explanation.');
    } catch (err) {
      state.explanations.set(nodeId, { loading: false, error: err.message });
      announce('Node explanation failed: ' + err.message);
    }
    renderInspector();
  }

  async function submitMCPExplanation(nodeId, ticket, rawJsonText) {
    const existing = state.explanations.get(nodeId) || {};
    state.explanations.set(nodeId, { ...existing, submitting: true, submitError: '' });
    renderInspector();
    try {
      const parsed = JSON.parse(rawJsonText);
      const data = await apiPost('/api/explain/submit', { ticket: ticket, response: parsed });
      state.explanations.set(nodeId, { loading: false, data: data });
      announce('Zero-key explanation synthesized.');
    } catch (err) {
      state.explanations.set(nodeId, { ...existing, submitting: false, submitError: err.message });
      announce('Zero-key submit failed: ' + err.message);
    }
    renderInspector();
  }

  function showTokenGate(message) {
    dom.workspace.hidden = true;
    dom.tokenGate.hidden = false;
    if (message) {
      dom.tokenError.textContent = message;
      dom.tokenError.hidden = false;
    } else {
      dom.tokenError.hidden = true;
    }
    dom.tokenInput.focus();
  }

  function showWorkspace() {
    dom.tokenGate.hidden = true;
    dom.workspace.hidden = false;
  }

  async function bootstrap() {
    state.token = readTokenFromHashOrStorage();
    if (!state.token) {
      showTokenGate('');
      return;
    }

    try {
      const meta = await apiGet('/api/meta');
      const graph = await apiGet('/api/graph');
      let delta = null;
      if (meta.has_diff) {
        delta = await apiGet('/api/diff');
      }

      state.meta = meta;
      state.graph = graph;
      state.delta = delta;
      state.mode = meta.initial_mode || 'architecture';
      state.securityView = state.mode === 'security' ? 'dashboard' : 'swimlane';

      const slices = orderedSlices();
      state.activeSliceId = slices.length > 0 ? slices[0].feature_id : '';

      showWorkspace();
      syncModeTabs(false);
      syncTrustControls();
      renderAll();
    } catch (err) {
      if (err && (err.status === 401 || err.status === 403)) {
        try {
          window.sessionStorage.removeItem(STORAGE_KEY);
        } catch (_) {
          // ignore
        }
        showTokenGate(err.message);
        return;
      }
      dom.repoMeta.textContent = 'Error loading Shadesmar data: ' + err.message;
    }
  }

  function sliceTrustBoundary(sl) {
    if (!sl) return '';
    if (sl.trust_boundary) return sl.trust_boundary;
    const ep = sl.entrypoint;
    if (ep && ep.trust_boundary) return ep.trust_boundary;
    const kind = ep ? ep.kind : '';
    if (kind === 'http_route') return 'network_http';
    if (kind === 'grpc_service') return 'network_grpc';
    if (kind === 'mcp_tool') return 'mcp_tool';
    if (kind === 'cli_cmd') return 'local_cli';
    return '';
  }

  function trustTierRank(tb) {
    switch (tb) {
      case 'network_http': return 0;
      case 'network_grpc': return 1;
      case 'mcp_tool': return 2;
      case 'local_cli': return 3;
      default: return 4;
    }
  }

  function trustBoundaryLabel(tb) {
    switch (tb) {
      case 'network_http': return 'Network HTTP';
      case 'network_grpc': return 'Network gRPC';
      case 'mcp_tool': return 'MCP Tool';
      case 'local_cli': return 'Local CLI';
      default: return 'Other Surface';
    }
  }

  function sliceMatchesTrustTier(sl) {
    if (state.trustTier === 'all') return true;
    const tb = sliceTrustBoundary(sl);
    if (state.trustTier === 'network') return tb === 'network_http' || tb === 'network_grpc';
    if (state.trustTier === 'mcp') return tb === 'mcp_tool';
    if (state.trustTier === 'cli') return tb === 'local_cli';
    return true;
  }

  function collectNodeSecurityFlags(node) {
    const high = [];
    const warn = [];
    const meta = (node && node.metadata) || {};
    if (meta.insecure_skip_verify === 'true') high.push('insecure_skip_verify');
    if (meta.weak_tls === 'true') high.push('weak_tls');
    if (meta.missing_timeout === 'true') warn.push('missing_timeout');
    if (meta.missing_context === 'true') warn.push('missing_context');
    return { high, warn };
  }

  function summarizeSliceRisks(sl) {
    const unguardedSinks = (sl && sl.unguarded_sink_count) || 0;
    const highFlagSet = new Set();
    const warnFlagSet = new Set();
    const highIssues = new Set();
    const warnIssues = new Set();
    const seenNodes = new Set();
    const inspectNode = (n) => {
      if (!n || !n.id || seenNodes.has(n.id)) return;
      seenNodes.add(n.id);
      const flags = collectNodeSecurityFlags(n);
      for (const f of flags.high) {
        highFlagSet.add(f);
        highIssues.add(n.id + ':' + f);
      }
      for (const f of flags.warn) {
        warnFlagSet.add(f);
        warnIssues.add(n.id + ':' + f);
      }
    };
    if (sl && sl.entrypoint) inspectNode(sl.entrypoint);
    for (const n of (sl && sl.nodes) || []) {
      inspectNode(n);
    }
    const highFlags = Array.from(highFlagSet);
    const warnFlags = Array.from(warnFlagSet);
    const highCount = highIssues.size;
    const warnCount = warnIssues.size;
    return {
      unguardedSinks,
      highFlags,
      warnFlags,
      highCount,
      warnCount,
      totalIssues: unguardedSinks + highCount + warnCount,
    };
  }

  function buildSinkRiskMap(slices) {
    const map = new Map();
    const unguardedIds = new Set();
    const sliceNodesById = new Map();
    for (const sl of slices || []) {
      for (const e of sl.edges || []) {
        if (e.unguarded_risk) {
          unguardedIds.add(e.to);
        }
      }
      for (const n of sl.nodes || []) {
        if (n.layer === 'sink') {
          sliceNodesById.set(n.id, n);
        }
      }
    }
    const graphNodes = (state.graph && state.graph.nodes) || [];
    for (const n of graphNodes) {
      if (n.layer !== 'sink') continue;
      const merged = sliceNodesById.get(n.id) || n;
      const flags = collectNodeSecurityFlags(merged);
      const unguarded = unguardedIds.has(n.id);
      const orphan = (n.reverse_reachable_from || []).length === 0;
      const riskScore = (unguarded ? 100 : 0) + flags.high.length * 20 + flags.warn.length * 5 + (orphan ? 1 : 0);
      map.set(n.id, {
        unguarded,
        highFlags: flags.high,
        warnFlags: flags.warn,
        orphan,
        riskScore,
      });
    }
    return map;
  }

  function visibleSlicesList() {
    return orderedSlices().filter((sl) => sliceMatchesTrustTier(sl) && sliceMatchesFilter(sl));
  }

  function orderedSlices() {
    const slices = (state.graph && state.graph.slices) ? state.graph.slices.slice() : [];
    if (state.mode === 'security') {
      slices.sort((a, b) => {
        const ra = summarizeSliceRisks(a);
        const rb = summarizeSliceRisks(b);
        const aUng = ra.unguardedSinks > 0 ? 1 : 0;
        const bUng = rb.unguardedSinks > 0 ? 1 : 0;
        if (bUng !== aUng) {
          return bUng - aUng;
        }
        const aHigh = ra.highCount > 0 ? 1 : 0;
        const bHigh = rb.highCount > 0 ? 1 : 0;
        if (bHigh !== aHigh) {
          return bHigh - aHigh;
        }
        const aWarn = ra.warnCount > 0 ? 1 : 0;
        const bWarn = rb.warnCount > 0 ? 1 : 0;
        if (bWarn !== aWarn) {
          return bWarn - aWarn;
        }
        if (state.groupByTrustTier) {
          const rankDiff = trustTierRank(sliceTrustBoundary(a)) - trustTierRank(sliceTrustBoundary(b));
          if (rankDiff !== 0) return rankDiff;
        }
        if (rb.totalIssues !== ra.totalIssues) {
          return rb.totalIssues - ra.totalIssues;
        }
        return a.feature_id.localeCompare(b.feature_id);
      });
    } else if (state.mode === 'diff') {
      slices.sort((a, b) => {
        const score = (sl) => {
          let s = 0;
          if (sl.entrypoint && sl.entrypoint.diff_state) s += 10;
          for (const n of sl.nodes || []) {
            if (n.diff_state) s += 2;
          }
          for (const e of sl.edges || []) {
            if (e.diff_state) s += 1;
          }
          return s;
        };
        const ds = score(b) - score(a);
        if (ds !== 0) return ds;
        if (state.groupByTrustTier) {
          const rankDiff = trustTierRank(sliceTrustBoundary(a)) - trustTierRank(sliceTrustBoundary(b));
          if (rankDiff !== 0) return rankDiff;
        }
        return a.feature_id.localeCompare(b.feature_id);
      });
    } else if (state.groupByTrustTier) {
      slices.sort((a, b) => {
        const rankDiff = trustTierRank(sliceTrustBoundary(a)) - trustTierRank(sliceTrustBoundary(b));
        if (rankDiff !== 0) return rankDiff;
        return a.feature_id.localeCompare(b.feature_id);
      });
    }
    return slices;
  }

  function syncTrustControls() {
    for (const btn of dom.tierBtns) {
      btn.setAttribute('aria-pressed', btn.dataset.tier === state.trustTier ? 'true' : 'false');
    }
    if (dom.groupTrustBtn) {
      dom.groupTrustBtn.setAttribute('aria-pressed', state.groupByTrustTier ? 'true' : 'false');
    }
  }

  function matchesFilter(text) {
    if (!state.filter) return true;
    return String(text || '').toLowerCase().includes(state.filter);
  }

  function sliceMatchesFilter(sl) {
    if (!state.filter) return true;
    if (matchesFilter(sl.feature_id)) return true;
    if (sl.entrypoint && (matchesFilter(sl.entrypoint.name) || matchesFilter(sl.entrypoint.file))) {
      return true;
    }
    for (const n of sl.nodes || []) {
      if (matchesFilter(n.name) || matchesFilter(n.file) || matchesFilter(n.sink_class)) {
        return true;
      }
      for (const c of n.controls || []) {
        if (matchesFilter(c)) return true;
      }
    }
    return false;
  }

  function syncModeTabs(moveFocus) {
    for (const tab of dom.tabs) {
      const selected = tab.dataset.mode === state.mode;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      tab.setAttribute('tabindex', selected ? '0' : '-1');
      if (selected && moveFocus) {
        tab.focus();
      }
    }
    const labels = {
      architecture: 'Architecture',
      security: 'Security & Trust Boundaries',
      diff: 'PR Diff',
    };
    document.title = (labels[state.mode] || 'Explorer') + ' | Shadesmar';
  }

  function isSliceCanvasVisible() {
    return !(state.mode === 'security' && state.securityView === 'dashboard');
  }

  function syncCanvasViewTabs(moveFocus) {
    for (const tab of dom.canvasViewTabs) {
      const selected = tab.dataset.canvasView === state.canvasView;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      tab.setAttribute('tabindex', selected ? '0' : '-1');
      if (selected && moveFocus) {
        tab.focus();
      }
    }
  }

  function syncCanvasViewVisibility() {
    const showSlice = isSliceCanvasVisible();
    if (dom.sliceToolbar) dom.sliceToolbar.hidden = !showSlice;
    if (dom.edgeLegend) dom.edgeLegend.hidden = !showSlice;
    if (dom.swimlaneStage) dom.swimlaneStage.hidden = !showSlice || state.canvasView !== 'swimlane';
    if (dom.callflowStage) dom.callflowStage.hidden = !showSlice || state.canvasView !== 'callflow';
  }

  function setCanvasView(nextView, moveFocus) {
    if (!['swimlane', 'callflow'].includes(nextView)) return;
    if (state.canvasView === nextView) {
      syncCanvasViewTabs(Boolean(moveFocus));
      return;
    }
    state.canvasView = nextView;
    state.hoveredNodeId = '';
    syncCanvasViewTabs(Boolean(moveFocus));
    renderSliceCanvas();
    announce('Switched slice view to ' + (nextView === 'callflow' ? 'Call Flow DAG' : 'Swimlane') + '.');
  }

  function setMode(nextMode, moveFocus) {
    if (!['architecture', 'security', 'diff'].includes(nextMode)) return;
    state.blastReqSeq++;
    state.mode = nextMode;
    if (nextMode === 'security') {
      state.securityView = 'dashboard';
    }
    state.hoveredNodeId = '';
    syncModeTabs(Boolean(moveFocus));
    renderAll();
    announce('Switched to ' + nextMode + ' mode.');
  }

  function renderAll() {
    renderHeaderAndKPIs();
    renderSidebar();
    renderModeBanner();
    renderSecurityDashboard();
    renderSliceCanvas();
    renderDiffPanel();
    renderInspector();
  }

  function renderHeaderAndKPIs() {
    const meta = state.meta;
    if (!meta) return;

    const repoLabel = meta.repo_name || 'repository';
    dom.repoMeta.textContent = repoLabel + ' • v' + meta.version + (meta.has_diff ? ' • diff vs ' + meta.base_ref : '');

    const filteredSlices = visibleSlicesList();
    const isUnfiltered = state.trustTier === 'all' && !state.filter;

    let sliceCount = meta.slice_count || 0;
    let nodeCount = meta.node_count || 0;
    let edgeCount = meta.edge_count || 0;
    let unguardedCount = meta.unguarded_sink_count || 0;

    if (!isUnfiltered) {
      const nodeIds = new Set();
      const edgeKeys = new Set();
      unguardedCount = 0;
      for (const sl of filteredSlices) {
        if (sl.entrypoint) nodeIds.add(sl.entrypoint.id);
        for (const n of sl.nodes || []) nodeIds.add(n.id);
        for (const e of sl.edges || []) edgeKeys.add(edgeKey(e));
        unguardedCount += sl.unguarded_sink_count || 0;
      }
      sliceCount = filteredSlices.length;
      nodeCount = nodeIds.size;
      edgeCount = edgeKeys.size;
    }

    const findingKeys = new Set();
    let totalUnguarded = 0;
    for (const sl of filteredSlices) {
      totalUnguarded += sl.unguarded_sink_count || 0;
      const checkNode = (n) => {
        if (!n || !n.id) return;
        const flags = collectNodeSecurityFlags(n);
        for (const f of flags.high) findingKeys.add(n.id + ':' + f);
        for (const f of flags.warn) findingKeys.add(n.id + ':' + f);
      };
      if (sl.entrypoint) checkNode(sl.entrypoint);
      for (const n of sl.nodes || []) checkNode(n);
    }
    if (state.trustTier === 'all') {
      for (const n of (state.graph && state.graph.nodes) || []) {
        if (n.layer !== 'sink') continue;
        if (!(matchesFilter(n.name) || matchesFilter(n.sink_class) || matchesFilter(n.file))) continue;
        const flags = collectNodeSecurityFlags(n);
        for (const f of flags.high) findingKeys.add(n.id + ':' + f);
        for (const f of flags.warn) findingKeys.add(n.id + ':' + f);
      }
    }
    const findingsCount = totalUnguarded + findingKeys.size;

    dom.kpiSlices.textContent = String(sliceCount);
    dom.kpiNodes.textContent = String(nodeCount);
    dom.kpiEdges.textContent = String(edgeCount);
    dom.kpiUnguarded.textContent = String(unguardedCount);
    if (dom.kpiFindings) {
      dom.kpiFindings.textContent = String(findingsCount);
    }

    if (dom.kpiUnguardedBtn) {
      dom.kpiUnguardedBtn.classList.toggle('has-risk', unguardedCount > 0);
    }
    if (dom.kpiFindingsBtn) {
      dom.kpiFindingsBtn.classList.toggle('has-risk', findingsCount > 0);
    }

    if (meta.has_diff && meta.diff_summary) {
      const ds = meta.diff_summary;
      dom.kpiDiffCard.hidden = false;
      dom.kpiDiff.textContent = '+' + ds.added_nodes + ' ~' + ds.modified_nodes + ' -' + ds.removed_nodes + ' nodes';
    } else {
      dom.kpiDiffCard.hidden = true;
    }
  }

  function renderSidebar() {
    const slices = visibleSlicesList();
    if (slices.length > 0 && !slices.some((sl) => sl.feature_id === state.activeSliceId)) {
      state.activeSliceId = slices[0].feature_id;
    } else if (slices.length === 0) {
      state.activeSliceId = '';
    }
    dom.sliceCountBadge.textContent = String(slices.length);
    const sliceItems = [];

    const affectedSet = new Set(state.blastRadius ? (state.blastRadius.affected_slices || []) : []);
    const unguardedHitSet = new Set(state.blastRadius ? (state.blastRadius.unguarded_entrypoints || []) : []);

    let lastTierGroup = '';
    for (const sl of slices) {
      const tb = sliceTrustBoundary(sl);
      const risk = summarizeSliceRisks(sl);
      if (state.groupByTrustTier) {
        const secBucket = risk.unguardedSinks > 0
          ? 'unguarded:'
          : ((risk.highCount > 0 || risk.warnCount > 0) ? 'at-risk:' : 'guarded:');
        const groupKey = (state.mode === 'security' ? secBucket : '') + tb;
        if (groupKey !== lastTierGroup) {
          lastTierGroup = groupKey;
          const prefix = state.mode === 'security'
            ? (risk.unguardedSinks > 0 ? 'Unguarded • ' : ((risk.highCount > 0 || risk.warnCount > 0) ? 'At-Risk • ' : 'Guarded • '))
            : '';
          sliceItems.push(el('li', 'nav-group-header', prefix + trustBoundaryLabel(tb)));
        }
      }

      const li = el('li');
      const btn = el('button', 'nav-item-btn');
      btn.type = 'button';
      if (sl.feature_id === state.activeSliceId) {
        btn.classList.add('is-active');
      }
      if (affectedSet.has(sl.feature_id)) {
        btn.classList.add('is-blast-hit');
      }

      const title = el('span', 'nav-item-title', (sl.entrypoint && sl.entrypoint.name) || sl.feature_id);
      const metaRow = el('div', 'nav-item-meta');
      if (tb) {
        metaRow.appendChild(pill(tb, 'pill-muted'));
      } else if (sl.entrypoint && sl.entrypoint.kind) {
        metaRow.appendChild(pill(sl.entrypoint.kind, 'pill-muted'));
      }
      if (risk.unguardedSinks > 0) {
        metaRow.appendChild(pill(risk.unguardedSinks + ' unguarded', 'pill-danger'));
      }
      if (risk.highCount > 0) {
        metaRow.appendChild(pill(risk.highCount + ' high', 'pill-danger'));
      }
      if (risk.warnCount > 0) {
        metaRow.appendChild(pill(risk.warnCount + ' warn', 'pill-warn'));
      }
      if (risk.totalIssues === 0) {
        metaRow.appendChild(pill('guarded', 'pill-safe'));
      }
      if (unguardedHitSet.has(sl.feature_id)) {
        metaRow.appendChild(pill('blast hit (unguarded)', 'pill-danger'));
      } else if (affectedSet.has(sl.feature_id)) {
        metaRow.appendChild(pill('blast hit', 'pill-warn'));
      }
      if (sl.entrypoint && sl.entrypoint.diff_state) {
        metaRow.appendChild(pill(sl.entrypoint.diff_state, 'pill-' + sl.entrypoint.diff_state));
      }

      btn.appendChild(title);
      btn.appendChild(metaRow);
      btn.addEventListener('click', () => {
        state.activeSliceId = sl.feature_id;
        state.selectedEdgeKey = '';
        state.hoveredNodeId = '';
        if (state.mode === 'security' && state.securityView === 'dashboard') {
          state.securityView = 'swimlane';
        }
        renderAll();
        announce('Selected feature slice ' + ((sl.entrypoint && sl.entrypoint.name) || sl.feature_id));
      });
      li.appendChild(btn);
      sliceItems.push(li);
    }
    dom.sliceList.replaceChildren(...sliceItems);

    const visibleSliceIds = new Set(slices.map((sl) => sl.feature_id));
    const sinkRiskMap = buildSinkRiskMap(slices);
    const sinks = ((state.graph && state.graph.nodes) || []).filter((n) => {
      if (n.layer !== 'sink') return false;
      if (state.trustTier !== 'all') {
        const callers = n.reverse_reachable_from || [];
        if (!callers.some((epId) => visibleSliceIds.has(epId))) return false;
      }
      return matchesFilter(n.name) || matchesFilter(n.sink_class) || matchesFilter(n.file);
    });
    sinks.sort((a, b) => {
      const ra = sinkRiskMap.get(a.id) || { riskScore: 0 };
      const rb = sinkRiskMap.get(b.id) || { riskScore: 0 };
      if (rb.riskScore !== ra.riskScore) return rb.riskScore - ra.riskScore;
      return a.name.localeCompare(b.name);
    });
    dom.sinkCountBadge.textContent = String(sinks.length);

    const sinkItems = sinks.map((sink) => {
      const sr = sinkRiskMap.get(sink.id) || { unguarded: false, highFlags: [], warnFlags: [], orphan: false };
      const li = el('li');
      const btn = el('button', 'nav-item-btn');
      btn.type = 'button';
      if (state.blastRadius && state.blastRadius.target && state.blastRadius.target.id === sink.id) {
        btn.classList.add('is-active');
      }
      btn.appendChild(el('span', 'nav-item-title', sink.name));
      const metaRow = el('div', 'nav-item-meta');
      metaRow.appendChild(pill(sink.sink_class || 'sink', 'pill-warn'));
      if (sr.unguarded) {
        metaRow.appendChild(pill('unguarded', 'pill-danger'));
      }
      for (const f of sr.highFlags) {
        metaRow.appendChild(pill(f, 'pill-danger'));
      }
      for (const f of sr.warnFlags) {
        metaRow.appendChild(pill(f, 'pill-warn'));
      }
      const reaching = (sink.reverse_reachable_from || []).length;
      if (reaching === 0) {
        metaRow.appendChild(pill('orphan', 'pill-muted'));
      } else {
        metaRow.appendChild(pill(reaching + ' entrypoint' + (reaching === 1 ? '' : 's'), 'pill-muted'));
      }
      btn.appendChild(metaRow);
      btn.addEventListener('click', () => {
        triggerBlastRadius(sink.id, true);
      });
      li.appendChild(btn);
      return li;
    });
    dom.sinkList.replaceChildren(...sinkItems);

    if (state.mode === 'diff' && state.delta && Array.isArray(state.delta.findings)) {
      dom.findingsSection.hidden = false;
      const visibleSliceNodeIds = new Set();
      for (const sl of slices) {
        if (sl.entrypoint) visibleSliceNodeIds.add(sl.entrypoint.id);
        for (const n of sl.nodes || []) {
          visibleSliceNodeIds.add(n.id);
        }
      }
      const findingMatchesTrustTier = (f) => {
        if (state.trustTier === 'all') return true;
        const epId = f.entrypoint_id || '';
        if (epId) {
          if (state.trustTier === 'network') return epId.startsWith('surface:http:') || epId.startsWith('surface:grpc:');
          if (state.trustTier === 'mcp') return epId.startsWith('surface:mcp:');
          if (state.trustTier === 'cli') return epId.startsWith('surface:cli:');
        }
        if (f.node_id) {
          if (state.trustTier === 'network' && (f.node_id.startsWith('surface:http:') || f.node_id.startsWith('surface:grpc:'))) return true;
          if (state.trustTier === 'mcp' && f.node_id.startsWith('surface:mcp:')) return true;
          if (state.trustTier === 'cli' && f.node_id.startsWith('surface:cli:')) return true;
          return visibleSliceNodeIds.has(f.node_id);
        }
        return false;
      };
      const findings = state.delta.findings.filter((f) =>
        findingMatchesTrustTier(f) &&
        (matchesFilter(f.title) || matchesFilter(f.detail) || matchesFilter(f.kind) || matchesFilter(f.file))
      );
      dom.findingCountBadge.textContent = String(findings.length);
      const items = findings.map((f) => {
        const li = el('li');
        const btn = el('button', 'nav-item-btn');
        btn.type = 'button';
        btn.appendChild(el('span', 'nav-item-title', f.title));
        const metaRow = el('div', 'nav-item-meta');
        const sevClass = (f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'pill-danger' : 'pill-warn';
        metaRow.appendChild(pill(f.severity, sevClass));
        metaRow.appendChild(pill(f.kind, 'pill-muted'));
        btn.appendChild(metaRow);
        btn.addEventListener('click', () => {
          if (f.entrypoint_id) {
            state.activeSliceId = f.entrypoint_id;
          }
          if (f.node_id) {
            state.selectedNodeId = f.node_id;
            state.selectedEdgeKey = '';
          }
          renderAll();
        });
        li.appendChild(btn);
        return li;
      });
      dom.findingList.replaceChildren(...items);
    } else {
      dom.findingsSection.hidden = true;
      dom.findingList.replaceChildren();
    }
  }

  function renderModeBanner() {
    dom.modeBanner.classList.remove('is-info', 'is-danger');
    if (state.blastRadius) {
      const br = state.blastRadius;
      const epCount = (br.entrypoints || []).length;
      const ungCount = (br.unguarded_entrypoints || []).length;
      dom.modeBanner.hidden = false;
      if (ungCount > 0) {
        dom.modeBanner.classList.add('is-danger');
      }
      dom.modeBannerTitle.textContent = 'Reverse Blast Radius: ' + br.target.name;
      dom.modeBannerDetail.textContent = epCount + ' reaching entrypoint(s), ' + ungCount + ' unguarded path(s). Highlighted slices in sidebar are affected.';
      dom.clearBlastBtn.hidden = false;
      return;
    }

    dom.clearBlastBtn.hidden = true;
    if (state.mode === 'security') {
      dom.modeBanner.hidden = false;
      const hasHighRisk = (state.meta && state.meta.unguarded_sink_count > 0) ||
        collectAllSecurityFindings().some((f) => f.severity === 'HIGH');
      dom.modeBanner.classList.add(hasHighRisk ? 'is-danger' : 'is-info');
      if (state.securityView === 'dashboard') {
        dom.modeBannerTitle.textContent = 'Repo-Wide Security Posture Dashboard';
        dom.modeBannerDetail.textContent = 'Review the Surface x Sink Risk Matrix and All-Issues Findings below. Click any cell or row to jump to its causal slice and Remediation playbooks.';
      } else {
        dom.modeBannerTitle.textContent = 'Security & Trust-Boundary Explorer';
        dom.modeBannerDetail.textContent = 'Red dashed edges show unguarded untrusted-to-sink paths. Switch between Swimlane and Call Flow DAG, click any node to trace its Reverse Blast Radius, or return to Posture Dashboard.';
      }
      return;
    }

    if (state.mode === 'diff' && (!state.meta || !state.meta.has_diff)) {
      dom.modeBanner.hidden = false;
      dom.modeBanner.classList.add('is-info');
      dom.modeBannerTitle.textContent = 'PR Diff Overlay Not Loaded';
      dom.modeBannerDetail.textContent = 'Launch with `shadesmar serve --diff main` to highlight added/modified/removed nodes, edges, and trust-boundary regressions.';
      return;
    }

    dom.modeBanner.hidden = true;
  }

  function currentSlice() {
    const slices = (state.graph && state.graph.slices) || [];
    return slices.find((sl) => sl.feature_id === state.activeSliceId) || null;
  }

  function isNodeFilterDimmed(n) {
    return Boolean(
      state.filter &&
      !matchesFilter(n.name) &&
      !matchesFilter(n.file) &&
      !matchesFilter(n.sink_class) &&
      !(n.controls || []).some(matchesFilter)
    );
  }

  function collectSliceDisplayGraph(sl) {
    if (!sl) {
      return { nodes: [], edges: [], nodeById: new Map(), truncated: false };
    }
    const nodes = [];
    const nodeById = new Map();
    let truncated = false;

    const addNode = (n) => {
      if (!n || !n.id || nodeById.has(n.id)) return;
      if (nodes.length >= MAX_SLICE_NODES) {
        truncated = true;
        return;
      }
      nodeById.set(n.id, n);
      nodes.push(n);
    };

    if (sl.entrypoint) addNode(sl.entrypoint);
    for (const n of sl.nodes || []) {
      addNode(n);
    }

    // In PR Diff mode, include removed nodes connected from existing slice nodes via removed edges.
    if (state.mode === 'diff' && state.delta && Array.isArray(state.delta.removed_nodes)) {
      const existingIds = new Set(nodeById.keys());
      const removedEdges = state.delta.removed_edges || [];
      for (const rn of state.delta.removed_nodes) {
        if (rn && rn.id && !existingIds.has(rn.id)) {
          if (removedEdges.some((re) => existingIds.has(re.from) && re.to === rn.id)) {
            addNode(rn);
          }
        }
      }
    }

    const edges = [];
    const seenEdgeKeys = new Set();
    for (const e of sl.edges || []) {
      if (!e || !nodeById.has(e.from) || !nodeById.has(e.to)) continue;
      const k = edgeKey(e);
      if (seenEdgeKeys.has(k)) continue;
      if (edges.length >= MAX_SLICE_EDGES) {
        truncated = true;
        break;
      }
      seenEdgeKeys.add(k);
      edges.push(e);
    }

    return { nodes, edges, nodeById, truncated };
  }

  function renderSliceHeader(sl) {
    if (!sl) {
      dom.activeSliceTitle.textContent = 'No Feature Slices Found';
      dom.activeSliceSubtitle.textContent = 'No HTTP, gRPC, CLI, or MCP entrypoints were extracted from this repository.';
      dom.activeSliceBadges.replaceChildren();
      return;
    }

    dom.activeSliceTitle.textContent = (sl.entrypoint && sl.entrypoint.name) || sl.feature_id;
    const loc = sl.entrypoint && sl.entrypoint.file
      ? sl.entrypoint.file + (sl.entrypoint.start_line ? ':' + sl.entrypoint.start_line : '')
      : sl.feature_id;
    dom.activeSliceSubtitle.textContent = loc;

    const badges = [];
    const sliceTB = sliceTrustBoundary(sl);
    if (sliceTB) {
      badges.push(pill(sliceTB, 'pill-muted'));
    }
    badges.push(pill((sl.nodes || []).length + ' nodes', 'pill-muted'));
    badges.push(pill((sl.edges || []).length + ' edges', 'pill-muted'));
    const risk = summarizeSliceRisks(sl);
    if (risk.unguardedSinks > 0) {
      badges.push(pill(risk.unguardedSinks + ' unguarded sink' + (risk.unguardedSinks === 1 ? '' : 's'), 'pill-danger'));
    }
    if (risk.highCount > 0) {
      badges.push(pill(risk.highCount + ' high finding' + (risk.highCount === 1 ? '' : 's'), 'pill-danger'));
    }
    if (risk.warnCount > 0) {
      badges.push(pill(risk.warnCount + ' warning' + (risk.warnCount === 1 ? '' : 's'), 'pill-warn'));
    }
    if (risk.totalIssues === 0) {
      badges.push(pill('All sinks guarded', 'pill-safe'));
    }
    dom.activeSliceBadges.replaceChildren(...badges);
  }

  function renderSliceCanvas() {
    syncCanvasViewTabs(false);
    syncCanvasViewVisibility();
    const sl = currentSlice();
    renderSliceHeader(sl);

    if (!isSliceCanvasVisible()) {
      return;
    }
    if (state.canvasView === 'callflow') {
      state.nodeCardMap.clear();
      state.edgePaths = [];
      state.edgeList = [];
      renderCallFlowDAG(sl);
      return;
    }
    state.dagNodeMap.clear();
    state.dagEdgePaths = [];
    state.dagEdgeLabels = [];
    renderSwimlane(sl);
  }

  function renderSwimlane(slArg) {
    const sl = slArg !== undefined ? slArg : currentSlice();
    state.nodeCardMap.clear();
    state.edgeList = [];

    if (!sl) {
      for (const layer of ['surface', 'middleware', 'domain', 'sink']) {
        dom.lanes[layer].replaceChildren(el('p', 'lane-empty', 'No nodes in this layer.'));
        dom.laneCounts[layer].textContent = '0';
      }
      dom.edgeLayer.replaceChildren();
      return;
    }

    const displayGraph = collectSliceDisplayGraph(sl);
    const grouped = { surface: [], middleware: [], domain: [], sink: [] };
    for (const n of displayGraph.nodes) {
      if (grouped[n.layer]) {
        grouped[n.layer].push(n);
      }
    }

    const unguardedTargets = new Set();
    for (const e of displayGraph.edges) {
      if (e.unguarded_risk) {
        unguardedTargets.add(e.to);
      }
    }

    const blastOrigins = new Set(
      state.blastRadius ? (state.blastRadius.entrypoints || []).map((ep) => ep.id) : []
    );
    const blastTargetId = state.blastRadius && state.blastRadius.target ? state.blastRadius.target.id : '';

    for (const layer of ['surface', 'middleware', 'domain', 'sink']) {
      const nodes = grouped[layer];
      dom.laneCounts[layer].textContent = String(nodes.length);
      if (nodes.length === 0) {
        dom.lanes[layer].replaceChildren(el('p', 'lane-empty', 'No nodes in this layer.'));
        continue;
      }

      const cards = nodes.map((n) => {
        const card = el('button', 'node-card');
        card.type = 'button';
        card.dataset.nodeId = n.id;

        const secFlags = collectNodeSecurityFlags(n);
        if (n.id === state.selectedNodeId) {
          card.classList.add('is-selected');
        }
        if (n.id === blastTargetId) {
          card.classList.add('is-blast-target');
        }
        if (blastOrigins.has(n.id)) {
          card.classList.add('is-blast-origin');
        }
        if (n.layer === 'sink' && unguardedTargets.has(n.id)) {
          card.classList.add('is-unguarded-sink');
        } else if (secFlags.high.length > 0) {
          card.classList.add('is-unguarded-sink');
        } else if (secFlags.warn.length > 0) {
          card.classList.add('is-warn-node');
        }
        const filterDimmed = isNodeFilterDimmed(n);
        card.dataset.filterDimmed = filterDimmed ? 'true' : 'false';
        if (filterDimmed) {
          card.classList.add('is-dimmed');
        }
        if (state.mode === 'diff' && n.diff_state) {
          card.classList.add('diff-' + n.diff_state);
        }

        const topRow = el('div', 'badge-row');
        topRow.appendChild(pill(n.kind || n.layer, 'pill-muted'));
        if (n.trust_boundary) {
          topRow.appendChild(pill(n.trust_boundary, 'pill-muted'));
        }
        if (n.sink_class) {
          topRow.appendChild(pill(n.sink_class, 'pill-warn'));
        }
        if (n.layer === 'sink' && unguardedTargets.has(n.id)) {
          topRow.appendChild(pill('unguarded', 'pill-danger'));
        }
        if (n.metadata && n.metadata.missing_context === 'true') {
          topRow.appendChild(pill('missing_context', 'pill-warn'));
        }
        if (n.metadata && n.metadata.missing_timeout === 'true') {
          topRow.appendChild(pill('missing_timeout', 'pill-warn'));
        }
        if (n.metadata && n.metadata.insecure_skip_verify === 'true') {
          topRow.appendChild(pill('insecure_skip_verify', 'pill-danger'));
        }
        if (n.metadata && n.metadata.weak_tls === 'true') {
          topRow.appendChild(pill('weak_tls', 'pill-danger'));
        }
        if (n.diff_state) {
          topRow.appendChild(pill(n.diff_state, 'pill-' + n.diff_state));
        }
        card.appendChild(topRow);

        card.appendChild(el('span', 'node-card-title', n.name));
        if (n.file) {
          const lineInfo = n.start_line ? ':' + n.start_line : '';
          card.appendChild(el('span', 'node-card-loc', n.file + lineInfo));
        }

        if ((n.controls || []).length > 0 || (n.reverse_reachable_from || []).length > 1) {
          const metaBadges = el('div', 'badge-row');
          for (const c of n.controls || []) {
            metaBadges.appendChild(pill(c, 'pill-safe'));
          }
          if ((n.reverse_reachable_from || []).length > 1) {
            metaBadges.appendChild(pill(n.reverse_reachable_from.length + ' callers', 'pill-muted'));
          }
          card.appendChild(metaBadges);
        }

        card.addEventListener('click', () => {
          onNodeClicked(n);
        });
        card.addEventListener('mouseenter', () => {
          if (state.hoveredNodeId !== n.id) {
            state.hoveredNodeId = n.id;
            applyPathHighlight();
          }
        });
        card.addEventListener('mouseleave', () => {
          if (state.hoveredNodeId === n.id) {
            state.hoveredNodeId = '';
            applyPathHighlight();
          }
        });
        card.addEventListener('focus', () => {
          if (state.hoveredNodeId !== n.id) {
            state.hoveredNodeId = n.id;
            applyPathHighlight();
          }
        });
        card.addEventListener('blur', () => {
          if (state.hoveredNodeId === n.id) {
            state.hoveredNodeId = '';
            applyPathHighlight();
          }
        });

        state.nodeCardMap.set(n.id, card);
        return card;
      });

      dom.lanes[layer].replaceChildren(...cards);
    }

    state.edgeList = displayGraph.edges.slice();
    window.requestAnimationFrame(drawEdgeOverlay);
  }

  function computeConnectedPath(sl, startNodeId) {
    const nodeIds = new Set();
    const edgeKeys = new Set();
    if (!sl || !startNodeId) {
      return { nodeIds, edgeKeys };
    }

    const fwd = new Map();
    const rev = new Map();
    for (const e of sl.edges || []) {
      if (!fwd.has(e.from)) fwd.set(e.from, []);
      fwd.get(e.from).push(e);
      if (!rev.has(e.to)) rev.set(e.to, []);
      rev.get(e.to).push(e);
    }

    nodeIds.add(startNodeId);

    const fwdVisited = new Set([startNodeId]);
    const fwdQueue = [startNodeId];
    let fwdHead = 0;
    while (fwdHead < fwdQueue.length) {
      const cur = fwdQueue[fwdHead++];
      for (const e of fwd.get(cur) || []) {
        edgeKeys.add(edgeKey(e));
        nodeIds.add(e.to);
        if (!fwdVisited.has(e.to)) {
          fwdVisited.add(e.to);
          fwdQueue.push(e.to);
        }
      }
    }

    const revVisited = new Set([startNodeId]);
    const revQueue = [startNodeId];
    let revHead = 0;
    while (revHead < revQueue.length) {
      const cur = revQueue[revHead++];
      for (const e of rev.get(cur) || []) {
        edgeKeys.add(edgeKey(e));
        nodeIds.add(e.from);
        if (!revVisited.has(e.from)) {
          revVisited.add(e.from);
          revQueue.push(e.from);
        }
      }
    }

    return { nodeIds, edgeKeys };
  }

  function applyPathHighlight() {
    const sl = currentSlice();
    const focusNodeId = state.hoveredNodeId || state.selectedNodeId;
    const hasNodes = state.nodeCardMap.has(focusNodeId) || state.dagNodeMap.has(focusNodeId);

    const applyForEdgeSelection = (edgeObj) => {
      const endpointSet = new Set(edgeObj ? [edgeObj.from, edgeObj.to] : []);
      for (const [nodeId, card] of state.nodeCardMap.entries()) {
        const active = endpointSet.has(nodeId);
        card.classList.toggle('is-path-active', active);
        card.classList.toggle('is-dimmed', card.dataset.filterDimmed === 'true' || (Boolean(edgeObj) && !active));
      }
      for (const [nodeId, dagNode] of state.dagNodeMap.entries()) {
        const active = endpointSet.has(nodeId);
        dagNode.classList.toggle('is-path-active', active);
        dagNode.classList.toggle('is-dimmed', dagNode.dataset.filterDimmed === 'true' || (Boolean(edgeObj) && !active));
      }
      for (const path of state.edgePaths) {
        const match = path.dataset.edgeKey === state.selectedEdgeKey;
        path.classList.toggle('is-highlighted', match);
        path.classList.toggle('is-dimmed', !match);
      }
      for (const path of state.dagEdgePaths) {
        const match = path.dataset.edgeKey === state.selectedEdgeKey;
        path.classList.toggle('is-highlighted', match);
        path.classList.toggle('is-selected', match);
        path.classList.toggle('is-dimmed', !match);
      }
      for (const lbl of state.dagEdgeLabels) {
        const match = lbl.dataset.edgeKey === state.selectedEdgeKey;
        lbl.classList.toggle('is-highlighted', match);
        lbl.classList.toggle('is-selected', match);
        lbl.classList.toggle('is-dimmed', !match);
      }
    };

    if (state.selectedEdgeKey && !state.hoveredNodeId) {
      const edgeObj = (sl && sl.edges || []).find((e) => edgeKey(e) === state.selectedEdgeKey) || null;
      applyForEdgeSelection(edgeObj);
      return;
    }

    if (focusNodeId && sl && hasNodes) {
      const traced = computeConnectedPath(sl, focusNodeId);
      for (const [nodeId, card] of state.nodeCardMap.entries()) {
        const inPath = traced.nodeIds.has(nodeId);
        card.classList.toggle('is-path-active', inPath && nodeId !== state.selectedNodeId);
        card.classList.toggle('is-dimmed', card.dataset.filterDimmed === 'true' || !inPath);
      }
      for (const [nodeId, dagNode] of state.dagNodeMap.entries()) {
        const inPath = traced.nodeIds.has(nodeId);
        dagNode.classList.toggle('is-path-active', inPath && nodeId !== state.selectedNodeId);
        dagNode.classList.toggle('is-dimmed', dagNode.dataset.filterDimmed === 'true' || !inPath);
      }
      for (const path of state.edgePaths) {
        const inPath = traced.edgeKeys.has(path.dataset.edgeKey);
        path.classList.toggle('is-highlighted', inPath);
        path.classList.toggle('is-dimmed', !inPath);
      }
      for (const path of state.dagEdgePaths) {
        const inPath = traced.edgeKeys.has(path.dataset.edgeKey);
        path.classList.toggle('is-highlighted', inPath);
        path.classList.remove('is-selected');
        path.classList.toggle('is-dimmed', !inPath);
      }
      for (const lbl of state.dagEdgeLabels) {
        const inPath = traced.edgeKeys.has(lbl.dataset.edgeKey);
        lbl.classList.toggle('is-highlighted', inPath);
        lbl.classList.remove('is-selected');
        lbl.classList.toggle('is-dimmed', !inPath);
      }
      return;
    }

    for (const card of state.nodeCardMap.values()) {
      card.classList.remove('is-path-active');
      card.classList.toggle('is-dimmed', card.dataset.filterDimmed === 'true');
    }
    for (const dagNode of state.dagNodeMap.values()) {
      dagNode.classList.remove('is-path-active');
      dagNode.classList.toggle('is-dimmed', dagNode.dataset.filterDimmed === 'true');
    }
    for (const path of state.edgePaths) {
      path.classList.remove('is-highlighted', 'is-dimmed');
    }
    for (const path of state.dagEdgePaths) {
      path.classList.remove('is-highlighted', 'is-selected', 'is-dimmed');
    }
    for (const lbl of state.dagEdgeLabels) {
      lbl.classList.remove('is-highlighted', 'is-selected', 'is-dimmed');
    }
  }

  function createArrowMarker(id, color) {
    const marker = document.createElementNS(SVG_NS, 'marker');
    marker.setAttribute('id', id);
    marker.setAttribute('viewBox', '0 0 10 8');
    marker.setAttribute('refX', '8');
    marker.setAttribute('refY', '4');
    marker.setAttribute('markerWidth', '7');
    marker.setAttribute('markerHeight', '6');
    marker.setAttribute('orient', 'auto-start-reverse');
    marker.setAttribute('markerUnits', 'strokeWidth');

    const tip = document.createElementNS(SVG_NS, 'path');
    tip.setAttribute('d', 'M 0 1 L 8 4 L 0 7 z');
    tip.setAttribute('fill', color);
    marker.appendChild(tip);
    return marker;
  }

  function createMarkerDefs(prefix) {
    const defs = document.createElementNS(SVG_NS, 'defs');
    const markerPalette = [
      ['default', '#94a3b8'],
      ['intra', '#7dd3fc'],
      ['guarded', '#34d399'],
      ['unguarded', '#f87171'],
      ['added', '#4ade80'],
      ['modified', '#fbbf24'],
      ['removed', '#fb7185'],
    ];
    for (const [suffix, color] of markerPalette) {
      defs.appendChild(createArrowMarker(prefix + suffix, color));
    }
    return defs;
  }

  const EDGE_KIND_ACCESSIBLE = {
    routes_to: 'routes to',
    guards: 'guards',
    calls: 'calls',
    reads_writes: 'reads or writes',
  };

  function edgeAriaLabel(e) {
    const kindDesc = (e.kind && Object.prototype.hasOwnProperty.call(EDGE_KIND_ACCESSIBLE, e.kind))
      ? EDGE_KIND_ACCESSIBLE[e.kind]
      : (e.kind || 'calls');
    return 'Edge ' + e.from + ' ' + kindDesc + ' ' + e.to + ' (' + (e.kind || 'calls') + (e.unguarded_risk ? ', unguarded risk' : '') + ')';
  }

  function selectEdgeByKey(e) {
    state.selectedEdgeKey = edgeKey(e);
    state.selectedNodeId = '';
    state.hoveredNodeId = '';
    renderSliceCanvas();
    renderInspector();
    announce('Inspecting edge ' + e.from + ' to ' + e.to);
  }

  function bindSvgButton(targetEl, onActivate, hoverNodeId) {
    targetEl.addEventListener('click', (ev) => {
      if (state.callflowSuppressClick) {
        ev.stopPropagation();
        return;
      }
      onActivate();
    });
    targetEl.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        ev.preventDefault();
        onActivate();
      } else if (ev.key === ' ') {
        ev.preventDefault();
      }
    });
    targetEl.addEventListener('keyup', (ev) => {
      if (ev.key === ' ') {
        ev.preventDefault();
        onActivate();
      }
    });
    if (hoverNodeId) {
      targetEl.addEventListener('mouseenter', () => {
        if (state.hoveredNodeId !== hoverNodeId) {
          state.hoveredNodeId = hoverNodeId;
          applyPathHighlight();
        }
      });
      targetEl.addEventListener('mouseleave', () => {
        if (state.hoveredNodeId === hoverNodeId) {
          state.hoveredNodeId = '';
          applyPathHighlight();
        }
      });
      targetEl.addEventListener('focus', () => {
        if (state.hoveredNodeId !== hoverNodeId) {
          state.hoveredNodeId = hoverNodeId;
          applyPathHighlight();
        }
      });
      targetEl.addEventListener('blur', () => {
        if (state.hoveredNodeId === hoverNodeId) {
          state.hoveredNodeId = '';
          applyPathHighlight();
        }
      });
    }
  }

  function drawEdgeOverlay() {
    const svg = dom.edgeLayer;
    const stage = dom.swimlaneStage;
    if (!stage || stage.hidden) return;
    const sl = currentSlice();
    const stageRect = stage.getBoundingClientRect();
    let width = Math.max(stage.scrollWidth, stage.clientWidth);
    const height = Math.max(stage.scrollHeight, stage.clientHeight);

    const nodeLayerMap = new Map();
    if (sl) {
      for (const n of sl.nodes || []) {
        nodeLayerMap.set(n.id, n.layer);
      }
    }

    const children = [createMarkerDefs('arrow-')];
    const intraCountByLane = new Map();
    const edgePaths = [];
    let maxExtentX = width;

    for (const e of state.edgeList) {
      const fromEl = state.nodeCardMap.get(e.from);
      const toEl = state.nodeCardMap.get(e.to);
      if (!fromEl || !toEl) continue;

      const fr = fromEl.getBoundingClientRect();
      const tr = toEl.getBoundingClientRect();
      const fromLayer = nodeLayerMap.get(e.from) || '';
      const toLayer = nodeLayerMap.get(e.to) || '';
      const isIntraLane = (fromLayer && toLayer && fromLayer === toLayer) || Math.abs(fr.left - tr.left) < 20;

      let d = '';
      if (isIntraLane) {
        const laneKey = fromLayer || String(Math.round(fr.left));
        const intraIdx = intraCountByLane.get(laneKey) || 0;
        intraCountByLane.set(laneKey, intraIdx + 1);

        const x1 = fr.right - stageRect.left + stage.scrollLeft;
        const y1 = fr.top + fr.height / 2 - stageRect.top + stage.scrollTop;
        const x2 = tr.right - stageRect.left + stage.scrollLeft + 2;
        const y2 = tr.top + tr.height / 2 - stageRect.top + stage.scrollTop;

        if (e.from === e.to) {
          const railX = x1 + 26;
          maxExtentX = Math.max(maxExtentX, railX + 12);
          d = `M ${x1} ${y1 - 6} C ${railX} ${y1 - 18}, ${railX} ${y1 + 18}, ${x1} ${y1 + 6}`;
        } else {
          const offset = 14 + (intraIdx % 5) * 9;
          const railX = Math.max(x1, x2) + offset;
          maxExtentX = Math.max(maxExtentX, railX + 12);
          d = `M ${x1} ${y1} C ${railX} ${y1}, ${railX} ${y2}, ${x2} ${y2}`;
        }
      } else if (tr.left >= fr.right - 8) {
        const x1 = fr.right - stageRect.left + stage.scrollLeft;
        const y1 = fr.top + fr.height / 2 - stageRect.top + stage.scrollTop;
        const x2 = tr.left - stageRect.left + stage.scrollLeft - 3;
        const y2 = tr.top + tr.height / 2 - stageRect.top + stage.scrollTop;
        const dx = Math.max(36, Math.abs(x2 - x1) * 0.45);
        d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      } else {
        const x1 = fr.left - stageRect.left + stage.scrollLeft;
        const y1 = fr.top + fr.height / 2 - stageRect.top + stage.scrollTop;
        const x2 = tr.right - stageRect.left + stage.scrollLeft + 3;
        const y2 = tr.top + tr.height / 2 - stageRect.top + stage.scrollTop;
        const archY = Math.min(y1, y2) - 28;
        const dx = Math.max(36, Math.abs(x1 - x2) * 0.45);
        d = `M ${x1} ${y1} C ${x1 - dx} ${archY}, ${x2 + dx} ${archY}, ${x2} ${y2}`;
      }

      const path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', d);
      path.setAttribute('tabindex', '0');
      path.setAttribute('role', 'button');
      path.setAttribute('aria-label', edgeAriaLabel(e));

      const key = edgeKey(e);
      path.dataset.edgeKey = key;
      path.dataset.from = e.from;
      path.dataset.to = e.to;

      const classes = ['edge-path'];
      let markerId = 'arrow-default';
      if (isIntraLane) {
        classes.push('edge-intra');
        markerId = 'arrow-intra';
      }
      if (e.unguarded_risk) {
        classes.push('edge-unguarded');
        markerId = 'arrow-unguarded';
      } else if ((e.controls || []).length > 0) {
        classes.push('edge-guarded');
        markerId = 'arrow-guarded';
      }
      if (state.mode === 'diff' && e.diff_state) {
        classes.push('edge-diff-' + e.diff_state);
        markerId = 'arrow-' + e.diff_state;
      }

      path.setAttribute('class', classes.join(' '));
      path.setAttribute('marker-end', 'url(#' + markerId + ')');
      bindSvgButton(path, () => selectEdgeByKey(e), '');

      children.push(path);
      edgePaths.push(path);
    }

    width = Math.max(width, Math.ceil(maxExtentX));
    svg.setAttribute('width', String(width));
    svg.setAttribute('height', String(height));
    svg.setAttribute('viewBox', '0 0 ' + width + ' ' + height);

    state.edgePaths = edgePaths;
    svg.replaceChildren(...children);
    applyPathHighlight();
  }

  function truncateDagText(str, maxLen) {
    const s = String(str || '');
    if (s.length <= maxLen) return s;
    return s.slice(0, Math.max(1, maxLen - 1)) + '…';
  }

  function computeCallFlowLayout(sl) {
    const displayGraph = collectSliceDisplayGraph(sl);
    const nodes = displayGraph.nodes;
    const edges = displayGraph.edges;
    const nodeById = displayGraph.nodeById;

    if (nodes.length === 0) {
      return {
        empty: true,
        nodes: [],
        edges: [],
        columns: [],
        depthCount: 0,
        cycleCount: 0,
        width: 0,
        height: 0,
      };
    }

    const fwd = new Map();
    const rev = new Map();
    for (const n of nodes) {
      fwd.set(n.id, []);
      rev.set(n.id, []);
    }
    for (const e of edges) {
      if (e.from !== e.to) {
        if (fwd.has(e.from) && !fwd.get(e.from).includes(e.to)) {
          fwd.get(e.from).push(e.to);
        }
        if (rev.has(e.to) && !rev.get(e.to).includes(e.from)) {
          rev.get(e.to).push(e.from);
        }
      }
    }
    for (const list of fwd.values()) list.sort();
    for (const list of rev.values()) list.sort();

    // 1. visited-bounded BFS depth calculation from surface roots.
    const depthMap = new Map();
    const visited = new Set();
    const queue = [];

    const enqueueSeed = (id, depth) => {
      if (!id || visited.has(id) || !nodeById.has(id)) return;
      visited.add(id);
      depthMap.set(id, depth);
      queue.push(id);
    };

    if (sl.entrypoint) {
      enqueueSeed(sl.entrypoint.id, 0);
    }
    const otherSurfaces = nodes
      .filter((n) => n.layer === 'surface' && (!sl.entrypoint || n.id !== sl.entrypoint.id))
      .sort((a, b) => a.id.localeCompare(b.id));
    for (const n of otherSurfaces) {
      enqueueSeed(n.id, 0);
    }

    const drainQueue = () => {
      let qHead = 0;
      while (qHead < queue.length) {
        const cur = queue[qHead++];
        const curDepth = depthMap.get(cur);
        for (const nextId of fwd.get(cur) || []) {
          if (!visited.has(nextId)) {
            visited.add(nextId);
            depthMap.set(nextId, curDepth + 1);
            queue.push(nextId);
          }
        }
      }
    };
    drainQueue();

    const layerOrder = { surface: 0, middleware: 1, domain: 2, sink: 3 };
    if (visited.size < nodes.length) {
      const remaining = nodes
        .filter((n) => !visited.has(n.id))
        .sort((a, b) => {
          const degDiff = ((rev.get(a.id) || []).length === 0 ? 0 : 1) - ((rev.get(b.id) || []).length === 0 ? 0 : 1);
          if (degDiff !== 0) return degDiff;
          const la = layerOrder[a.layer] ?? 9;
          const lb = layerOrder[b.layer] ?? 9;
          if (la !== lb) return la - lb;
          return a.id.localeCompare(b.id);
        });
      for (const seed of remaining) {
        if (visited.has(seed.id)) continue;
        const childDepths = (fwd.get(seed.id) || [])
          .filter((cid) => depthMap.has(cid))
          .map((cid) => depthMap.get(cid));
        const seedDepth = childDepths.length > 0 ? Math.max(0, Math.min(...childDepths) - 1) : 0;
        enqueueSeed(seed.id, seedDepth);
        drainQueue();
      }
    }

    // 2. Group nodes by BFS depth column and sort via parent barycenter to minimize crossings.
    let maxDepth = 0;
    for (const d of depthMap.values()) {
      if (d > maxDepth) maxDepth = d;
    }
    const columns = Array.from({ length: maxDepth + 1 }, () => []);
    for (const n of nodes) {
      const d = depthMap.get(n.id) ?? 0;
      columns[d].push(n);
    }

    const rowIdxById = new Map();
    for (let d = 0; d <= maxDepth; d++) {
      columns[d].sort((a, b) => {
        if (d > 0) {
          const barycenter = (id) => {
            const parents = (rev.get(id) || []).filter((pid) => (depthMap.get(pid) ?? d) < d && rowIdxById.has(pid));
            if (parents.length === 0) return Number.POSITIVE_INFINITY;
            let sum = 0;
            for (const pid of parents) sum += rowIdxById.get(pid);
            return sum / parents.length;
          };
          const ba = barycenter(a.id);
          const bb = barycenter(b.id);
          if (ba !== bb) return ba - bb;
        }
        const la = layerOrder[a.layer] ?? 9;
        const lb = layerOrder[b.layer] ?? 9;
        if (la !== lb) return la - lb;
        const nc = (a.name || a.id).localeCompare(b.name || b.id);
        if (nc !== 0) return nc;
        return a.id.localeCompare(b.id);
      });
      columns[d].forEach((n, idx) => rowIdxById.set(n.id, idx));
    }

    // 3. Classify edges and size corridors dynamically for zero card-over-line occlusion.
    const intraCountByCol = new Array(maxDepth + 1).fill(0);
    let skipTotal = 0;
    let backTotal = 0;
    let cycleCount = 0;
    let backToZero = false;

    const classifiedEdges = edges.map((e) => {
      const fd = depthMap.get(e.from) ?? 0;
      const td = depthMap.get(e.to) ?? 0;
      let routeKind = 'adjacent';
      if (fd === td) {
        routeKind = 'intra';
        intraCountByCol[fd] = (intraCountByCol[fd] || 0) + 1;
        if (e.from === e.to) cycleCount++;
      } else if (td < fd) {
        routeKind = 'back';
        backTotal++;
        cycleCount++;
        if (td === 0) backToZero = true;
      } else if (td > fd + 1) {
        routeKind = 'skip';
        skipTotal++;
      }
      return { edge: e, key: edgeKey(e), fromDepth: fd, toDepth: td, routeKind };
    });

    const LEFT_MARGIN = backToZero ? 72 : 36;
    const TOP_HEADER_H = 44;
    const TRACK_STEP = 28;
    const TOP_MARGIN = TOP_HEADER_H + (skipTotal > 0 ? 32 + skipTotal * TRACK_STEP : 20);

    const colGap = new Array(maxDepth + 1).fill(CALLFLOW_BASE_COL_GAP);
    for (let d = 0; d <= maxDepth; d++) {
      const kIntra = Math.min(intraCountByCol[d] || 0, 10);
      if (kIntra > 0) {
        colGap[d] = Math.max(CALLFLOW_BASE_COL_GAP, 130 + kIntra * 20);
      }
    }
    const colX = new Array(maxDepth + 1).fill(LEFT_MARGIN);
    for (let d = 1; d <= maxDepth; d++) {
      colX[d] = colX[d - 1] + CALLFLOW_NODE_W + colGap[d - 1];
    }

    const boxById = new Map();
    const layoutNodes = [];
    let maxColBottom = TOP_MARGIN + CALLFLOW_NODE_H;
    for (let d = 0; d <= maxDepth; d++) {
      const colNodes = columns[d];
      colNodes.forEach((n, rowIdx) => {
        const x = colX[d];
        const y = TOP_MARGIN + rowIdx * (CALLFLOW_NODE_H + CALLFLOW_ROW_GAP);
        const box = {
          node: n,
          depth: d,
          row: rowIdx,
          x,
          y,
          w: CALLFLOW_NODE_W,
          h: CALLFLOW_NODE_H,
        };
        boxById.set(n.id, box);
        layoutNodes.push(box);
        maxColBottom = Math.max(maxColBottom, y + CALLFLOW_NODE_H);
      });
    }

    // 4. Distribute outgoing and incoming port offsets along node edges by partner Y.
    const outPortsByNode = new Map();
    const inLeftPortsByNode = new Map();
    const inRightPortsByNode = new Map();
    for (const n of nodes) {
      outPortsByNode.set(n.id, []);
      inLeftPortsByNode.set(n.id, []);
      inRightPortsByNode.set(n.id, []);
    }
    for (const ce of classifiedEdges) {
      if (ce.edge.from === ce.edge.to) continue;
      outPortsByNode.get(ce.edge.from).push(ce);
      if (ce.routeKind === 'intra') {
        inRightPortsByNode.get(ce.edge.to).push(ce);
      } else {
        inLeftPortsByNode.get(ce.edge.to).push(ce);
      }
    }

    const assignPorts = (list, getPartnerId, nodeId, portMap) => {
      const box = boxById.get(nodeId);
      if (!box || list.length === 0) return;
      list.sort((a, b) => {
        const pa = boxById.get(getPartnerId(a));
        const pb = boxById.get(getPartnerId(b));
        const ya = pa ? pa.y : 0;
        const yb = pb ? pb.y : 0;
        if (ya !== yb) return ya - yb;
        return a.key.localeCompare(b.key);
      });
      const count = list.length;
      const usableTop = box.y + 20;
      const usableBottom = box.y + box.h - 20;
      list.forEach((ce, idx) => {
        const y = count === 1
          ? box.y + box.h / 2
          : usableTop + ((usableBottom - usableTop) * idx) / (count - 1);
        portMap.set(ce.key, y);
      });
    };

    const outPortY = new Map();
    const inPortY = new Map();
    for (const n of nodes) {
      assignPorts(outPortsByNode.get(n.id), (ce) => ce.edge.to, n.id, outPortY);
      assignPorts(inLeftPortsByNode.get(n.id), (ce) => ce.edge.from, n.id, inPortY);
      assignPorts(inRightPortsByNode.get(n.id), (ce) => ce.edge.from, n.id, inPortY);
    }

    // 5. Route edges across unobstructed gaps and top/bottom corridors.
    const skipList = classifiedEdges
      .filter((ce) => ce.routeKind === 'skip')
      .sort((a, b) => {
        const spanDiff = (a.toDepth - a.fromDepth) - (b.toDepth - b.fromDepth);
        if (spanDiff !== 0) return spanDiff;
        return (boxById.get(a.edge.from).y) - (boxById.get(b.edge.from).y);
      });
    const skipIndexByKey = new Map();
    skipList.forEach((ce, idx) => skipIndexByKey.set(ce.key, idx));

    const backList = classifiedEdges
      .filter((ce) => ce.routeKind === 'back')
      .sort((a, b) => {
        const spanDiff = (a.fromDepth - a.toDepth) - (b.fromDepth - b.toDepth);
        if (spanDiff !== 0) return spanDiff;
        return (boxById.get(a.edge.from).y) - (boxById.get(b.edge.from).y);
      });
    const backIndexByKey = new Map();
    backList.forEach((ce, idx) => backIndexByKey.set(ce.key, idx));

    const intraCursorByCol = new Map();
    const placedLabels = [];
    const layoutEdges = [];
    let maxExtentX = colX[maxDepth] + CALLFLOW_NODE_W + (intraCountByCol[maxDepth] > 0 ? colGap[maxDepth] : 48);

    const collidesWithLabels = (lx, ly, pillW) => {
      for (const prev of placedLabels) {
        if (Math.abs(lx - prev.lx) < (pillW + prev.pillW) / 2 + 8 && Math.abs(ly - prev.ly) < 22) {
          return true;
        }
      }
      return false;
    };

    const cubicPoint = (p0x, p0y, p1x, p1y, p2x, p2y, p3x, p3y, t) => {
      const mt = 1 - t;
      const mt2 = mt * mt;
      const t2 = t * t;
      return {
        x: mt2 * mt * p0x + 3 * mt2 * t * p1x + 3 * mt * t2 * p2x + t2 * t * p3x,
        y: mt2 * mt * p0y + 3 * mt2 * t * p1y + 3 * mt * t2 * p2y + t2 * t * p3y,
      };
    };

    for (const ce of classifiedEdges) {
      const e = ce.edge;
      const fromBox = boxById.get(e.from);
      const toBox = boxById.get(e.to);
      if (!fromBox || !toBox) continue;

      const labelText = e.kind || 'calls';
      const pillW = Math.max(54, labelText.length * 6.8 + 16);
      const y1 = e.from === e.to ? (fromBox.y + fromBox.h / 2) : (outPortY.get(ce.key) ?? (fromBox.y + fromBox.h / 2));
      const y2 = e.from === e.to ? (toBox.y + toBox.h / 2) : (inPortY.get(ce.key) ?? (toBox.y + toBox.h / 2));

      let d = '';
      let lx = 0;
      let ly = 0;

      if (ce.routeKind === 'intra') {
        const idx = intraCursorByCol.get(ce.fromDepth) || 0;
        intraCursorByCol.set(ce.fromDepth, idx + 1);
        const railIdx = idx % 10;
        const x1 = fromBox.x + fromBox.w;
        const x2 = toBox.x + toBox.w + 4;
        const railX = Math.max(x1, x2) + (e.from === e.to ? 42 : 34) + railIdx * 18;
        maxExtentX = Math.max(maxExtentX, railX + pillW + 24);

        if (e.from === e.to) {
          d = `M ${x1} ${y1 - 8} C ${railX} ${y1 - 24}, ${railX} ${y1 + 24}, ${x2} ${y1 + 8}`;
          lx = railX * 0.75 + x1 * 0.25 + 10;
          ly = y1;
        } else {
          d = `M ${x1} ${y1} C ${railX} ${y1}, ${railX} ${y2}, ${x2} ${y2}`;
          lx = railX * 0.75 + x1 * 0.25;
          ly = (y1 + y2) / 2;
        }
        const minLx = x1 + pillW / 2 + 8;
        const maxLx = ce.fromDepth < maxDepth ? (colX[ce.fromDepth + 1] - pillW / 2 - 8) : (maxExtentX - pillW / 2 - 8);
        lx = Math.max(minLx, Math.min(maxLx, lx));
        const baseLy = ly;
        for (const dy of [0, -24, 24, -48, 48]) {
          if (!collidesWithLabels(lx, baseLy + dy, pillW)) {
            ly = baseLy + dy;
            break;
          }
        }
      } else if (ce.routeKind === 'skip') {
        const skipIdx = skipIndexByKey.get(ce.key) || 0;
        const laneY = TOP_MARGIN - 26 - skipIdx * TRACK_STEP;
        const x1 = fromBox.x + fromBox.w;
        const x2 = toBox.x - 4;
        const exitX = x1 + 18 + (skipIdx % 6) * 8;
        const entryX = toBox.x - 20 - (skipIdx % 6) * 8;
        const r = 10;
        d = [
          'M', x1, y1,
          'L', exitX - r, y1,
          'Q', exitX, y1, exitX, y1 - r,
          'L', exitX, laneY + r,
          'Q', exitX, laneY, exitX + r, laneY,
          'L', entryX - r, laneY,
          'Q', entryX, laneY, entryX, laneY + r,
          'L', entryX, y2 - r,
          'Q', entryX, y2, entryX + r, y2,
          'L', x2, y2,
        ].join(' ');
        lx = (exitX + entryX) / 2;
        ly = laneY;
      } else if (ce.routeKind === 'back') {
        const backIdx = backIndexByKey.get(ce.key) || 0;
        const laneY = maxColBottom + 28 + backIdx * TRACK_STEP;
        const x1 = fromBox.x + fromBox.w;
        const x2 = toBox.x - 4;
        const exitX = x1 + 18 + (backIdx % 6) * 8;
        const entryX = toBox.x - 20 - (backIdx % 6) * 8;
        const r = 10;
        maxExtentX = Math.max(maxExtentX, exitX + 24);
        d = [
          'M', x1, y1,
          'L', exitX - r, y1,
          'Q', exitX, y1, exitX, y1 + r,
          'L', exitX, laneY - r,
          'Q', exitX, laneY, exitX - r, laneY,
          'L', entryX + r, laneY,
          'Q', entryX, laneY, entryX, laneY - r,
          'L', entryX, y2 + r,
          'Q', entryX, y2, entryX + r, y2,
          'L', x2, y2,
        ].join(' ');
        lx = (exitX + entryX) / 2;
        ly = laneY;
      } else {
        const x1 = fromBox.x + fromBox.w;
        const x2 = toBox.x - 4;
        const span = x2 - x1;
        const cx1 = x1 + span * 0.45;
        const cx2 = x2 - span * 0.45;
        d = `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`;

        const minLx = x1 + pillW / 2 + 8;
        const maxLx = x2 - pillW / 2 - 8;
        let placed = false;
        for (const t of [0.5, 0.36, 0.64, 0.28, 0.72]) {
          const pt = cubicPoint(x1, y1, cx1, y1, cx2, y2, x2, y2, t);
          const candX = Math.max(minLx, Math.min(maxLx, pt.x));
          if (!collidesWithLabels(candX, pt.y, pillW)) {
            lx = candX;
            ly = pt.y;
            placed = true;
            break;
          }
        }
        if (!placed) {
          const midPt = cubicPoint(x1, y1, cx1, y1, cx2, y2, x2, y2, 0.5);
          lx = Math.max(minLx, Math.min(maxLx, midPt.x));
          ly = midPt.y;
          for (const dy of [-24, 24, -48, 48]) {
            if (!collidesWithLabels(lx, midPt.y + dy, pillW)) {
              ly = midPt.y + dy;
              break;
            }
          }
        }
      }

      placedLabels.push({ lx, ly, pillW });
      layoutEdges.push({
        edge: e,
        key: ce.key,
        routeKind: ce.routeKind,
        d,
        lx,
        ly,
        pillW,
        labelText,
      });
    }

    const totalHeight = Math.max(
      maxColBottom + (backTotal > 0 ? 40 + backTotal * TRACK_STEP : 36),
      260
    );
    const totalWidth = Math.max(Math.ceil(maxExtentX), 480);

    const depthCols = columns.map((colNodes, d) => ({
      depth: d,
      x: colX[d],
      w: CALLFLOW_NODE_W,
      count: colNodes.length,
    }));

    return {
      empty: false,
      nodes: layoutNodes,
      edges: layoutEdges,
      columns: depthCols,
      depthCount: maxDepth + 1,
      cycleCount,
      topMargin: TOP_MARGIN,
      width: totalWidth,
      height: totalHeight,
      truncated: displayGraph.truncated,
    };
  }

  function updateCallFlowSvgViewportBox() {
    if (!dom.callflowSvg || !dom.callflowViewportWrap) return { w: 960, h: 520, measured: false };
    const measured = dom.callflowViewportWrap.clientWidth > 0 && dom.callflowViewportWrap.clientHeight > 0;
    const w = Math.max(320, dom.callflowViewportWrap.clientWidth || 960);
    const h = Math.max(320, dom.callflowViewportWrap.clientHeight || 520);
    dom.callflowSvg.setAttribute('viewBox', '0 0 ' + w + ' ' + h);
    return { w, h, measured };
  }

  function applyCallFlowTransform() {
    const tr = state.callflowTransform;
    if (state.callflowViewportEl) {
      state.callflowViewportEl.setAttribute(
        'transform',
        'translate(' + tr.x.toFixed(2) + ' ' + tr.y.toFixed(2) + ') scale(' + tr.scale.toFixed(4) + ')'
      );
    }
    if (dom.callflowZoomReadout) {
      dom.callflowZoomReadout.textContent = Math.round(tr.scale * 100) + '%';
    }
  }

  function fitCallFlowView() {
    const layout = state.callflowLayout;
    if (!layout || layout.empty) return;
    const { w, h, measured } = updateCallFlowSvgViewportBox();
    const pad = 24;
    const scaleX = (w - pad * 2) / Math.max(1, layout.width);
    const scaleY = (h - pad * 2) / Math.max(1, layout.height);
    const nextScale = Math.min(1.15, Math.max(CALLFLOW_MIN_SCALE, Math.min(scaleX, scaleY)));
    const tx = Math.max(pad, (w - layout.width * nextScale) / 2);
    const ty = Math.max(pad, (h - layout.height * nextScale) / 2);
    state.callflowTransform = {
      x: tx,
      y: ty,
      scale: nextScale,
      fittedSliceId: state.activeSliceId,
      hadLayoutBox: measured,
    };
    applyCallFlowTransform();
  }

  function resetCallFlowView() {
    const { measured } = updateCallFlowSvgViewportBox();
    state.callflowTransform = {
      x: 20,
      y: 20,
      scale: 1,
      fittedSliceId: state.activeSliceId,
      hadLayoutBox: measured,
    };
    applyCallFlowTransform();
  }

  function zoomCallFlowBy(factor, anchorX, anchorY) {
    const { w, h } = updateCallFlowSvgViewportBox();
    const tr = state.callflowTransform;
    const cx = typeof anchorX === 'number' ? anchorX : w / 2;
    const cy = typeof anchorY === 'number' ? anchorY : h / 2;
    const nextScale = Math.min(CALLFLOW_MAX_SCALE, Math.max(CALLFLOW_MIN_SCALE, tr.scale * factor));
    const ratio = nextScale / tr.scale;
    tr.x = cx - (cx - tr.x) * ratio;
    tr.y = cy - (cy - tr.y) * ratio;
    tr.scale = nextScale;
    applyCallFlowTransform();
  }

  function buildDagNodeElement(box, unguardedTargets, blastOrigins, blastTargetId) {
    const n = box.node;
    const g = document.createElementNS(SVG_NS, 'g');
    const classes = ['dag-node', 'layer-' + (n.layer || 'domain')];
    const secFlags = collectNodeSecurityFlags(n);
    const isUnguarded = n.layer === 'sink' && unguardedTargets.has(n.id);

    if (n.id === state.selectedNodeId) classes.push('is-selected');
    if (n.id === blastTargetId) classes.push('is-blast-target');
    if (blastOrigins.has(n.id)) classes.push('is-blast-origin');
    if (isUnguarded || secFlags.high.length > 0) classes.push('is-unguarded-sink');
    else if (secFlags.warn.length > 0) classes.push('is-warn-node');
    if (state.mode === 'diff' && n.diff_state) classes.push('diff-' + n.diff_state);

    const filterDimmed = isNodeFilterDimmed(n);
    g.dataset.filterDimmed = filterDimmed ? 'true' : 'false';
    if (filterDimmed) classes.push('is-dimmed');

    g.setAttribute('class', classes.join(' '));
    g.setAttribute('transform', 'translate(' + box.x + ' ' + box.y + ')');
    g.setAttribute('tabindex', '0');
    g.setAttribute('role', 'button');
    g.dataset.nodeId = n.id;

    let statusText = '';
    let statusTone = '';
    if (isUnguarded) {
      statusText = 'UNGUARDED';
      statusTone = 'is-danger';
    } else if (secFlags.high.length > 0) {
      statusText = 'HIGH';
      statusTone = 'is-danger';
    } else if (secFlags.warn.length > 0) {
      statusText = 'WARN';
      statusTone = 'is-warn';
    } else if (n.layer === 'sink' || (n.controls || []).length > 0) {
      statusText = 'GUARDED';
      statusTone = 'is-safe';
    }

    const locText = n.file ? (n.file + (n.start_line ? ':' + n.start_line : '')) : n.id;
    const ariaParts = [
      'Depth ' + box.depth,
      n.layer,
      n.name,
      locText,
    ];
    if (statusText) ariaParts.push(statusText);
    g.setAttribute('aria-label', ariaParts.join(', '));

    const tip = document.createElementNS(SVG_NS, 'title');
    tip.textContent = n.name + ' (' + locText + ')' + (statusText ? ' [' + statusText + ']' : '');
    g.appendChild(tip);

    const rect = document.createElementNS(SVG_NS, 'rect');
    rect.setAttribute('class', 'dag-node-box');
    rect.setAttribute('x', '0');
    rect.setAttribute('y', '0');
    rect.setAttribute('width', String(box.w));
    rect.setAttribute('height', String(box.h));
    rect.setAttribute('rx', '8');
    rect.setAttribute('ry', '8');
    g.appendChild(rect);

    const accent = document.createElementNS(SVG_NS, 'rect');
    accent.setAttribute('class', 'dag-node-accent');
    accent.setAttribute('x', '0');
    accent.setAttribute('y', '0');
    accent.setAttribute('width', '5');
    accent.setAttribute('height', String(box.h));
    accent.setAttribute('rx', '3');
    g.appendChild(accent);

    const metaLbl = document.createElementNS(SVG_NS, 'text');
    metaLbl.setAttribute('class', 'dag-node-meta');
    metaLbl.setAttribute('x', '14');
    metaLbl.setAttribute('y', '20');
    const kindTag = n.sink_class ? ('sink:' + n.sink_class) : (n.kind || n.layer);
    metaLbl.textContent = 'D' + box.depth + ' · ' + truncateDagText(kindTag, 18);
    g.appendChild(metaLbl);

    if (statusText) {
      const badgeW = Math.max(46, statusText.length * 6.4 + 12);
      const badgeX = box.w - badgeW - 10;
      const badgeBg = document.createElementNS(SVG_NS, 'rect');
      badgeBg.setAttribute('class', 'dag-status-bg ' + statusTone);
      badgeBg.setAttribute('x', String(badgeX));
      badgeBg.setAttribute('y', '8');
      badgeBg.setAttribute('width', String(badgeW));
      badgeBg.setAttribute('height', '17');
      badgeBg.setAttribute('rx', '8.5');
      g.appendChild(badgeBg);

      const badgeTxt = document.createElementNS(SVG_NS, 'text');
      badgeTxt.setAttribute('class', 'dag-status-text ' + statusTone);
      badgeTxt.setAttribute('x', String(badgeX + badgeW / 2));
      badgeTxt.setAttribute('y', '20');
      badgeTxt.setAttribute('text-anchor', 'middle');
      badgeTxt.textContent = statusText;
      g.appendChild(badgeTxt);
    }

    const titleEl = document.createElementNS(SVG_NS, 'text');
    titleEl.setAttribute('class', 'dag-node-title');
    titleEl.setAttribute('x', '14');
    titleEl.setAttribute('y', '43');
    titleEl.textContent = truncateDagText(n.name, 26);
    g.appendChild(titleEl);

    const locEl = document.createElementNS(SVG_NS, 'text');
    locEl.setAttribute('class', 'dag-node-loc');
    locEl.setAttribute('x', '14');
    locEl.setAttribute('y', '62');
    locEl.textContent = truncateDagText(locText, 32);
    g.appendChild(locEl);

    const footerEl = document.createElementNS(SVG_NS, 'text');
    let footerClass = 'dag-node-footer';
    let footerText = '';
    const allFlags = secFlags.high.concat(secFlags.warn);
    if (allFlags.length > 0) {
      footerText = 'flags: ' + allFlags.join(', ');
      footerClass += secFlags.high.length > 0 ? ' is-danger' : ' is-warn';
    } else if ((n.controls || []).length > 0) {
      footerText = 'ctrl: ' + n.controls.join(', ');
      footerClass += ' is-safe';
    } else if ((n.reverse_reachable_from || []).length > 1) {
      footerText = n.reverse_reachable_from.length + ' callers';
    } else if (n.diff_state) {
      footerText = 'diff: ' + n.diff_state;
    }
    if (footerText) {
      footerEl.setAttribute('class', footerClass);
      footerEl.setAttribute('x', '14');
      footerEl.setAttribute('y', '80');
      footerEl.textContent = truncateDagText(footerText, 33);
      g.appendChild(footerEl);
    }

    bindSvgButton(g, () => onNodeClicked(n), n.id);
    return g;
  }

  function renderCallFlowDAG(slArg) {
    const sl = slArg !== undefined ? slArg : currentSlice();
    state.dagNodeMap.clear();
    state.dagEdgePaths = [];
    state.dagEdgeLabels = [];
    state.callflowViewportEl = null;

    if (!sl) {
      state.callflowLayout = null;
      if (dom.callflowDepthBadge) dom.callflowDepthBadge.textContent = '0 depths';
      if (dom.callflowCycleBadge) dom.callflowCycleBadge.hidden = true;
      if (dom.callflowViewportWrap) dom.callflowViewportWrap.hidden = true;
      if (dom.callflowEmpty) {
        dom.callflowEmpty.hidden = false;
        dom.callflowEmpty.textContent = 'No feature slices available to render.';
      }
      dom.callflowSvg.replaceChildren();
      return;
    }

    const layout = computeCallFlowLayout(sl);
    state.callflowLayout = layout;

    if (layout.empty) {
      if (dom.callflowDepthBadge) dom.callflowDepthBadge.textContent = '0 depths';
      if (dom.callflowCycleBadge) dom.callflowCycleBadge.hidden = true;
      if (dom.callflowViewportWrap) dom.callflowViewportWrap.hidden = true;
      if (dom.callflowEmpty) {
        dom.callflowEmpty.hidden = false;
        dom.callflowEmpty.textContent = 'No nodes in this feature slice.';
      }
      dom.callflowSvg.replaceChildren();
      return;
    }

    if (dom.callflowViewportWrap) dom.callflowViewportWrap.hidden = false;
    if (dom.callflowEmpty) dom.callflowEmpty.hidden = true;
    if (dom.callflowDepthBadge) {
      dom.callflowDepthBadge.textContent = layout.depthCount + ' BFS depth' + (layout.depthCount === 1 ? '' : 's') + (layout.truncated ? ' (capped)' : '');
    }
    if (dom.callflowCycleBadge) {
      if (layout.cycleCount > 0) {
        dom.callflowCycleBadge.hidden = false;
        dom.callflowCycleBadge.textContent = layout.cycleCount + ' back-edge' + (layout.cycleCount === 1 ? '' : 's');
      } else {
        dom.callflowCycleBadge.hidden = true;
      }
    }

    const svg = dom.callflowSvg;
    const defs = createMarkerDefs('cf-arrow-');
    const viewport = document.createElementNS(SVG_NS, 'g');
    viewport.setAttribute('id', 'callflow-viewport');
    state.callflowViewportEl = viewport;

    const guidesLayer = document.createElementNS(SVG_NS, 'g');
    guidesLayer.setAttribute('class', 'dag-depth-guides');
    const bandHeight = Math.max(120, layout.height - 24);
    for (const col of layout.columns) {
      const band = document.createElementNS(SVG_NS, 'rect');
      band.setAttribute('class', 'dag-depth-band');
      band.setAttribute('x', String(col.x - 10));
      band.setAttribute('y', '12');
      band.setAttribute('width', String(col.w + 20));
      band.setAttribute('height', String(bandHeight));
      band.setAttribute('rx', '10');
      guidesLayer.appendChild(band);

      const lbl = document.createElementNS(SVG_NS, 'text');
      lbl.setAttribute('class', 'dag-depth-label');
      lbl.setAttribute('x', String(col.x));
      lbl.setAttribute('y', '30');
      lbl.textContent = 'Depth ' + col.depth + ' (' + col.count + ')';
      guidesLayer.appendChild(lbl);
    }

    const edgesLayer = document.createElementNS(SVG_NS, 'g');
    edgesLayer.setAttribute('class', 'dag-edges-layer');
    const labelsLayer = document.createElementNS(SVG_NS, 'g');
    labelsLayer.setAttribute('class', 'dag-edge-labels-layer');

    const unguardedTargets = new Set();
    for (const le of layout.edges) {
      const e = le.edge;
      if (e.unguarded_risk) {
        unguardedTargets.add(e.to);
      }

      const path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', le.d);
      path.setAttribute('tabindex', '0');
      path.setAttribute('role', 'button');
      path.setAttribute('aria-label', edgeAriaLabel(e));
      path.dataset.edgeKey = le.key;

      const edgeClasses = ['dag-edge'];
      const labelClasses = ['dag-edge-label'];
      let markerSuffix = 'default';

      if (le.routeKind === 'intra') {
        edgeClasses.push('edge-intra');
        labelClasses.push('is-intra');
        markerSuffix = 'intra';
      } else if (le.routeKind === 'back') {
        edgeClasses.push('edge-back');
        labelClasses.push('is-back');
        markerSuffix = 'intra';
      }

      if (e.unguarded_risk) {
        edgeClasses.push('edge-unguarded');
        labelClasses.push('is-unguarded');
        markerSuffix = 'unguarded';
      } else if ((e.controls || []).length > 0) {
        edgeClasses.push('edge-guarded');
        labelClasses.push('is-guarded');
        markerSuffix = 'guarded';
      }

      if (state.mode === 'diff' && e.diff_state) {
        edgeClasses.push('edge-diff-' + e.diff_state);
        markerSuffix = e.diff_state;
      }

      path.setAttribute('class', edgeClasses.join(' '));
      path.setAttribute('marker-end', 'url(#cf-arrow-' + markerSuffix + ')');
      bindSvgButton(path, () => selectEdgeByKey(e), '');
      edgesLayer.appendChild(path);
      state.dagEdgePaths.push(path);

      const lblGroup = document.createElementNS(SVG_NS, 'g');
      lblGroup.setAttribute('class', labelClasses.join(' '));
      lblGroup.setAttribute('transform', 'translate(' + le.lx.toFixed(1) + ' ' + le.ly.toFixed(1) + ')');
      lblGroup.setAttribute('tabindex', '0');
      lblGroup.setAttribute('role', 'button');
      lblGroup.setAttribute('aria-label', edgeAriaLabel(e));
      lblGroup.dataset.edgeKey = le.key;

      const lblBg = document.createElementNS(SVG_NS, 'rect');
      lblBg.setAttribute('class', 'dag-edge-label-bg');
      lblBg.setAttribute('x', String(-le.pillW / 2));
      lblBg.setAttribute('y', '-10');
      lblBg.setAttribute('width', String(le.pillW));
      lblBg.setAttribute('height', '20');
      lblBg.setAttribute('rx', '10');
      lblGroup.appendChild(lblBg);

      const lblText = document.createElementNS(SVG_NS, 'text');
      lblText.setAttribute('class', 'dag-edge-label-text');
      lblText.setAttribute('x', '0');
      lblText.setAttribute('y', '3.5');
      lblText.setAttribute('text-anchor', 'middle');
      lblText.textContent = le.labelText;
      lblGroup.appendChild(lblText);

      bindSvgButton(lblGroup, () => selectEdgeByKey(e), '');
      labelsLayer.appendChild(lblGroup);
      state.dagEdgeLabels.push(lblGroup);
    }

    const blastOrigins = new Set(
      state.blastRadius ? (state.blastRadius.entrypoints || []).map((ep) => ep.id) : []
    );
    const blastTargetId = state.blastRadius && state.blastRadius.target ? state.blastRadius.target.id : '';

    const nodesLayer = document.createElementNS(SVG_NS, 'g');
    nodesLayer.setAttribute('class', 'dag-nodes-layer');
    for (const box of layout.nodes) {
      const nodeEl = buildDagNodeElement(box, unguardedTargets, blastOrigins, blastTargetId);
      nodesLayer.appendChild(nodeEl);
      state.dagNodeMap.set(box.node.id, nodeEl);
    }

    viewport.appendChild(guidesLayer);
    viewport.appendChild(edgesLayer);
    viewport.appendChild(nodesLayer);
    viewport.appendChild(labelsLayer);

    const activeEl = document.activeElement;
    const priorFocusNodeId = (activeEl && svg.contains(activeEl) && activeEl.dataset) ? (activeEl.dataset.nodeId || '') : '';
    const priorFocusEdgeKey = (activeEl && svg.contains(activeEl) && activeEl.dataset && !priorFocusNodeId) ? (activeEl.dataset.edgeKey || '') : '';

    const svgTitle = document.createElementNS(SVG_NS, 'title');
    svgTitle.textContent = 'Topological call-flow DAG for ' + ((sl.entrypoint && sl.entrypoint.name) || sl.feature_id);
    svg.replaceChildren(svgTitle, defs, viewport);

    updateCallFlowSvgViewportBox();
    if (state.callflowTransform.fittedSliceId !== sl.feature_id) {
      fitCallFlowView();
    } else {
      applyCallFlowTransform();
    }
    applyPathHighlight();

    if (priorFocusNodeId && state.dagNodeMap.has(priorFocusNodeId)) {
      const target = state.dagNodeMap.get(priorFocusNodeId);
      if (target && typeof target.focus === 'function') target.focus({ preventScroll: true });
    } else if (priorFocusEdgeKey) {
      const target = state.dagEdgePaths.find((p) => p.dataset.edgeKey === priorFocusEdgeKey);
      if (target && typeof target.focus === 'function') target.focus({ preventScroll: true });
    }
  }

  async function onNodeClicked(node) {
    state.selectedNodeId = node.id;
    state.selectedEdgeKey = '';

    if (state.mode === 'security' || node.layer === 'sink') {
      await triggerBlastRadius(node.id, false);
    } else {
      renderSliceCanvas();
      renderInspector();
    }
    announce('Inspecting node ' + node.name);
  }

  async function triggerBlastRadius(nodeId, jumpToFirstAffected) {
    const reqSeq = ++state.blastReqSeq;
    try {
      const br = await apiGet('/api/blast-radius?id=' + encodeURIComponent(nodeId));
      if (reqSeq !== state.blastReqSeq) return false;
      state.blastRadius = br;
      state.selectedNodeId = br.target.id;
      state.selectedEdgeKey = '';

      if (jumpToFirstAffected && Array.isArray(br.affected_slices) && br.affected_slices.length > 0) {
        const preferred = (br.unguarded_entrypoints && br.unguarded_entrypoints[0]) || br.affected_slices[0];
        state.activeSliceId = preferred;
        if (state.mode === 'security') {
          state.securityView = 'swimlane';
        }
      }
      renderAll();
      return true;
    } catch (err) {
      if (reqSeq !== state.blastReqSeq) return false;
      announce('Blast radius lookup failed: ' + err.message);
      renderAll();
      return true;
    }
  }

  function renderDiffPanel() {
    if (state.mode !== 'diff' || !state.delta) {
      dom.diffPanel.hidden = true;
      dom.diffPanelBody.replaceChildren();
      return;
    }

    dom.diffPanel.hidden = false;
    dom.diffRefBadge.textContent = (state.delta.base_ref || 'base') + ' -> ' + (state.delta.head_ref || 'working');

    const blocks = [];

    const changedFiles = state.delta.changed_files || [];
    const fileSec = el('div', 'inspector-section');
    fileSec.appendChild(el('h3', '', 'Changed Files (' + changedFiles.length + ')'));
    if (changedFiles.length === 0) {
      fileSec.appendChild(el('p', 'inspector-kv', 'No repository files changed.'));
    } else {
      const ul = el('ul', 'diff-list');
      for (const cf of changedFiles) {
        ul.appendChild(el('li', '', '[' + (cf.status || 'modified') + '] ' + cf.path));
      }
      fileSec.appendChild(ul);
    }
    blocks.push(fileSec);

    const removedNodes = state.delta.removed_nodes || [];
    const remSec = el('div', 'inspector-section');
    remSec.appendChild(el('h3', '', 'Removed Nodes (' + removedNodes.length + ')'));
    if (removedNodes.length === 0) {
      remSec.appendChild(el('p', 'inspector-kv', 'No architectural nodes removed.'));
    } else {
      const ul = el('ul', 'diff-list');
      for (const rn of removedNodes) {
        ul.appendChild(el('li', '', '[' + rn.layer + '] ' + rn.name + ' (' + rn.id + ')'));
      }
      remSec.appendChild(ul);
    }
    blocks.push(remSec);

    dom.diffPanelBody.replaceChildren(...blocks);
  }

  function findNodeById(id) {
    const sl = currentSlice();
    if (sl) {
      const inSlice = (sl.nodes || []).find((n) => n.id === id);
      if (inSlice) return inSlice;
    }
    if (state.graph && Array.isArray(state.graph.nodes)) {
      const inGraph = state.graph.nodes.find((n) => n.id === id);
      if (inGraph) return inGraph;
    }
    if (state.delta && Array.isArray(state.delta.removed_nodes)) {
      return state.delta.removed_nodes.find((n) => n.id === id) || null;
    }
    return null;
  }

  const SINK_REMEDIATION = {
    sql: {
      title: 'Unguarded SQL Sink',
      why: 'Untrusted input can reach a database query/exec call without recognized validation or authorization controls, risking SQL injection or unauthorized data access.',
      actions: [
        'Use parameterized queries ($1 / ?) instead of string concatenation or fmt.Sprintf.',
        'Enforce authentication and authorization middleware on the upstream entrypoint.',
        'Validate and bound caller-supplied identifiers, sort columns, and pagination limits against an allowlist.',
      ],
      snippet: 'row := db.QueryRowContext(ctx, "SELECT id, email FROM users WHERE id = $1", userID)',
    },
    exec: {
      title: 'Unguarded Command Execution Sink',
      why: 'Caller-influenced data may reach os/exec without recognized auth or input allowlisting, risking arbitrary command execution or argument injection.',
      actions: [
        'Use a fixed binary path and explicit allowlisted arguments; never invoke "sh -c" with dynamic strings.',
        'Switch to exec.CommandContext with a bounded context.WithTimeout and explicit minimal env.',
        'Gate the route or tool behind auth/RBAC middleware and validate inputs before the domain helper.',
      ],
      snippet: 'ctx, cancel := context.WithTimeout(parent, 5*time.Second)\ndefer cancel()\ncmd := exec.CommandContext(ctx, "/usr/bin/git", "status", "--porcelain")',
    },
    fs: {
      title: 'Unguarded Filesystem Sink',
      why: 'Path arguments may reach filesystem operations without os.OpenRoot confinement or path validation, risking "../" directory traversal or symlink escapes.',
      actions: [
        'Confine all reads and writes with os.OpenRoot(baseDir) and root.Open / root.OpenFile.',
        'Reject symlinks, absolute paths, and NUL bytes; validate file extensions and sizes.',
        'Gate destructive or sensitive file writes behind auth/RBAC middleware.',
      ],
      snippet: 'root, err := os.OpenRoot(baseDir)\nif err != nil { return err }\ndefer root.Close()\nf, err := root.Open(relPath)',
    },
    ssrf: {
      title: 'Unguarded Outbound HTTP / SSRF Sink',
      why: 'An outbound request can be triggered without recognized URL/IP allowlisting, risking Server-Side Request Forgery against loopback, RFC1918, or cloud metadata endpoints.',
      actions: [
        'Restrict URLs to https scheme and an explicit host allowlist (reject userinfo "@" and redirects).',
        'Pin resolved IPs in a custom net.Dialer.Control callback to block loopback, link-local (169.254.0.0/16), and private CIDRs.',
        'Configure http.Client{Timeout: 10 * time.Second} and disable automatic redirects across trust boundaries.',
      ],
      snippet: 'dialer := &net.Dialer{Timeout: 5 * time.Second, Control: rejectPrivateOrLoopbackIP}\nclient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: dialer.DialContext}}',
    },
    tls: {
      title: 'Unguarded TLS Configuration Sink',
      why: 'A TLS client or listener path lacks strict TLS version and certificate verification controls, risking protocol downgrade or man-in-the-middle interception.',
      actions: [
        'Set MinVersion: tls.VersionTLS13 (or tls.VersionTLS12) explicitly on &tls.Config{}.',
        'Keep InsecureSkipVerify false and verify server hostnames against a trusted CertPool.',
      ],
      snippet: 'tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: certPool}',
    },
    secret: {
      title: 'Unguarded Secret / Credential Sink',
      why: 'Code accesses environment variables, keychains, or credential stores without recognized auth/authz gating, risking secret exposure if reachable from an external surface.',
      actions: [
        'Require authenticated, least-privilege middleware before accessing secrets.',
        'Never echo, log, or serialize raw secret values into HTTP/MCP responses or error messages.',
        'Scope secret lookups to minimal required keys and zeroize sensitive buffers when done.',
      ],
      snippet: 'if !isAuthorized(ctx) { return ErrForbidden }\ntoken, err := secretStore.ReadScoped(ctx, "api_token")',
    },
  };

  function buildRemediationGuidance(node, sl, edge) {
    const items = [];
    if (!node && !edge) return items;

    const targetNode = node || findNodeById(edge.to);
    const flags = collectNodeSecurityFlags(targetNode);

    if (flags.high.includes('insecure_skip_verify')) {
      items.push({
        severity: 'danger',
        title: 'TLS Certificate Verification Disabled (insecure_skip_verify)',
        why: 'InsecureSkipVerify: true disables X.509 chain and hostname verification, allowing trivial active man-in-the-middle interception.',
        actions: [
          'Remove InsecureSkipVerify: true from &tls.Config{} and any post-literal mutations.',
          'For self-signed or private CAs, load the root certificate into an x509.CertPool via RootCAs.',
          'Enforce MinVersion: tls.VersionTLS13.',
        ],
        snippet: 'pool := x509.NewCertPool()\npool.AppendCertsFromPEM(caPEM)\ncfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}',
      });
    }

    if (flags.high.includes('weak_tls')) {
      items.push({
        severity: 'danger',
        title: 'Weak TLS Protocol Version (weak_tls)',
        why: 'Permitting SSLv3 or TLS 1.0/1.1 exposes connections to known padding-oracle and downgrade attacks.',
        actions: [
          'Set MinVersion: tls.VersionTLS13 (or at minimum tls.VersionTLS12).',
          'Remove any MaxVersion cap that restricts negotiation below TLS 1.2.',
        ],
        snippet: 'cfg := &tls.Config{MinVersion: tls.VersionTLS13}',
      });
    }

    if (flags.warn.includes('missing_timeout')) {
      items.push({
        severity: 'warn',
        title: 'Unbounded Network Dial / Client Timeout (missing_timeout)',
        why: 'Calling net.Dial without a timeout or deadline can stall goroutines indefinitely and exhaust file descriptors against unresponsive peers.',
        actions: [
          'Replace net.Dial with net.DialTimeout or (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, ...).',
          'Ensure upstream HTTP clients also set an explicit Timeout.',
        ],
        snippet: 'd := &net.Dialer{Timeout: 5 * time.Second}\nconn, err := d.DialContext(ctx, network, addr)',
      });
    }

    if (flags.warn.includes('missing_context')) {
      items.push({
        severity: 'warn',
        title: 'Unbounded Subprocess Execution (missing_context)',
        why: 'exec.Command cannot cancel a hung child process when the caller disconnects or a deadline expires.',
        actions: [
          'Switch from exec.Command to exec.CommandContext(ctx, bin, args...).',
          'Wrap parent ctx with context.WithTimeout before spawning the subprocess.',
        ],
        snippet: 'ctx, cancel := context.WithTimeout(parent, 5*time.Second)\ndefer cancel()\ncmd := exec.CommandContext(ctx, bin, args...)',
      });
    }

    let isUnguardedSink = Boolean(edge && edge.unguarded_risk);
    let unguardedSlice = isUnguardedSink ? sl : null;
    if (!isUnguardedSink && targetNode && targetNode.layer === 'sink') {
      const sliceEdges = (sl && sl.edges) || [];
      isUnguardedSink = sliceEdges.some((e) => e.unguarded_risk && e.to === targetNode.id);
      if (isUnguardedSink) {
        unguardedSlice = sl;
      } else if (state.graph && Array.isArray(state.graph.slices)) {
        unguardedSlice = state.graph.slices.find((s) =>
          (s.edges || []).some((e) => e.unguarded_risk && e.to === targetNode.id)
        ) || null;
        isUnguardedSink = Boolean(unguardedSlice);
      }
    }

    if (isUnguardedSink) {
      const sinkClass = targetNode && targetNode.sink_class ? targetNode.sink_class : '';
      const trustCtx = (unguardedSlice && sliceTrustBoundary(unguardedSlice)) || (sl && sliceTrustBoundary(sl)) || (targetNode && targetNode.trust_boundary) || '';
      const exposurePrefix = trustCtx
        ? 'Exposure [' + trustCtx + ']: '
        : '';
      const template = (sinkClass && Object.prototype.hasOwnProperty.call(SINK_REMEDIATION, sinkClass))
        ? SINK_REMEDIATION[sinkClass]
        : {
        title: 'Unguarded Security Sink Path',
        why: 'No recognized middleware or domain control sits between the entrypoint and this privileged sink.',
        actions: [
          'Add authentication/authorization middleware and strict input validation upstream.',
          'Apply least-privilege confinement directly at the sink.',
        ],
        snippet: '// Add auth/validation middleware before invoking the sink',
      };
      items.push({
        severity: 'danger',
        title: template.title,
        why: exposurePrefix + template.why,
        actions: template.actions,
        snippet: template.snippet,
      });

      items.push({
        severity: 'info',
        title: 'Already Guarded by a Custom Helper?',
        why: 'If this path is protected by a custom validator or auth wrapper not auto-detected by built-in rules, map it in .shadesmar.yaml so Shadesmar classifies it as guarded.',
        actions: [
          'Add a pattern under controls: in your repository .shadesmar.yaml file and re-run shadesmar.',
        ],
        snippet: 'controls:\n  - match: "*YourAuthOrValidateHelper*"\n    badge: input_validation',
      });
    }

    if (targetNode && targetNode.layer === 'sink' && (targetNode.reverse_reachable_from || []).length === 0) {
      items.push({
        severity: 'info',
        title: 'Orphan Sink (0 Reachable Entrypoints)',
        why: 'No extracted HTTP, gRPC, MCP, or CLI entrypoint reaches this sink directly. It may run from a background goroutine, interface dispatch, or dead code.',
        actions: [
          'Verify whether background workers or indirect callers invoke this function and harden the sink directly.',
          'Remove unused privileged code if it is dead.',
        ],
        snippet: '',
      });
    }

    return items;
  }

  function renderRemediationSection(items) {
    const sec = el('div', 'inspector-section');
    sec.appendChild(el('h3', '', 'Remediation & Context'));
    for (const item of items) {
      const card = el('div', 'remediation-card is-' + item.severity);
      const header = el('div', 'remediation-header');
      const sevLabel = item.severity === 'danger' ? 'HIGH' : (item.severity === 'warn' ? 'MEDIUM' : 'INFO');
      const pillClass = item.severity === 'danger' ? 'pill-danger' : (item.severity === 'warn' ? 'pill-warn' : 'pill-muted');
      header.appendChild(pill(sevLabel, pillClass));
      header.appendChild(el('strong', 'remediation-title', item.title));
      card.appendChild(header);

      card.appendChild(el('p', 'remediation-why', item.why));

      if (Array.isArray(item.actions) && item.actions.length > 0) {
        const ul = el('ul', 'remediation-actions');
        for (const act of item.actions) {
          ul.appendChild(el('li', '', act));
        }
        card.appendChild(ul);
      }

      if (item.snippet) {
        const pre = el('pre', 'remediation-code');
        const code = el('code', '', item.snippet);
        pre.appendChild(code);
        card.appendChild(pre);
      }

      sec.appendChild(card);
    }
    return sec;
  }

  function renderInspector() {
    if (!state.selectedNodeId && !state.selectedEdgeKey) {
      dom.inspectorDrawer.hidden = true;
      dom.inspectorBody.replaceChildren();
      return;
    }

    dom.inspectorDrawer.hidden = false;

    if (state.selectedEdgeKey) {
      const sl = currentSlice();
      const edge = (sl && sl.edges || []).find((e) => edgeKey(e) === state.selectedEdgeKey);
      if (!edge) {
        dom.inspectorDrawer.hidden = true;
        return;
      }

      dom.inspectorTypePill.textContent = 'Edge: ' + edge.kind;
      dom.inspectorTypePill.className = edge.unguarded_risk ? 'pill pill-danger' : 'pill pill-safe';
      dom.inspectorTitle.textContent = edge.from + ' -> ' + edge.to;

      const sections = [];
      const trustSec = el('div', 'inspector-section');
      trustSec.appendChild(el('h3', '', 'Trust Boundary Status'));
      trustSec.appendChild(pill(edge.unguarded_risk ? 'UNGUARDED PATH TO SINK' : 'GUARDED / NON-SINK', edge.unguarded_risk ? 'pill-danger' : 'pill-safe'));
      if (edge.diff_state) {
        trustSec.appendChild(pill('diff: ' + edge.diff_state, 'pill-' + edge.diff_state));
      }
      sections.push(trustSec);

      if (edge.unguarded_risk) {
        const targetNode = findNodeById(edge.to);
        const guidance = buildRemediationGuidance(targetNode, sl, edge);
        if (guidance.length > 0) {
          sections.push(renderRemediationSection(guidance));
        }
      }

      const ctrlSec = el('div', 'inspector-section');
      ctrlSec.appendChild(el('h3', '', 'Active Edge Controls'));
      if ((edge.controls || []).length === 0) {
        ctrlSec.appendChild(el('p', 'inspector-kv', 'None'));
      } else {
        const row = el('div', 'badge-row');
        for (const c of edge.controls) {
          row.appendChild(pill(c, 'pill-safe'));
        }
        ctrlSec.appendChild(row);
      }
      sections.push(ctrlSec);

      const navSec = el('div', 'inspector-section');
      navSec.appendChild(el('h3', '', 'Connected Nodes'));
      const btnList = el('div', 'inspector-btn-list');
      for (const targetId of [edge.from, edge.to]) {
        const b = el('button', 'inspector-link-btn', 'Inspect ' + targetId);
        b.type = 'button';
        b.addEventListener('click', () => {
          state.selectedNodeId = targetId;
          state.selectedEdgeKey = '';
          renderSliceCanvas();
          renderInspector();
        });
        btnList.appendChild(b);
      }
      navSec.appendChild(btnList);
      sections.push(navSec);

      dom.inspectorBody.replaceChildren(...sections);
      return;
    }

    const node = findNodeById(state.selectedNodeId);
    if (!node) {
      dom.inspectorDrawer.hidden = true;
      return;
    }

    dom.inspectorTypePill.textContent = node.layer + (node.sink_class ? ':' + node.sink_class : '');
    dom.inspectorTypePill.className = 'pill';
    dom.inspectorTitle.textContent = node.name;

    const sections = [];

    const idSec = el('div', 'inspector-section');
    idSec.appendChild(el('h3', '', 'Node Identity & Source'));
    idSec.appendChild(el('p', 'inspector-kv', 'ID: ' + node.id));
    idSec.appendChild(el('p', 'inspector-kv', 'Kind: ' + (node.kind || node.layer)));
    if (node.trust_boundary) {
      idSec.appendChild(el('p', 'inspector-kv', 'Trust Boundary: ' + node.trust_boundary));
    }
    if (node.file) {
      const range = node.start_line
        ? (node.end_line && node.end_line !== node.start_line ? ':' + node.start_line + '-' + node.end_line : ':' + node.start_line)
        : '';
      idSec.appendChild(el('p', 'inspector-kv', 'Location: ' + node.file + range));
    }
    if (node.diff_state) {
      idSec.appendChild(pill('diff: ' + node.diff_state, 'pill-' + node.diff_state));
    }
    sections.push(idSec);

    const slForNode = currentSlice();
    const guidance = buildRemediationGuidance(node, slForNode, null);
    if (guidance.length > 0) {
      sections.push(renderRemediationSection(guidance));
    }

    const ctrlSec = el('div', 'inspector-section');
    ctrlSec.appendChild(el('h3', '', 'Security Controls'));
    if ((node.controls || []).length === 0) {
      ctrlSec.appendChild(el('p', 'inspector-kv', 'No intrinsic controls attached'));
    } else {
      const row = el('div', 'badge-row');
      for (const c of node.controls) {
        row.appendChild(pill(c, 'pill-safe'));
      }
      ctrlSec.appendChild(row);
    }
    sections.push(ctrlSec);

    if (node.metadata && Object.keys(node.metadata).length > 0) {
      const metaSec = el('div', 'inspector-section');
      metaSec.appendChild(el('h3', '', 'Metadata'));
      for (const [k, v] of Object.entries(node.metadata)) {
        metaSec.appendChild(el('p', 'inspector-kv', k + ' = ' + v));
      }
      sections.push(metaSec);
    }

    const blastSec = el('div', 'inspector-section');
    blastSec.appendChild(el('h3', '', 'Reverse Blast Radius'));
    const blastBtn = el('button', 'btn-secondary', 'Highlight Reverse Blast Radius');
    blastBtn.type = 'button';
    blastBtn.addEventListener('click', () => triggerBlastRadius(node.id, false));
    blastSec.appendChild(blastBtn);

    const callers = (state.blastRadius && state.blastRadius.target.id === node.id)
      ? (state.blastRadius.entrypoints || []).map((ep) => ep.id)
      : (node.reverse_reachable_from || []);
    const unguardedCallers = new Set(
      state.blastRadius && state.blastRadius.target.id === node.id
        ? (state.blastRadius.unguarded_entrypoints || [])
        : []
    );

    if (callers.length === 0) {
      blastSec.appendChild(el('p', 'inspector-kv', 'No upstream surface entrypoints recorded.'));
    } else {
      const callerList = el('div', 'inspector-btn-list');
      for (const epId of callers) {
        const suffix = unguardedCallers.has(epId) ? ' [UNGUARDED]' : '';
        const btn = el('button', 'inspector-link-btn', epId + suffix);
        btn.type = 'button';
        btn.addEventListener('click', () => {
          state.activeSliceId = epId;
          if (state.mode === 'security') {
            state.securityView = 'swimlane';
          }
          renderAll();
        });
        callerList.appendChild(btn);
      }
      blastSec.appendChild(callerList);
    }
    sections.push(blastSec);

    const sl = currentSlice();
    if (sl) {
      const connected = (sl.edges || []).filter((e) => e.from === node.id || e.to === node.id);
      const edgeSec = el('div', 'inspector-section');
      edgeSec.appendChild(el('h3', '', 'Slice Edges (' + connected.length + ')'));
      if (connected.length === 0) {
        edgeSec.appendChild(el('p', 'inspector-kv', 'No edges in active slice.'));
      } else {
        const edgeBtns = el('div', 'inspector-btn-list');
        for (const e of connected) {
          const dir = e.from === node.id ? ('-> ' + e.to) : ('<- ' + e.from);
          const tag = e.unguarded_risk ? ' [UNGUARDED]' : '';
          const btn = el('button', 'inspector-link-btn', e.kind + ' ' + dir + tag);
          btn.type = 'button';
          btn.addEventListener('click', () => {
            state.selectedEdgeKey = edgeKey(e);
            state.selectedNodeId = '';
            renderSliceCanvas();
            renderInspector();
          });
          edgeBtns.appendChild(btn);
        }
        edgeSec.appendChild(edgeBtns);
      }
      sections.push(edgeSec);
    }

    if (state.meta && state.meta.explain_enabled) {
      sections.push(buildExplainSection(node));
    }

    dom.inspectorBody.replaceChildren(...sections);
  }

  function buildExplainSection(node) {
    const expSec = el('div', 'inspector-section');
    expSec.appendChild(el('h3', '', 'Node Explainer (--explain)'));

    const actions = el('div', 'explain-actions');
    const autoBtn = el('button', 'btn-secondary', 'Synthesize Summary');
    autoBtn.type = 'button';
    autoBtn.addEventListener('click', () => requestNodeExplanation(node.id, 'auto'));

    const mcpBtn = el('button', 'btn-secondary', 'Prepare Zero-Key MCP');
    mcpBtn.type = 'button';
    mcpBtn.addEventListener('click', () => requestNodeExplanation(node.id, 'mcp'));

    actions.appendChild(autoBtn);
    actions.appendChild(mcpBtn);
    expSec.appendChild(actions);

    const entry = state.explanations.get(node.id);
    if (!entry) {
      expSec.appendChild(el('p', 'inspector-kv', 'Runs loopback Ollama or zero-key <untrusted_artifact> MCP synthesis.'));
      return expSec;
    }
    if (entry.loading) {
      expSec.appendChild(el('p', 'inspector-kv', 'Synthesizing node explanation...'));
      return expSec;
    }
    if (entry.error) {
      expSec.appendChild(el('p', 'explain-error', entry.error));
      return expSec;
    }

    const exp = entry.data;
    if (!exp) {
      return expSec;
    }

    const metaRow = el('div', 'badge-row');
    metaRow.appendChild(pill(exp.provider || 'explainer', 'pill-muted'));
    if (exp.model) metaRow.appendChild(pill(exp.model, 'pill-muted'));
    if (exp.security_posture) {
      const pClass = exp.security_posture === 'unguarded' ? 'pill-danger' : (exp.security_posture === 'guarded' ? 'pill-safe' : 'pill-warn');
      metaRow.appendChild(pill(exp.security_posture, pClass));
    }
    if (exp.untrusted_fenced) {
      metaRow.appendChild(pill('fenced', 'pill-safe'));
    }
    expSec.appendChild(metaRow);

    if (exp.summary) {
      expSec.appendChild(el('p', 'explain-summary', exp.summary));
    }

    if (Array.isArray(exp.trust_boundary_notes) && exp.trust_boundary_notes.length > 0) {
      expSec.appendChild(el('p', 'inspector-kv', 'Trust Boundary Notes:'));
      const ul = el('ul', 'diff-list');
      for (const note of exp.trust_boundary_notes) {
        ul.appendChild(el('li', '', note));
      }
      expSec.appendChild(ul);
    }

    if (Array.isArray(exp.recommended_controls) && exp.recommended_controls.length > 0) {
      expSec.appendChild(el('p', 'inspector-kv', 'Recommended Controls:'));
      const ul = el('ul', 'diff-list');
      for (const ctrl of exp.recommended_controls) {
        ul.appendChild(el('li', '', ctrl));
      }
      expSec.appendChild(ul);
    }

    if (exp.status === 'prepared' && exp.prepare_bundle) {
      const pb = exp.prepare_bundle;
      expSec.appendChild(el('p', 'inspector-kv', 'Zero-Key MCP Prompt (copy to host model, then paste JSON below):'));
      const promptBox = el('textarea', 'explain-textarea');
      promptBox.readOnly = true;
      promptBox.rows = 6;
      promptBox.value = pb.system_prompt + '\n\n' + pb.user_prompt;
      expSec.appendChild(promptBox);

      const form = el('form', 'explain-submit-form');
      const respBox = el('textarea', 'explain-textarea');
      respBox.rows = 4;
      respBox.placeholder = pb.expected_json_schema || '{"summary":"..."}';
      respBox.required = true;
      const submitBtn = el('button', 'btn-primary', entry.submitting ? 'Submitting...' : 'Submit Zero-Key JSON');
      submitBtn.type = 'submit';
      submitBtn.disabled = Boolean(entry.submitting);

      form.appendChild(respBox);
      form.appendChild(submitBtn);
      form.addEventListener('submit', (ev) => {
        ev.preventDefault();
        submitMCPExplanation(node.id, pb.ticket, respBox.value);
      });
      expSec.appendChild(form);

      if (entry.submitError) {
        expSec.appendChild(el('p', 'explain-error', entry.submitError));
      }
    }

    if (Array.isArray(exp.warnings) && exp.warnings.length > 0) {
      for (const w of exp.warnings) {
        expSec.appendChild(el('p', 'inspector-kv', 'Note: ' + w));
      }
    }

    return expSec;
  }

  const CANONICAL_SINK_CLASSES = ['exec', 'sql', 'ssrf', 'fs', 'tls', 'secret'];
  const MAX_FINDING_ROWS = 500;
  const MAX_MATRIX_SINK_COLS = 48;
  const findingsCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

  const METADATA_FLAG_INFO = {
    insecure_skip_verify: {
      severity: 'HIGH',
      severityRank: 0,
      detail: 'TLS certificate and hostname verification disabled (InsecureSkipVerify: true)',
    },
    weak_tls: {
      severity: 'HIGH',
      severityRank: 0,
      detail: 'Weak TLS protocol version permitted (below TLS 1.2)',
    },
    missing_timeout: {
      severity: 'MEDIUM',
      severityRank: 1,
      detail: 'Network dial or client call lacks an explicit timeout/deadline',
    },
    missing_context: {
      severity: 'MEDIUM',
      severityRank: 1,
      detail: 'Subprocess or dial call lacks context cancellation',
    },
  };

  function trustBoundaryMatchesFilter(tb, filterVal) {
    if (!filterVal || filterVal === 'all') return true;
    if (filterVal === 'network') return tb === 'network_http' || tb === 'network_grpc';
    if (filterVal === 'mcp') return tb === 'mcp_tool';
    if (filterVal === 'cli') return tb === 'local_cli';
    return tb === filterVal;
  }

  function mapTopTierToSecFilter(tier) {
    if (tier === 'network') return 'network';
    if (tier === 'mcp') return 'mcp_tool';
    if (tier === 'cli') return 'local_cli';
    return 'all';
  }

  function mapSecFilterToTopTier(secTier) {
    if (secTier === 'network' || secTier === 'network_http' || secTier === 'network_grpc') return 'network';
    if (secTier === 'mcp_tool') return 'mcp';
    if (secTier === 'local_cli') return 'cli';
    return 'all';
  }

  function syncSecurityFilterControls() {
    if (dom.secFilterSeverity) dom.secFilterSeverity.value = state.secFilters.severity;
    if (dom.secFilterTier) dom.secFilterTier.value = state.secFilters.tier;
    if (dom.secFilterSinkClass) dom.secFilterSinkClass.value = state.secFilters.sinkClass;
    if (dom.secFilterQuery && (dom.secFilterQuery.value || '').trim().toLowerCase() !== state.secFilters.query) {
      dom.secFilterQuery.value = state.secFilters.query;
    }
    if (dom.secFilterReset) {
      const hasLocalFilter =
        state.secFilters.severity !== 'all' ||
        state.secFilters.tier !== 'all' ||
        state.secFilters.sinkClass !== 'all' ||
        Boolean(state.secFilters.query);
      dom.secFilterReset.hidden = !hasLocalFilter;
    }
  }

  function buildGraphNodeMap() {
    const map = new Map();
    for (const n of (state.graph && state.graph.nodes) || []) {
      if (n && n.id) map.set(n.id, n);
    }
    for (const sl of (state.graph && state.graph.slices) || []) {
      if (sl.entrypoint && sl.entrypoint.id && sl.entrypoint.diff_state !== 'removed' && !map.has(sl.entrypoint.id)) {
        map.set(sl.entrypoint.id, sl.entrypoint);
      }
      for (const n of sl.nodes || []) {
        if (n && n.id && n.diff_state !== 'removed' && !map.has(n.id)) {
          map.set(n.id, n);
        }
      }
    }
    return map;
  }

  function collectAllSecurityFindings() {
    if (!state.graph) return [];

    const nodeMap = buildGraphNodeMap();
    const slices = (state.graph.slices || []).filter(
      (sl) => !sl.entrypoint || sl.entrypoint.diff_state !== 'removed'
    );

    const nodeSliceMap = new Map();
    const attachSliceRef = (nodeId, sl) => {
      if (!nodeId) return;
      let list = nodeSliceMap.get(nodeId);
      if (!list) {
        list = [];
        nodeSliceMap.set(nodeId, list);
      }
      if (!list.some((s) => s.feature_id === sl.feature_id)) {
        list.push(sl);
      }
    };

    for (const sl of slices) {
      if (sl.entrypoint) attachSliceRef(sl.entrypoint.id, sl);
      for (const n of sl.nodes || []) {
        if (n.diff_state !== 'removed') attachSliceRef(n.id, sl);
      }
    }
    for (const list of nodeSliceMap.values()) {
      list.sort((a, b) => {
        const rd = trustTierRank(sliceTrustBoundary(a)) - trustTierRank(sliceTrustBoundary(b));
        if (rd !== 0) return rd;
        return a.feature_id.localeCompare(b.feature_id);
      });
    }

    const findings = [];

    // 1. Unguarded entrypoint-to-sink paths (HIGH).
    for (const sl of slices) {
      const tb = sliceTrustBoundary(sl);
      const epName = (sl.entrypoint && sl.entrypoint.name) || sl.feature_id;
      const unguardedEdgesBySink = new Map();
      for (const e of sl.edges || []) {
        if (e.diff_state === 'removed' || !e.unguarded_risk) continue;
        const target = nodeMap.get(e.to);
        if (target && target.diff_state === 'removed') continue;
        if (!unguardedEdgesBySink.has(e.to)) {
          unguardedEdgesBySink.set(e.to, e);
        }
      }

      for (const [sinkId, edge] of unguardedEdgesBySink.entries()) {
        const sinkNode = nodeMap.get(sinkId) || {
          id: sinkId,
          name: sinkId,
          layer: 'sink',
          sink_class: '',
          file: '',
          start_line: 0,
          controls: [],
        };
        const sinkClass = sinkNode.sink_class || '';
        findings.push({
          id: 'unguarded:' + sl.feature_id + ':' + sinkId,
          severity: 'HIGH',
          severityRank: 0,
          issueKind: 'unguarded_path',
          issueLabel: 'Unguarded Path',
          sinkClass,
          nodeId: sinkNode.id,
          nodeName: sinkNode.name || sinkNode.id,
          nodeLayer: sinkNode.layer || 'sink',
          file: sinkNode.file || '',
          startLine: sinkNode.start_line || 0,
          sliceId: sl.feature_id,
          sliceRefs: [sl],
          trustBoundary: tb,
          entrypointName: epName,
          controls: edge.controls || sinkNode.controls || [],
          detail: 'Reachable from ' + epName + ' without recognized auth or validation controls',
        });
      }
    }

    // 2. Metadata risk flags across all graph nodes (HIGH / MEDIUM).
    for (const [nodeId, node] of nodeMap.entries()) {
      if (node.diff_state === 'removed') continue;
      const flags = collectNodeSecurityFlags(node);
      const allFlagKeys = flags.high.concat(flags.warn);
      if (allFlagKeys.length === 0) continue;

      const sliceRefs = nodeSliceMap.get(nodeId) || [];
      const primarySlice = sliceRefs.length > 0 ? sliceRefs[0] : null;
      const tb = primarySlice
        ? sliceTrustBoundary(primarySlice)
        : (node.trust_boundary || 'orphan');
      const epName = primarySlice
        ? ((primarySlice.entrypoint && primarySlice.entrypoint.name) || primarySlice.feature_id)
        : 'Orphan (0 entrypoints)';

      for (const flagKey of allFlagKeys) {
        const info = METADATA_FLAG_INFO[flagKey] || {
          severity: 'MEDIUM',
          severityRank: 1,
          detail: flagKey,
        };
        findings.push({
          id: 'flag:' + nodeId + ':' + flagKey,
          severity: info.severity,
          severityRank: info.severityRank,
          issueKind: flagKey,
          issueLabel: flagKey,
          sinkClass: node.sink_class || '',
          nodeId: node.id,
          nodeName: node.name || node.id,
          nodeLayer: node.layer || '',
          file: node.file || '',
          startLine: node.start_line || 0,
          sliceId: primarySlice ? primarySlice.feature_id : '',
          sliceRefs,
          trustBoundary: tb,
          entrypointName: epName,
          controls: node.controls || [],
          detail: info.detail,
        });
      }
    }

    // 3. Orphan sinks with 0 reachable entrypoints (INFO).
    for (const [nodeId, node] of nodeMap.entries()) {
      if (node.layer !== 'sink' || node.diff_state === 'removed') continue;
      const reaching = (node.reverse_reachable_from || []).length;
      const sliceRefs = nodeSliceMap.get(nodeId) || [];
      if (reaching === 0 && sliceRefs.length === 0) {
        findings.push({
          id: 'orphan:' + nodeId,
          severity: 'INFO',
          severityRank: 2,
          issueKind: 'orphan_sink',
          issueLabel: 'Orphan Sink',
          sinkClass: node.sink_class || '',
          nodeId: node.id,
          nodeName: node.name || node.id,
          nodeLayer: 'sink',
          file: node.file || '',
          startLine: node.start_line || 0,
          sliceId: '',
          sliceRefs: [],
          trustBoundary: 'orphan',
          entrypointName: 'Orphan (0 entrypoints)',
          controls: node.controls || [],
          detail: '0 reachable entrypoints; inspect background workers or indirect calls',
        });
      }
    }

    findings.sort((a, b) => {
      if (a.severityRank !== b.severityRank) return a.severityRank - b.severityRank;
      const tbDiff = trustTierRank(a.trustBoundary) - trustTierRank(b.trustBoundary);
      if (tbDiff !== 0) return tbDiff;
      const epDiff = findingsCollator.compare(a.entrypointName, b.entrypointName);
      if (epDiff !== 0) return epDiff;
      const nodeDiff = findingsCollator.compare(a.nodeName, b.nodeName);
      if (nodeDiff !== 0) return nodeDiff;
      return findingsCollator.compare(a.issueLabel, b.issueLabel);
    });

    return findings;
  }

  function findingMatchesFilters(f) {
    if (state.secFilters.severity !== 'all' && f.severity !== state.secFilters.severity) {
      return false;
    }

    if (state.secFilters.sinkClass !== 'all') {
      if (state.secFilters.sinkClass === 'none') {
        if (f.sinkClass) return false;
      } else if (f.sinkClass !== state.secFilters.sinkClass) {
        return false;
      }
    }

    const activeTierFilter = state.secFilters.tier;
    if (f.sliceRefs.length > 0) {
      const tierMatched = f.sliceRefs.some((sl) => {
        const tb = sliceTrustBoundary(sl);
        return trustBoundaryMatchesFilter(tb, state.trustTier) && trustBoundaryMatchesFilter(tb, activeTierFilter);
      });
      if (!tierMatched) return false;
    } else {
      if (activeTierFilter === 'orphan') {
        if (state.trustTier !== 'all') return false;
      } else if (activeTierFilter !== 'all' || state.trustTier !== 'all') {
        return false;
      }
    }

    const checkQuery = (rawQ) => {
      const q = (rawQ || '').trim().toLowerCase();
      if (!q) return true;
      const fields = [
        f.severity,
        f.issueLabel,
        f.issueKind,
        f.nodeName,
        f.nodeId,
        f.sinkClass,
        f.file,
        f.trustBoundary,
        f.entrypointName,
        f.detail,
        ...(f.controls || []),
        ...f.sliceRefs.map((sl) => (sl.entrypoint && sl.entrypoint.name) || sl.feature_id),
      ];
      return fields.some((val) => String(val || '').toLowerCase().includes(q));
    };

    if (!checkQuery(state.filter)) return false;
    if (!checkQuery(state.secFilters.query)) return false;
    return true;
  }

  function findingSortValue(f, col) {
    switch (col) {
      case 'severity':
        return f.severityRank;
      case 'issue':
        return f.issueLabel;
      case 'trust':
        return (f.trustBoundary === 'orphan' ? 'Orphan' : trustBoundaryLabel(f.trustBoundary)) + ' ' + f.entrypointName;
      case 'sink_class':
        return f.sinkClass || '';
      case 'target':
        return f.nodeName + ' ' + f.file;
      default:
        return f.severityRank;
    }
  }

  function sortFindingsList(list) {
    const { col, dir } = state.secSort;
    const factor = dir === 'descending' ? -1 : 1;
    const isNum = col === 'severity';
    return list.slice().sort((a, b) => {
      const va = findingSortValue(a, col);
      const vb = findingSortValue(b, col);
      const cmp = isNum ? (va - vb) : findingsCollator.compare(String(va), String(vb));
      if (cmp !== 0) return factor * cmp;
      if (a.severityRank !== b.severityRank) return a.severityRank - b.severityRank;
      const tbDiff = trustTierRank(a.trustBoundary) - trustTierRank(b.trustBoundary);
      if (tbDiff !== 0) return tbDiff;
      return findingsCollator.compare(a.nodeName, b.nodeName);
    });
  }

  function pickTargetSliceForFinding(f) {
    if (!f || !Array.isArray(f.sliceRefs) || f.sliceRefs.length === 0) return null;
    const preferred = f.sliceRefs.find((sl) => {
      const tb = sliceTrustBoundary(sl);
      return trustBoundaryMatchesFilter(tb, state.trustTier) && trustBoundaryMatchesFilter(tb, state.secFilters.tier);
    });
    return preferred || f.sliceRefs[0];
  }

  async function navigateToSliceNode(targetSlice, nodeId, announceMsg) {
    state.blastReqSeq++;
    state.hoveredNodeId = '';
    state.selectedEdgeKey = '';
    state.blastRadius = null;
    state.selectedNodeId = nodeId;

    if (targetSlice) {
      state.activeSliceId = targetSlice.feature_id;
      if (state.mode === 'security') {
        state.securityView = 'swimlane';
      }
      const targetNode = findNodeById(nodeId);
      if (state.mode === 'security' || (targetNode && targetNode.layer === 'sink')) {
        const stillCurrent = await triggerBlastRadius(nodeId, false);
        if (!stillCurrent) return;
      } else {
        renderAll();
      }
      if (state.mode === 'security' && state.securityView !== 'swimlane') return;
      const focusTarget = state.canvasView === 'callflow'
        ? state.dagNodeMap.get(nodeId)
        : state.nodeCardMap.get(nodeId);
      if (focusTarget) {
        if (typeof focusTarget.focus === 'function') {
          focusTarget.focus({ preventScroll: false });
        }
        if (state.canvasView === 'swimlane' && typeof focusTarget.scrollIntoView === 'function') {
          focusTarget.scrollIntoView({ block: 'nearest', inline: 'nearest' });
        }
      }
    } else {
      renderAll();
      if (dom.inspectorClose && !dom.inspectorDrawer.hidden) {
        dom.inspectorClose.focus();
      }
    }

    if (announceMsg) {
      announce(announceMsg);
    }
  }

  function activateFinding(f) {
    const targetSlice = pickTargetSliceForFinding(f);
    const msg = targetSlice
      ? ('Jumped to ' + f.nodeName + ' in ' + ((targetSlice.entrypoint && targetSlice.entrypoint.name) || targetSlice.feature_id))
      : ('Inspecting orphan sink ' + f.nodeName);
    navigateToSliceNode(targetSlice, f.nodeId, msg);
  }

  function activateMatrixCell(sl, targetNode) {
    if (!sl || !targetNode) return;
    const epName = (sl.entrypoint && sl.entrypoint.name) || sl.feature_id;
    navigateToSliceNode(sl, targetNode.id, 'Inspecting ' + targetNode.name + ' from ' + epName);
  }

  function sliceActiveEdgeMaps(sl) {
    const unguardedIds = new Set();
    const activeTargets = new Set();
    const edges = (sl && sl.edges) || [];
    for (const e of edges) {
      if (e.diff_state === 'removed') continue;
      activeTargets.add(e.to);
      if (e.unguarded_risk) {
        unguardedIds.add(e.to);
      }
    }
    return { unguardedIds, activeTargets, hasEdges: edges.length > 0 };
  }

  function activeSecuritySlices(applySecTierFilter) {
    return visibleSlicesList().filter((sl) => {
      if (sl.entrypoint && sl.entrypoint.diff_state === 'removed') return false;
      if (applySecTierFilter && state.secFilters.tier !== 'all' && state.secFilters.tier !== 'orphan') {
        return trustBoundaryMatchesFilter(sliceTrustBoundary(sl), state.secFilters.tier);
      }
      return true;
    });
  }

  function evaluateSinkCell(sl, sinksInCell, precomputedMaps) {
    if (!sinksInCell || sinksInCell.length === 0) {
      return { status: 'blank', count: 0, unguarded: 0, metaRisk: 0, targetNode: null };
    }
    const { unguardedIds } = precomputedMaps || sliceActiveEdgeMaps(sl);

    let unguarded = 0;
    let metaRisk = 0;
    const flagSet = new Set();
    let bestTarget = null;
    let bestScore = -1;

    for (const s of sinksInCell) {
      const isUng = unguardedIds.has(s.id);
      const flags = collectNodeSecurityFlags(s);
      if (isUng) unguarded++;
      if (flags.high.length > 0 || flags.warn.length > 0) metaRisk++;
      for (const f of flags.high) flagSet.add(f);
      for (const f of flags.warn) flagSet.add(f);

      const score = (isUng ? 100 : 0) + flags.high.length * 20 + flags.warn.length * 5;
      if (score > bestScore) {
        bestScore = score;
        bestTarget = s;
      }
    }

    let status = 'guarded';
    if (unguarded > 0) status = 'unguarded';
    else if (metaRisk > 0) status = 'warn';

    return {
      status,
      count: sinksInCell.length,
      unguarded,
      metaRisk,
      flags: Array.from(flagSet),
      targetNode: bestTarget,
    };
  }

  function buildSecurityMatrixData() {
    const slices = activeSecuritySlices(true);
    slices.sort((a, b) => {
      const tbDiff = trustTierRank(sliceTrustBoundary(a)) - trustTierRank(sliceTrustBoundary(b));
      if (tbDiff !== 0) return tbDiff;
      const ra = summarizeSliceRisks(a);
      const rb = summarizeSliceRisks(b);
      const aScore = ra.unguardedSinks * 100 + ra.highCount * 20 + ra.warnCount * 5;
      const bScore = rb.unguardedSinks * 100 + rb.highCount * 20 + rb.warnCount * 5;
      if (bScore !== aScore) return bScore - aScore;
      return a.feature_id.localeCompare(b.feature_id);
    });

    const edgeMapsBySlice = new Map();
    for (const sl of slices) {
      edgeMapsBySlice.set(sl.feature_id, sliceActiveEdgeMaps(sl));
    }

    const activeSliceSinks = (sl) => {
      const maps = edgeMapsBySlice.get(sl.feature_id) || sliceActiveEdgeMaps(sl);
      return (sl.nodes || []).filter(
        (n) => n.layer === 'sink' && n.diff_state !== 'removed' && (!maps.hasEdges || maps.activeTargets.has(n.id))
      );
    };

    if (state.matrixMode === 'sinks') {
      const sinkRiskMap = buildSinkRiskMap(slices);
      const reachableSinks = new Map();
      for (const sl of slices) {
        for (const n of activeSliceSinks(sl)) {
          if (!reachableSinks.has(n.id)) reachableSinks.set(n.id, n);
        }
      }
      const allReachable = Array.from(reachableSinks.values());
      const filterMatched = state.filter
        ? allReachable.filter((n) => matchesFilter(n.name) || matchesFilter(n.sink_class) || matchesFilter(n.file))
        : allReachable;
      // Preserve reachable sinks when the search query matched an entrypoint/route/control rather than a sink field.
      const sinkCols = filterMatched.length > 0 ? filterMatched : allReachable;
      sinkCols.sort((a, b) => {
        const ra = sinkRiskMap.get(a.id) || { riskScore: 0 };
        const rb = sinkRiskMap.get(b.id) || { riskScore: 0 };
        if (rb.riskScore !== ra.riskScore) return rb.riskScore - ra.riskScore;
        return findingsCollator.compare(a.name || a.id, b.name || b.id);
      });

      const capped = sinkCols.slice(0, MAX_MATRIX_SINK_COLS);
      const nameCounts = new Map();
      for (const s of capped) {
        const lbl = s.name || s.id;
        nameCounts.set(lbl, (nameCounts.get(lbl) || 0) + 1);
      }
      const cappedCols = capped.map((sink) => {
        const lbl = sink.name || sink.id;
        const dup = (nameCounts.get(lbl) || 0) > 1;
        const loc = sink.file ? (sink.file + (sink.start_line ? ':' + sink.start_line : '')) : '';
        return {
          key: sink.id,
          label: lbl,
          sublabel: dup && loc ? ((sink.sink_class || 'sink') + ' · ' + loc) : (sink.sink_class || 'sink'),
        };
      });
      return {
        slices,
        columns: cappedCols,
        truncatedCols: sinkCols.length > MAX_MATRIX_SINK_COLS ? (sinkCols.length - MAX_MATRIX_SINK_COLS) : 0,
        getCell: (sl, col) => {
          const maps = edgeMapsBySlice.get(sl.feature_id);
          const matched = activeSliceSinks(sl).filter((n) => n.id === col.key);
          return evaluateSinkCell(sl, matched, maps);
        },
      };
    }

    const classSet = new Set();
    const allGraphNodes = ((state.graph && state.graph.nodes) || []).filter(
      (n) => n.layer === 'sink' && n.diff_state !== 'removed'
    );
    if (state.trustTier === 'all' && state.secFilters.tier === 'all' && !state.filter) {
      for (const n of allGraphNodes) {
        classSet.add(n.sink_class || 'other');
      }
    }
    for (const sl of slices) {
      for (const n of activeSliceSinks(sl)) {
        classSet.add(n.sink_class || 'other');
      }
    }

    const orderedClasses = [];
    for (const c of CANONICAL_SINK_CLASSES) {
      if (classSet.has(c)) {
        orderedClasses.push(c);
        classSet.delete(c);
      }
    }
    for (const extra of Array.from(classSet).sort()) {
      orderedClasses.push(extra);
    }

    const columns = orderedClasses.map((sc) => ({
      key: sc,
      label: sc.toUpperCase(),
      sublabel: 'sink class',
    }));

    return {
      slices,
      columns,
      truncatedCols: 0,
      getCell: (sl, col) => {
        const maps = edgeMapsBySlice.get(sl.feature_id);
        const matched = activeSliceSinks(sl).filter((n) => (n.sink_class || 'other') === col.key);
        return evaluateSinkCell(sl, matched, maps);
      },
    };
  }

  function renderSecurityMatrix(allFindings) {
    if (dom.matrixModeClassesBtn) {
      dom.matrixModeClassesBtn.setAttribute('aria-pressed', state.matrixMode === 'classes' ? 'true' : 'false');
    }
    if (dom.matrixModeSinksBtn) {
      dom.matrixModeSinksBtn.setAttribute('aria-pressed', state.matrixMode === 'sinks' ? 'true' : 'false');
    }

    const orphanCount = allFindings.filter((f) => f.issueKind === 'orphan_sink').length;
    if (dom.matrixOrphanPill) {
      if (orphanCount > 0) {
        dom.matrixOrphanPill.hidden = false;
        dom.matrixOrphanPill.textContent = orphanCount + ' Orphan Sink' + (orphanCount === 1 ? '' : 's') + ' (Filter)';
      } else {
        dom.matrixOrphanPill.hidden = true;
      }
    }

    const matrix = buildSecurityMatrixData();
    if (matrix.slices.length === 0 || matrix.columns.length === 0) {
      dom.secMatrixWrap.hidden = true;
      if (dom.secMatrixNote) dom.secMatrixNote.hidden = true;
      dom.secMatrixEmpty.hidden = false;
      dom.secMatrixEmpty.textContent = matrix.slices.length === 0
        ? 'No entrypoints match the active trust-tier or search filters.'
        : 'No privileged sinks were extracted in this repository.';
      dom.secMatrixHead.replaceChildren();
      dom.secMatrixBody.replaceChildren();
      return;
    }

    dom.secMatrixWrap.hidden = false;
    dom.secMatrixEmpty.hidden = true;
    if (dom.secMatrixNote) {
      if (matrix.truncatedCols > 0) {
        dom.secMatrixNote.hidden = false;
        dom.secMatrixNote.textContent = 'Showing top ' + MAX_MATRIX_SINK_COLS + ' sinks by risk (+' + matrix.truncatedCols + ' more; use search filter to narrow).';
      } else {
        dom.secMatrixNote.hidden = true;
      }
    }

    const headRow = el('tr');
    const cornerTh = el('th', '', 'Entrypoint (Grouped by Trust Tier)');
    cornerTh.setAttribute('scope', 'col');
    headRow.appendChild(cornerTh);
    for (const col of matrix.columns) {
      const th = el('th');
      th.setAttribute('scope', 'col');
      th.appendChild(el('span', '', col.label));
      if (col.sublabel) {
        th.appendChild(el('span', 'matrix-col-sub', col.sublabel));
      }
      headRow.appendChild(th);
    }
    dom.secMatrixHead.replaceChildren(headRow);

    const rows = [];
    let prevTier = '';
    for (const sl of matrix.slices) {
      const tb = sliceTrustBoundary(sl);
      const tr = el('tr');
      if (state.groupByTrustTier && tb !== prevTier) {
        if (prevTier !== '') {
          tr.classList.add('is-tier-start');
        }
        prevTier = tb;
      }

      const rowTh = el('th');
      rowTh.setAttribute('scope', 'row');
      const labelWrap = el('div', 'matrix-row-label');
      labelWrap.appendChild(pill(tb ? tb : 'surface', 'pill-muted'));
      const epName = (sl.entrypoint && sl.entrypoint.name) || sl.feature_id;
      const epSpan = el('span', 'matrix-ep-name', epName);
      epSpan.title = epName;
      labelWrap.appendChild(epSpan);
      rowTh.appendChild(labelWrap);
      tr.appendChild(rowTh);

      for (const col of matrix.columns) {
        const cell = matrix.getCell(sl, col);
        const td = el('td');
        if (cell.status === 'blank') {
          const blankDot = el('span', 'matrix-blank', '·');
          blankDot.setAttribute('aria-hidden', 'true');
          td.appendChild(blankDot);
          td.appendChild(el('span', 'visually-hidden', 'Unreachable'));
        } else {
          const cellClass = cell.status === 'unguarded'
            ? 'cell-unguarded'
            : (cell.status === 'warn' ? 'cell-warn' : 'cell-guarded');
          const statusTag = cell.status === 'unguarded'
            ? 'UNG'
            : (cell.status === 'warn' ? 'RISK' : 'OK');
          const btn = el('button', 'matrix-cell-btn ' + cellClass);
          btn.type = 'button';
          if (cell.status === 'unguarded') {
            btn.textContent = (cell.unguarded < cell.count ? (cell.unguarded + '/' + cell.count) : cell.count) + ' ' + statusTag;
          } else if (cell.status === 'warn') {
            btn.textContent = (cell.metaRisk < cell.count ? (cell.metaRisk + '/' + cell.count) : cell.count) + ' ' + statusTag;
          } else {
            btn.textContent = cell.count + ' ' + statusTag;
          }

          const detailDesc = cell.status === 'unguarded'
            ? (cell.unguarded + ' unguarded of ' + cell.count)
            : (cell.status === 'warn'
              ? (cell.metaRisk + ' metadata risk (' + (cell.flags || []).join(', ') + ')')
              : (cell.count + ' guarded'));
          btn.setAttribute('aria-label', epName + ' to ' + col.label + ': ' + detailDesc + ' — inspect');
          btn.addEventListener('click', () => activateMatrixCell(sl, cell.targetNode));
          td.appendChild(btn);
        }
        tr.appendChild(td);
      }

      rows.push(tr);
    }

    dom.secMatrixBody.replaceChildren(...rows);
  }

  function renderSecurityFindingsTable(allFindings) {
    syncSecurityFilterControls();

    const filtered = sortFindingsList(allFindings.filter(findingMatchesFilters));
    if (dom.secFindingsCountBadge) {
      dom.secFindingsCountBadge.textContent = filtered.length === allFindings.length
        ? String(allFindings.length)
        : (filtered.length + ' / ' + allFindings.length);
    }

    if (dom.secFindingsTable && dom.secFindingsTable.tHead && dom.secFindingsTable.tHead.rows[0]) {
      for (const th of dom.secFindingsTable.tHead.rows[0].cells) {
        if (!th.dataset.sortCol) continue;
        if (th.dataset.sortCol === state.secSort.col) {
          th.setAttribute('aria-sort', state.secSort.dir);
        } else {
          th.removeAttribute('aria-sort');
        }
      }
    }

    if (filtered.length === 0) {
      dom.secFindingsWrap.hidden = true;
      dom.secFindingsEmpty.hidden = false;
      dom.secFindingsEmpty.textContent = allFindings.length === 0
        ? 'No unguarded paths, security metadata risks, or orphan sinks found across this repository.'
        : 'No security findings match your active severity, trust tier, sink class, or search filters.';
      dom.secFindingsBody.replaceChildren();
      if (dom.secFindingsFooter) dom.secFindingsFooter.hidden = true;
      return;
    }

    dom.secFindingsWrap.hidden = false;
    dom.secFindingsEmpty.hidden = true;

    const visibleRows = state.secShowAllRows ? filtered : filtered.slice(0, MAX_FINDING_ROWS);
    const trList = visibleRows.map((f) => {
      const tr = el('tr', 'finding-row');
      tr.dataset.findingId = f.id;
      if (state.selectedNodeId && state.selectedNodeId === f.nodeId && (!f.sliceId || f.sliceRefs.some((sl) => sl.feature_id === state.activeSliceId))) {
        tr.classList.add('is-selected-row');
      }

      const tdSev = el('td');
      tdSev.dataset.sortValue = String(findingSortValue(f, 'severity'));
      const sevVariant = f.severity === 'HIGH' ? 'pill-danger' : (f.severity === 'MEDIUM' ? 'pill-warn' : 'pill-muted');
      tdSev.appendChild(pill(f.severity, sevVariant));
      tr.appendChild(tdSev);

      const tdIssue = el('td');
      tdIssue.dataset.sortValue = String(findingSortValue(f, 'issue'));
      tdIssue.appendChild(el('span', 'finding-issue-title', f.issueLabel));
      tdIssue.appendChild(el('span', 'finding-issue-detail', f.detail));
      tr.appendChild(tdIssue);

      const tdTrust = el('td');
      tdTrust.dataset.sortValue = String(findingSortValue(f, 'trust'));
      const epWrap = el('div', 'finding-ep-wrap');
      const badgeRow = el('div', 'badge-row');
      badgeRow.appendChild(pill(f.trustBoundary === 'orphan' ? 'orphan' : (f.trustBoundary || 'surface'), 'pill-muted'));
      if (f.sliceRefs.length > 1) {
        badgeRow.appendChild(pill('+' + (f.sliceRefs.length - 1) + ' more', 'pill-muted'));
      }
      epWrap.appendChild(badgeRow);
      epWrap.appendChild(el('span', 'finding-ep-name', f.entrypointName));
      tdTrust.appendChild(epWrap);
      tr.appendChild(tdTrust);

      const tdSink = el('td');
      tdSink.dataset.sortValue = String(findingSortValue(f, 'sink_class'));
      tdSink.appendChild(f.sinkClass ? pill(f.sinkClass, 'pill-warn') : el('span', 'panel-subtitle', '—'));
      tr.appendChild(tdSink);

      const tdTarget = el('td');
      tdTarget.dataset.sortValue = String(findingSortValue(f, 'target'));
      const targetBtn = el('button', 'finding-target-btn');
      targetBtn.type = 'button';
      targetBtn.setAttribute('aria-label', 'Inspect ' + f.issueLabel + ' on ' + f.nodeName + (f.sliceId ? ' in ' + f.entrypointName : ''));
      targetBtn.appendChild(el('span', 'finding-node-name', f.nodeName));
      if (f.file) {
        targetBtn.appendChild(el('span', 'finding-loc', f.file + (f.startLine ? ':' + f.startLine : '')));
      }
      targetBtn.addEventListener('click', () => activateFinding(f));
      tdTarget.appendChild(targetBtn);
      tr.appendChild(tdTarget);

      const tdAct = el('td');
      const actWrap = el('div', 'finding-actions-cell');
      if (f.controls && f.controls.length > 0) {
        for (const c of f.controls.slice(0, 2)) {
          actWrap.appendChild(pill(c, 'pill-safe'));
        }
        if (f.controls.length > 2) {
          actWrap.appendChild(pill('+' + (f.controls.length - 2), 'pill-muted'));
        }
      } else {
        actWrap.appendChild(pill('No controls', 'pill-muted'));
      }
      const inspectBtn = el('button', 'btn-secondary finding-inspect-btn', 'Inspect');
      inspectBtn.type = 'button';
      inspectBtn.setAttribute('aria-label', 'Jump to and inspect ' + f.nodeName);
      inspectBtn.addEventListener('click', () => activateFinding(f));
      actWrap.appendChild(inspectBtn);
      tdAct.appendChild(actWrap);
      tr.appendChild(tdAct);

      tr.addEventListener('click', (ev) => {
        if (ev.target && ev.target.closest('button')) return;
        activateFinding(f);
      });

      return tr;
    });

    dom.secFindingsBody.replaceChildren(...trList);

    if (dom.secFindingsFooter) {
      const truncated = !state.secShowAllRows && filtered.length > MAX_FINDING_ROWS;
      dom.secFindingsFooter.hidden = !truncated;
      if (truncated && dom.secFindingsLimitNote) {
        dom.secFindingsLimitNote.textContent = 'Showing top ' + MAX_FINDING_ROWS + ' of ' + filtered.length + ' findings. Use filters to narrow or load all rows.';
      }
    }
  }

  function sortFindingsTableByHeader(button) {
    const th = button && button.closest('th');
    if (!th || !th.dataset.sortCol) return;

    const col = th.dataset.sortCol;
    const dir = th.getAttribute('aria-sort') === 'ascending' ? 'descending' : 'ascending';
    state.secSort = { col, dir };

    const allFindings = collectAllSecurityFindings();
    const filteredCount = allFindings.filter(findingMatchesFilters).length;
    if (filteredCount > MAX_FINDING_ROWS && !state.secShowAllRows) {
      renderSecurityFindingsTable(allFindings);
      announce('Sorted findings by ' + button.textContent.trim() + ', ' + dir + ', ' + filteredCount + ' rows');
      return;
    }

    const headerCells = dom.secFindingsTable.tHead.rows[0].cells;
    for (const cell of headerCells) {
      cell.removeAttribute('aria-sort');
    }
    th.setAttribute('aria-sort', dir);

    const tbody = dom.secFindingsBody;
    const colIdx = th.cellIndex;
    const isNum = th.dataset.type === 'number';
    const factor = dir === 'ascending' ? 1 : -1;

    const rows = Array.from(tbody.rows);
    rows.sort((a, b) => {
      const va = a.cells[colIdx] ? (a.cells[colIdx].dataset.sortValue ?? a.cells[colIdx].textContent.trim()) : '';
      const vb = b.cells[colIdx] ? (b.cells[colIdx].dataset.sortValue ?? b.cells[colIdx].textContent.trim()) : '';
      return factor * (isNum ? (Number(va) - Number(vb)) : findingsCollator.compare(va, vb));
    });

    for (const row of rows) {
      if (typeof tbody.moveBefore === 'function') {
        tbody.moveBefore(row, null);
      } else {
        tbody.appendChild(row);
      }
    }
    announce('Sorted findings by ' + button.textContent.trim() + ', ' + dir + ', ' + rows.length + ' rows');
  }

  function renderSecurityDashboard() {
    const isSecurityMode = state.mode === 'security';
    const showDashboard = isSecurityMode && state.securityView === 'dashboard';

    if (dom.securitySubviewBar) {
      dom.securitySubviewBar.hidden = !isSecurityMode;
    }
    if (dom.secViewDashboardBtn) {
      dom.secViewDashboardBtn.setAttribute('aria-pressed', state.securityView === 'dashboard' ? 'true' : 'false');
    }
    if (dom.secViewSwimlaneBtn) {
      dom.secViewSwimlaneBtn.setAttribute('aria-pressed', state.securityView === 'swimlane' ? 'true' : 'false');
    }

    if (dom.securityDashboard) dom.securityDashboard.hidden = !showDashboard;
    if (showDashboard) {
      if (dom.sliceToolbar) dom.sliceToolbar.hidden = true;
      if (dom.edgeLegend) dom.edgeLegend.hidden = true;
      if (dom.swimlaneStage) dom.swimlaneStage.hidden = true;
      if (dom.callflowStage) dom.callflowStage.hidden = true;
    } else {
      syncCanvasViewVisibility();
    }

    if (!isSecurityMode) return;

    const allFindings = collectAllSecurityFindings();
    if (dom.secPosturePills) {
      const highCount = allFindings.filter((f) => f.severity === 'HIGH').length;
      const medCount = allFindings.filter((f) => f.severity === 'MEDIUM').length;
      const orphanCount = allFindings.filter((f) => f.issueKind === 'orphan_sink').length;
      const slices = activeSecuritySlices(false);
      const guardedSlices = slices.filter((sl) => summarizeSliceRisks(sl).totalIssues === 0).length;

      const pills = [];
      pills.push(pill(highCount + ' HIGH', highCount > 0 ? 'pill-danger' : 'pill-safe'));
      pills.push(pill(medCount + ' MEDIUM', medCount > 0 ? 'pill-warn' : 'pill-muted'));
      if (orphanCount > 0) {
        pills.push(pill(orphanCount + ' Orphan', 'pill-muted'));
      }
      pills.push(pill(guardedSlices + '/' + slices.length + ' Guarded Slices', guardedSlices === slices.length && slices.length > 0 ? 'pill-safe' : 'pill-muted'));
      dom.secPosturePills.replaceChildren(...pills);
    }

    if (!showDashboard) return;

    renderSecurityMatrix(allFindings);
    renderSecurityFindingsTable(allFindings);
  }

  for (const tab of dom.tabs) {
    tab.addEventListener('click', () => {
      setMode(tab.dataset.mode, false);
    });
    tab.addEventListener('keydown', (ev) => {
      const idx = dom.tabs.indexOf(tab);
      let nextIdx = -1;
      if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % dom.tabs.length;
      else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + dom.tabs.length) % dom.tabs.length;
      else if (ev.key === 'Home') nextIdx = 0;
      else if (ev.key === 'End') nextIdx = dom.tabs.length - 1;
      if (nextIdx >= 0) {
        ev.preventDefault();
        setMode(dom.tabs[nextIdx].dataset.mode, true);
      }
    });
  }

  for (const tab of dom.canvasViewTabs) {
    tab.addEventListener('click', () => {
      setCanvasView(tab.dataset.canvasView, false);
    });
    tab.addEventListener('keydown', (ev) => {
      const idx = dom.canvasViewTabs.indexOf(tab);
      let nextIdx = -1;
      if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % dom.canvasViewTabs.length;
      else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + dom.canvasViewTabs.length) % dom.canvasViewTabs.length;
      else if (ev.key === 'Home') nextIdx = 0;
      else if (ev.key === 'End') nextIdx = dom.canvasViewTabs.length - 1;
      if (nextIdx >= 0) {
        ev.preventDefault();
        setCanvasView(dom.canvasViewTabs[nextIdx].dataset.canvasView, true);
      }
    });
  }

  if (dom.callflowZoomInBtn) {
    dom.callflowZoomInBtn.addEventListener('click', () => {
      zoomCallFlowBy(1.2);
      announce('Zoomed in call flow to ' + Math.round(state.callflowTransform.scale * 100) + '%.');
    });
  }

  if (dom.callflowZoomOutBtn) {
    dom.callflowZoomOutBtn.addEventListener('click', () => {
      zoomCallFlowBy(1 / 1.2);
      announce('Zoomed out call flow to ' + Math.round(state.callflowTransform.scale * 100) + '%.');
    });
  }

  if (dom.callflowZoomFitBtn) {
    dom.callflowZoomFitBtn.addEventListener('click', () => {
      fitCallFlowView();
      announce('Fit call-flow DAG to viewport.');
    });
  }

  if (dom.callflowZoomResetBtn) {
    dom.callflowZoomResetBtn.addEventListener('click', () => {
      resetCallFlowView();
      announce('Reset call-flow zoom to 100%.');
    });
  }

  if (dom.callflowViewportWrap) {
    let panSession = null;

    dom.callflowViewportWrap.addEventListener('pointerdown', (ev) => {
      if (ev.button !== 0) return;
      const hitInteractive = ev.target && ev.target.closest('.dag-node, .dag-edge, .dag-edge-label');
      panSession = {
        pointerId: ev.pointerId,
        startX: ev.clientX,
        startY: ev.clientY,
        originX: state.callflowTransform.x,
        originY: state.callflowTransform.y,
        dragging: !hitInteractive,
      };
      if (panSession.dragging) {
        dom.callflowViewportWrap.classList.add('is-panning');
        if (typeof dom.callflowViewportWrap.setPointerCapture === 'function') {
          try {
            dom.callflowViewportWrap.setPointerCapture(ev.pointerId);
          } catch (_) {
            // ignore unsupported capture
          }
        }
      }
    });

    dom.callflowViewportWrap.addEventListener('pointermove', (ev) => {
      if (!panSession || ev.pointerId !== panSession.pointerId) return;
      const dx = ev.clientX - panSession.startX;
      const dy = ev.clientY - panSession.startY;
      if (!panSession.dragging && Math.hypot(dx, dy) > 6) {
        panSession.dragging = true;
        dom.callflowViewportWrap.classList.add('is-panning');
        if (typeof dom.callflowViewportWrap.setPointerCapture === 'function') {
          try {
            dom.callflowViewportWrap.setPointerCapture(ev.pointerId);
          } catch (_) {
            // ignore
          }
        }
      }
      if (!panSession.dragging) return;
      state.callflowTransform.x = panSession.originX + dx;
      state.callflowTransform.y = panSession.originY + dy;
      applyCallFlowTransform();
    });

    const endPanSession = (ev) => {
      if (!panSession || ev.pointerId !== panSession.pointerId) return;
      const dx = ev.clientX - panSession.startX;
      const dy = ev.clientY - panSession.startY;
      if (panSession.dragging && Math.hypot(dx, dy) > 6) {
        state.callflowSuppressClick = true;
        window.setTimeout(() => {
          state.callflowSuppressClick = false;
        }, 0);
      }
      dom.callflowViewportWrap.classList.remove('is-panning');
      if (typeof dom.callflowViewportWrap.releasePointerCapture === 'function') {
        try {
          dom.callflowViewportWrap.releasePointerCapture(ev.pointerId);
        } catch (_) {
          // ignore
        }
      }
      panSession = null;
    };

    dom.callflowViewportWrap.addEventListener('pointerup', endPanSession);
    dom.callflowViewportWrap.addEventListener('pointercancel', endPanSession);

    dom.callflowViewportWrap.addEventListener('wheel', (ev) => {
      if (!ev.ctrlKey && !ev.metaKey) return;
      ev.preventDefault();
      const rect = dom.callflowSvg.getBoundingClientRect();
      const { w, h } = updateCallFlowSvgViewportBox();
      const px = rect.width > 0 ? ((ev.clientX - rect.left) / rect.width) * w : w / 2;
      const py = rect.height > 0 ? ((ev.clientY - rect.top) / rect.height) * h : h / 2;
      const factor = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
      zoomCallFlowBy(factor, px, py);
    }, { passive: false });

    dom.callflowViewportWrap.addEventListener('keydown', (ev) => {
      if (ev.key === '+' || ev.key === '=') {
        ev.preventDefault();
        zoomCallFlowBy(1.15);
      } else if (ev.key === '-' || ev.key === '_') {
        ev.preventDefault();
        zoomCallFlowBy(1 / 1.15);
      } else if (ev.key === '0') {
        ev.preventDefault();
        fitCallFlowView();
      } else if (ev.target === dom.callflowViewportWrap) {
        const step = 48;
        if (ev.key === 'ArrowLeft') {
          ev.preventDefault();
          state.callflowTransform.x += step;
          applyCallFlowTransform();
        } else if (ev.key === 'ArrowRight') {
          ev.preventDefault();
          state.callflowTransform.x -= step;
          applyCallFlowTransform();
        } else if (ev.key === 'ArrowUp') {
          ev.preventDefault();
          state.callflowTransform.y += step;
          applyCallFlowTransform();
        } else if (ev.key === 'ArrowDown') {
          ev.preventDefault();
          state.callflowTransform.y -= step;
          applyCallFlowTransform();
        }
      }
    });
  }

  if (dom.secViewDashboardBtn) {
    dom.secViewDashboardBtn.addEventListener('click', () => {
      state.blastReqSeq++;
      state.securityView = 'dashboard';
      state.hoveredNodeId = '';
      renderAll();
      announce('Switched to Security Posture Dashboard.');
    });
  }

  if (dom.secViewSwimlaneBtn) {
    dom.secViewSwimlaneBtn.addEventListener('click', () => {
      state.blastReqSeq++;
      state.securityView = 'swimlane';
      state.hoveredNodeId = '';
      renderAll();
      announce('Switched to Security Slice Explorer.');
    });
  }

  if (dom.matrixModeClassesBtn) {
    dom.matrixModeClassesBtn.addEventListener('click', () => {
      state.matrixMode = 'classes';
      renderSecurityMatrix(collectAllSecurityFindings());
      announce('Matrix grouped by sink class.');
    });
  }

  if (dom.matrixModeSinksBtn) {
    dom.matrixModeSinksBtn.addEventListener('click', () => {
      state.matrixMode = 'sinks';
      renderSecurityMatrix(collectAllSecurityFindings());
      announce('Matrix expanded to individual sinks.');
    });
  }

  if (dom.matrixOrphanPill) {
    dom.matrixOrphanPill.addEventListener('click', () => {
      state.secFilters.severity = 'INFO';
      state.secFilters.tier = 'orphan';
      state.trustTier = 'all';
      state.secShowAllRows = false;
      syncTrustControls();
      renderAll();
      if (dom.secFindingsWrap) {
        dom.secFindingsWrap.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
      announce('Filtered findings table to orphan sinks.');
    });
  }

  if (dom.secFilterSeverity) {
    dom.secFilterSeverity.addEventListener('change', () => {
      state.secFilters.severity = dom.secFilterSeverity.value || 'all';
      state.secShowAllRows = false;
      renderSecurityFindingsTable(collectAllSecurityFindings());
      announce('Filtered findings severity: ' + state.secFilters.severity);
    });
  }

  if (dom.secFilterTier) {
    dom.secFilterTier.addEventListener('change', () => {
      state.secFilters.tier = dom.secFilterTier.value || 'all';
      state.trustTier = mapSecFilterToTopTier(state.secFilters.tier);
      state.secShowAllRows = false;
      syncTrustControls();
      renderAll();
      announce('Filtered findings trust tier: ' + state.secFilters.tier);
    });
  }

  if (dom.secFilterSinkClass) {
    dom.secFilterSinkClass.addEventListener('change', () => {
      state.secFilters.sinkClass = dom.secFilterSinkClass.value || 'all';
      state.secShowAllRows = false;
      renderSecurityFindingsTable(collectAllSecurityFindings());
      announce('Filtered findings sink class: ' + state.secFilters.sinkClass);
    });
  }

  if (dom.secFilterQuery) {
    dom.secFilterQuery.addEventListener('input', () => {
      state.secFilters.query = dom.secFilterQuery.value.trim().toLowerCase();
      state.secShowAllRows = false;
      renderSecurityFindingsTable(collectAllSecurityFindings());
    });
  }

  if (dom.secFilterReset) {
    dom.secFilterReset.addEventListener('click', () => {
      state.secFilters = { severity: 'all', tier: 'all', sinkClass: 'all', query: '' };
      state.secShowAllRows = false;
      state.trustTier = 'all';
      syncTrustControls();
      renderAll();
      announce('Reset security findings filters.');
    });
  }

  if (dom.secFindingsShowAll) {
    dom.secFindingsShowAll.addEventListener('click', () => {
      state.secShowAllRows = true;
      renderSecurityFindingsTable(collectAllSecurityFindings());
      announce('Showing all security findings.');
    });
  }

  if (dom.secFindingsTable && dom.secFindingsTable.tHead) {
    for (const btn of dom.secFindingsTable.tHead.querySelectorAll('button.sort-btn')) {
      btn.addEventListener('click', () => sortFindingsTableByHeader(btn));
    }
  }

  for (const btn of dom.tierBtns) {
    btn.addEventListener('click', () => {
      state.blastReqSeq++;
      state.trustTier = btn.dataset.tier || 'all';
      state.secFilters.tier = mapTopTierToSecFilter(state.trustTier);
      state.secShowAllRows = false;
      state.hoveredNodeId = '';
      syncTrustControls();
      renderAll();
      announce('Filtered trust tier: ' + state.trustTier);
    });
  }

  if (dom.groupTrustBtn) {
    dom.groupTrustBtn.addEventListener('click', () => {
      state.groupByTrustTier = !state.groupByTrustTier;
      syncTrustControls();
      renderSidebar();
      renderSecurityDashboard();
      renderSliceCanvas();
      announce(state.groupByTrustTier ? 'Grouped slices by trust tier.' : 'Disabled trust-tier grouping.');
    });
  }

  function jumpToRiskyTarget(preferUnguarded) {
    state.blastReqSeq++;
    state.mode = 'security';
    state.hoveredNodeId = '';
    state.blastRadius = null;
    syncModeTabs(false);

    const slices = visibleSlicesList();
    const matchSlice = slices.find((sl) => {
      const r = summarizeSliceRisks(sl);
      return preferUnguarded ? r.unguardedSinks > 0 : r.totalIssues > 0;
    });

    if (matchSlice) {
      state.securityView = 'swimlane';
      state.activeSliceId = matchSlice.feature_id;
      const riskyNode = (matchSlice.nodes || []).find((n) => {
        const fl = collectNodeSecurityFlags(n);
        if (preferUnguarded) {
          return n.layer === 'sink' && (matchSlice.edges || []).some((e) => e.unguarded_risk && e.to === n.id);
        }
        return fl.high.length > 0 || fl.warn.length > 0 || (n.layer === 'sink' && (matchSlice.edges || []).some((e) => e.unguarded_risk && e.to === n.id));
      });
      if (riskyNode) {
        state.selectedNodeId = riskyNode.id;
        state.selectedEdgeKey = '';
      }
    } else if (!preferUnguarded) {
      state.securityView = 'dashboard';
      const riskySink = ((state.graph && state.graph.nodes) || []).find((n) => {
        if (n.layer !== 'sink') return false;
        const fl = collectNodeSecurityFlags(n);
        return fl.high.length > 0 || fl.warn.length > 0;
      });
      if (riskySink) {
        state.selectedNodeId = riskySink.id;
        state.selectedEdgeKey = '';
      }
    } else {
      state.securityView = 'dashboard';
    }

    renderAll();
    announce(preferUnguarded ? 'Jumped to unguarded sink path.' : 'Jumped to top security finding.');
  }

  if (dom.kpiUnguardedBtn) {
    dom.kpiUnguardedBtn.addEventListener('click', () => jumpToRiskyTarget(true));
  }

  if (dom.kpiFindingsBtn) {
    dom.kpiFindingsBtn.addEventListener('click', () => jumpToRiskyTarget(false));
  }

  dom.filterInput.addEventListener('input', () => {
    state.filter = dom.filterInput.value.trim().toLowerCase();
    state.secShowAllRows = false;
    state.hoveredNodeId = '';
    renderHeaderAndKPIs();
    renderSidebar();
    renderSecurityDashboard();
    renderSliceCanvas();
  });

  if (dom.swimlaneStage) {
    dom.swimlaneStage.addEventListener('scroll', () => {
      if (state.rafEdgePending || state.edgeList.length === 0) return;
      state.rafEdgePending = true;
      window.requestAnimationFrame(() => {
        state.rafEdgePending = false;
        drawEdgeOverlay();
      });
    }, { passive: true });
  }

  dom.clearBlastBtn.addEventListener('click', () => {
    state.blastReqSeq++;
    state.blastRadius = null;
    renderAll();
    announce('Cleared reverse blast radius filter.');
  });

  dom.inspectorClose.addEventListener('click', () => {
    state.blastReqSeq++;
    state.selectedNodeId = '';
    state.selectedEdgeKey = '';
    state.hoveredNodeId = '';
    renderSecurityDashboard();
    renderSliceCanvas();
    renderInspector();
    announce('Closed inspector.');
  });

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && (state.selectedNodeId || state.selectedEdgeKey || state.blastRadius)) {
      state.blastReqSeq++;
      state.selectedNodeId = '';
      state.selectedEdgeKey = '';
      state.hoveredNodeId = '';
      renderSecurityDashboard();
      renderSliceCanvas();
      renderInspector();
    }
  });

  dom.tokenForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const tok = dom.tokenInput.value.trim();
    if (!tok) return;
    state.token = tok;
    try {
      window.sessionStorage.setItem(STORAGE_KEY, tok);
    } catch (_) {
      // ignore
    }
    await bootstrap();
  });

  if (typeof ResizeObserver !== 'undefined') {
    if (dom.swimlaneStage) {
      const ro = new ResizeObserver(() => {
        if (state.canvasView === 'swimlane' && state.edgeList.length > 0) {
          drawEdgeOverlay();
        }
      });
      ro.observe(dom.swimlaneStage);
    }
    if (dom.callflowViewportWrap) {
      const cfRo = new ResizeObserver(() => {
        if (state.canvasView === 'callflow' && isSliceCanvasVisible() && state.callflowLayout && !state.callflowLayout.empty) {
          if (!state.callflowTransform.hadLayoutBox && dom.callflowViewportWrap.clientWidth > 0) {
            fitCallFlowView();
          } else {
            updateCallFlowSvgViewportBox();
            applyCallFlowTransform();
          }
        }
      });
      cfRo.observe(dom.callflowViewportWrap);
    }
  }

  bootstrap();
})();
