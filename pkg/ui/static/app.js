(function () {
  'use strict';

  const STORAGE_KEY = 'shadesmar_session_token';
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const state = {
    token: '',
    meta: null,
    graph: null,
    delta: null,
    mode: 'architecture',
    trustTier: 'all',
    groupByTrustTier: true,
    activeSliceId: '',
    filter: '',
    selectedNodeId: '',
    selectedEdgeKey: '',
    hoveredNodeId: '',
    rafEdgePending: false,
    blastRadius: null,
    explanations: new Map(),
    nodeCardMap: new Map(),
    edgeList: [],
    edgePaths: [],
  };

  const dom = {
    repoMeta: document.getElementById('repo-meta'),
    tabs: Array.from(document.querySelectorAll('.mode-tab')),
    tierBtns: Array.from(document.querySelectorAll('.tier-btn')),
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
    activeSliceTitle: document.getElementById('active-slice-title'),
    activeSliceSubtitle: document.getElementById('active-slice-subtitle'),
    activeSliceBadges: document.getElementById('active-slice-badges'),
    swimlaneStage: document.getElementById('swimlane-stage'),
    edgeLayer: document.getElementById('edge-layer'),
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

  function setMode(nextMode, moveFocus) {
    if (!['architecture', 'security', 'diff'].includes(nextMode)) return;
    state.mode = nextMode;
    state.hoveredNodeId = '';
    syncModeTabs(Boolean(moveFocus));
    renderAll();
    announce('Switched to ' + nextMode + ' mode.');
  }

  function renderAll() {
    renderHeaderAndKPIs();
    renderSidebar();
    renderModeBanner();
    renderSwimlane();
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
        renderSidebar();
        renderSwimlane();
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
      dom.modeBanner.classList.add((state.meta && state.meta.unguarded_sink_count > 0) ? 'is-danger' : 'is-info');
      dom.modeBannerTitle.textContent = 'Security & Trust-Boundary Lens Active';
      dom.modeBannerDetail.textContent = 'Red dashed edges show unguarded untrusted-to-sink paths. Click any node or sink to inspect its Reverse Blast Radius.';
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

  function renderSwimlane() {
    const sl = currentSlice();
    state.nodeCardMap.clear();
    state.edgeList = [];

    if (!sl) {
      dom.activeSliceTitle.textContent = 'No Feature Slices Found';
      dom.activeSliceSubtitle.textContent = 'No HTTP, gRPC, CLI, or MCP entrypoints were extracted from this repository.';
      dom.activeSliceBadges.replaceChildren();
      for (const layer of ['surface', 'middleware', 'domain', 'sink']) {
        dom.lanes[layer].replaceChildren(el('p', 'lane-empty', 'No nodes in this layer.'));
        dom.laneCounts[layer].textContent = '0';
      }
      dom.edgeLayer.replaceChildren();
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

    const grouped = { surface: [], middleware: [], domain: [], sink: [] };
    for (const n of sl.nodes || []) {
      if (grouped[n.layer]) {
        grouped[n.layer].push(n);
      }
    }

    // In PR Diff mode, also include removed nodes belonging to this slice's changed context if any.
    if (state.mode === 'diff' && state.delta && Array.isArray(state.delta.removed_nodes)) {
      const existingIds = new Set((sl.nodes || []).map((n) => n.id));
      for (const rn of state.delta.removed_nodes) {
        if (!existingIds.has(rn.id) && grouped[rn.layer]) {
          if ((state.delta.removed_edges || []).some((re) => existingIds.has(re.from) && re.to === rn.id)) {
            grouped[rn.layer].push(rn);
          }
        }
      }
    }

    const unguardedTargets = new Set();
    for (const e of sl.edges || []) {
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
        const filterDimmed = Boolean(
          state.filter &&
          !matchesFilter(n.name) &&
          !matchesFilter(n.file) &&
          !matchesFilter(n.sink_class) &&
          !(n.controls || []).some(matchesFilter)
        );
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

    state.edgeList = (sl.edges || []).slice();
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
    while (fwdQueue.length > 0) {
      const cur = fwdQueue.shift();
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
    while (revQueue.length > 0) {
      const cur = revQueue.shift();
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

    if (state.selectedEdgeKey && !state.hoveredNodeId) {
      const edgeObj = (sl && sl.edges || []).find((e) => edgeKey(e) === state.selectedEdgeKey) || null;
      const endpointSet = new Set(edgeObj ? [edgeObj.from, edgeObj.to] : []);
      for (const [nodeId, card] of state.nodeCardMap.entries()) {
        const active = endpointSet.has(nodeId);
        card.classList.toggle('is-path-active', active);
        card.classList.toggle('is-dimmed', card.dataset.filterDimmed === 'true' || (Boolean(edgeObj) && !active));
      }
      for (const path of state.edgePaths) {
        const match = path.dataset.edgeKey === state.selectedEdgeKey;
        path.classList.toggle('is-highlighted', match);
        path.classList.toggle('is-dimmed', !match);
      }
      return;
    }

    if (focusNodeId && sl && state.nodeCardMap.has(focusNodeId)) {
      const traced = computeConnectedPath(sl, focusNodeId);
      for (const [nodeId, card] of state.nodeCardMap.entries()) {
        const inPath = traced.nodeIds.has(nodeId);
        card.classList.toggle('is-path-active', inPath && nodeId !== state.selectedNodeId);
        card.classList.toggle('is-dimmed', card.dataset.filterDimmed === 'true' || !inPath);
      }
      for (const path of state.edgePaths) {
        const inPath = traced.edgeKeys.has(path.dataset.edgeKey);
        path.classList.toggle('is-highlighted', inPath);
        path.classList.toggle('is-dimmed', !inPath);
      }
      return;
    }

    for (const card of state.nodeCardMap.values()) {
      card.classList.remove('is-path-active');
      card.classList.toggle('is-dimmed', card.dataset.filterDimmed === 'true');
    }
    for (const path of state.edgePaths) {
      path.classList.remove('is-highlighted', 'is-dimmed');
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

  function drawEdgeOverlay() {
    const svg = dom.edgeLayer;
    const stage = dom.swimlaneStage;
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

    const defs = document.createElementNS(SVG_NS, 'defs');
    const markerPalette = [
      ['arrow-default', '#94a3b8'],
      ['arrow-intra', '#7dd3fc'],
      ['arrow-guarded', '#34d399'],
      ['arrow-unguarded', '#f87171'],
      ['arrow-added', '#4ade80'],
      ['arrow-modified', '#fbbf24'],
      ['arrow-removed', '#fb7185'],
    ];
    for (const [id, color] of markerPalette) {
      defs.appendChild(createArrowMarker(id, color));
    }

    const children = [defs];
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
      path.setAttribute('aria-label', 'Edge ' + e.from + ' to ' + e.to + ' (' + e.kind + (e.unguarded_risk ? ', unguarded risk' : '') + ')');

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

      const selectEdge = () => {
        state.selectedEdgeKey = key;
        state.selectedNodeId = '';
        state.hoveredNodeId = '';
        renderSwimlane();
        renderInspector();
        announce('Inspecting edge ' + e.from + ' to ' + e.to);
      };
      path.addEventListener('click', selectEdge);
      path.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          selectEdge();
        }
      });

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

  async function onNodeClicked(node) {
    state.selectedNodeId = node.id;
    state.selectedEdgeKey = '';

    if (state.mode === 'security' || node.layer === 'sink') {
      await triggerBlastRadius(node.id, false);
    } else {
      renderSwimlane();
      renderInspector();
    }
    announce('Inspecting node ' + node.name);
  }

  async function triggerBlastRadius(nodeId, jumpToFirstAffected) {
    try {
      const br = await apiGet('/api/blast-radius?id=' + encodeURIComponent(nodeId));
      state.blastRadius = br;
      state.selectedNodeId = br.target.id;
      state.selectedEdgeKey = '';

      if (jumpToFirstAffected && Array.isArray(br.affected_slices) && br.affected_slices.length > 0) {
        const preferred = (br.unguarded_entrypoints && br.unguarded_entrypoints[0]) || br.affected_slices[0];
        state.activeSliceId = preferred;
      }
      renderAll();
    } catch (err) {
      announce('Blast radius lookup failed: ' + err.message);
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
          renderSwimlane();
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
          renderSidebar();
          renderSwimlane();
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
            renderSwimlane();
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

  for (const btn of dom.tierBtns) {
    btn.addEventListener('click', () => {
      state.trustTier = btn.dataset.tier || 'all';
      state.hoveredNodeId = '';
      syncTrustControls();
      renderHeaderAndKPIs();
      renderSidebar();
      renderSwimlane();
      renderInspector();
      announce('Filtered trust tier: ' + state.trustTier);
    });
  }

  if (dom.groupTrustBtn) {
    dom.groupTrustBtn.addEventListener('click', () => {
      state.groupByTrustTier = !state.groupByTrustTier;
      syncTrustControls();
      renderSidebar();
      renderSwimlane();
      announce(state.groupByTrustTier ? 'Grouped slices by trust tier.' : 'Disabled trust-tier grouping.');
    });
  }

  function jumpToRiskyTarget(preferUnguarded) {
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
      const riskySink = ((state.graph && state.graph.nodes) || []).find((n) => {
        if (n.layer !== 'sink') return false;
        const fl = collectNodeSecurityFlags(n);
        return fl.high.length > 0 || fl.warn.length > 0;
      });
      if (riskySink) {
        state.selectedNodeId = riskySink.id;
        state.selectedEdgeKey = '';
      }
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
    state.hoveredNodeId = '';
    renderHeaderAndKPIs();
    renderSidebar();
    renderSwimlane();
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
    state.blastRadius = null;
    renderAll();
    announce('Cleared reverse blast radius filter.');
  });

  dom.inspectorClose.addEventListener('click', () => {
    state.selectedNodeId = '';
    state.selectedEdgeKey = '';
    state.hoveredNodeId = '';
    renderSwimlane();
    renderInspector();
    announce('Closed inspector.');
  });

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && (state.selectedNodeId || state.selectedEdgeKey || state.blastRadius)) {
      state.selectedNodeId = '';
      state.selectedEdgeKey = '';
      state.hoveredNodeId = '';
      renderSwimlane();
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

  if (typeof ResizeObserver !== 'undefined' && dom.swimlaneStage) {
    const ro = new ResizeObserver(() => {
      if (state.edgeList.length > 0) {
        drawEdgeOverlay();
      }
    });
    ro.observe(dom.swimlaneStage);
  }

  bootstrap();
})();
