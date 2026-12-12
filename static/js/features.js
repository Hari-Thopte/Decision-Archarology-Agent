    // =========================================================================
    // Upgrade layer: navigation, graph controls, integrity diff, summary,
    // blast radius, audit log, guided demo, exports. Every feature has a live
    // MCP path (serverResult) and an offline client-side equivalent.
    // =========================================================================
    const $ = (id) => document.getElementById(id);
    const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

    // ---- Integrity banner and hash diff -----------------------------------
    function diffHex(a, b) {
      let ha = "", hb = "";
      for (let i = 0; i < Math.max(a.length, b.length); i++) {
        const x = a[i] || "", y = b[i] || "";
        ha += x === y ? esc(x) : `<mark class="hd">${esc(x)}</mark>`;
        hb += x === y ? esc(y) : `<mark class="hd">${esc(y)}</mark>`;
      }
      return [ha, hb];
    }
    function renderIntegrityExtras() {
      const sc = getScenario();
      const dec = sc.nodes.find((n) => n.label === "Decision");
      const m = computeScenarioMerkle(sc);
      const stored = dec.props.sha256 || "";
      const ok = stored === m.merkleRoot && m.tamperedIds.length === 0;
      const [hs, hr] = diffHex(stored, m.merkleRoot);
      $("storedDecisionHashText").innerHTML = ok ? esc(stored) : hs;
      $("recomputedDecisionHashText").innerHTML = ok ? esc(m.merkleRoot) : hr;
      const b = $("integrityBanner");
      if (!b) return;
      b.className = "rounded-xl px-5 py-4 border-l-8 flex flex-wrap items-center justify-between gap-3 " +
        (ok ? "bg-emerald-950/60 border-emerald-500 text-emerald-100" : "bg-rose-950/60 border-rose-500 text-rose-100");
      b.innerHTML = `<div><div class="font-display text-2xl font-semibold">${ok ? "Integrity verified" : "Tamper detected"}</div>
        <p class="text-sm opacity-90">${ok ? `The stored and recomputed SHA-256 match for ${esc(sc.id)}.` : `Evidence ${esc(m.tamperedIds.join(", "))} no longer matches its stored fingerprint. Restore evidence to recover the record.`}</p></div>
        <code class="text-xs break-all">${esc(m.merkleRoot.slice(0, 16))}…</code>`;
    }

    // ---- Plain-language summary (live Bedrock tool or offline template) -----
    const summaryCache = {};
    let summaryTimer = null;
    function clientSummary(sc, audience) {
      const m = computeScenarioMerkle(sc);
      const ok = m.tamperedIds.length === 0;
      const dec = sc.nodes.find((n) => n.label === "Decision");
      const pol = sc.nodes.find((n) => n.label === "PolicyRule");
      const ev = sc.nodes.filter((n) => n.label === "Evidence");
      const src = sc.nodes.filter((n) => n.label === "DataSource");
      const ha = sc.nodes.find((n) => n.label === "HumanApproval");
      const outcome = String(dec.props.outcome || "").replace(/_/g, " ").toLowerCase();
      return {
        headline: `${sc.title}: record ${ok ? "verified" : "altered"}`,
        summary: `The agent decided on ${outcome}. It followed ${pol ? pol.id : "no policy"} and relied on ${ev.length} piece(s) of evidence from ${src.length} source(s). ` +
          (ok ? "The record matches its stored SHA-256 fingerprint, so nothing was changed." : "The record no longer matches its stored SHA-256 fingerprint, so something was changed."),
        key_points: [`Outcome: ${outcome}.`, ha ? "Human approval on file." : "No human approval recorded.", ok ? "Record verified." : "Record altered."],
        merkle_verified: ok, bedrock_execution_mode: "OFFLINE_DETERMINISTIC_FALLBACK", model_id: "client-side-template", audience
      };
    }
    async function renderDecisionSummary() {
      const card = $("decisionSummaryBody");
      if (!card) return;
      const sc = getScenario();
      const audience = $("summaryAudience").value;
      const m = computeScenarioMerkle(sc);
      const key = [sc.id, audience, m.tamperedIds.join(","), liveHttpMcpConnected].join("|");
      let res = summaryCache[key];
      if (!res) {
        card.innerHTML = '<p class="text-sm text-slate-400">Writing summary…</p>';
        try {
          if (liveHttpMcpConnected) {
            const r = await callMcpTool("generate_decision_summary", { decision_id: sc.id, audience });
            res = r.serverResult && r.serverResult.summary ? r.serverResult : null;
          }
        } catch (e) { res = null; }
        res = res || clientSummary(sc, audience);
        summaryCache[key] = res;
      }
      const live = res.bedrock_execution_mode === "LIVE_AWS_BEDROCK_CONVERSE";
      card.innerHTML = `<h4 class="font-display text-lg font-semibold text-white">${esc(res.headline)}</h4>
        <p class="text-sm text-slate-200 leading-relaxed mt-1">${esc(res.summary)}</p>
        <ul class="list-disc pl-5 mt-2 text-sm text-slate-300 space-y-0.5">${(res.key_points || []).map((k) => `<li>${esc(k)}</li>`).join("")}</ul>
        <p class="mt-2 text-xs ${live ? "text-emerald-300" : "text-amber-300"}"><code>${esc(res.bedrock_execution_mode)}</code> via <code>${esc(res.model_id)}</code></p>`;
    }
    function scheduleSummary() { clearTimeout(summaryTimer); summaryTimer = setTimeout(renderDecisionSummary, 250); }
    const _renderNodeInspector = renderNodeInspector;
    renderNodeInspector = function () { _renderNodeInspector(); scheduleSummary(); };

    // ---- Audit log: live get_audit_log, offline hash-chained array ----------
    const localAudit = [];
    const GENESIS = "0".repeat(64);
    function auditHash(entry, prev) { return sha256Hex(canonicalJson(entry) + prev); }
    function localAuditAppend(action, tool, target, detail) {
      const prev = localAudit.length ? localAudit[localAudit.length - 1].entry_hash : GENESIS;
      const e = { seq: localAudit.length + 1, timestamp: new Date().toISOString().replace(/\.\d+Z$/, "Z"), action, tool, target_id: String(target), detail: String(detail), prev_hash: prev };
      e.entry_hash = auditHash(e, prev);
      localAudit.push(e);
    }
    function verifyLocalChain(list) {
      let prev = GENESIS;
      for (const e of list) {
        const { entry_hash, ...body } = e;
        if (e.prev_hash !== prev || auditHash(body, prev) !== entry_hash) return false;
        prev = entry_hash;
      }
      return true;
    }
    async function renderAuditLog() {
      const list = $("auditLogList"), badge = $("auditChainBadge");
      list.innerHTML = '<p class="text-sm text-slate-400">Loading audit log…</p>';
      let entries = localAudit, valid = verifyLocalChain(localAudit), source = "In-browser log";
      if (liveHttpMcpConnected) {
        try {
          const r = await callMcpTool("get_audit_log", { limit: 50 });
          if (r.serverResult && r.serverResult.entries) { entries = r.serverResult.entries; valid = r.serverResult.chain_valid; source = "Live HTTP MCP log"; }
        } catch (e) { /* fall back to local */ }
      }
      badge.textContent = valid ? "Log chain verified" : "Log chain broken";
      badge.className = "px-3 py-1 rounded-full text-sm font-semibold border " + (valid ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40" : "bg-rose-500/20 text-rose-300 border-rose-500/40");
      $("auditSourceLabel").textContent = source;
      if (!entries.length) { list.innerHTML = '<p class="text-sm text-slate-300">No actions logged yet. Use Tamper with evidence or Record decision to add the first entry.</p>'; return; }
      list.innerHTML = [...entries].reverse().map((e) => `<li class="relative pl-5 pb-3 border-l border-slate-700">
        <span class="absolute -left-1.5 top-1 w-3 h-3 rounded-full ${e.action === "TAMPER" ? "bg-rose-500" : e.action === "RESTORE" ? "bg-emerald-500" : "bg-amber-500"}"></span>
        <div class="text-sm"><strong class="text-white">${esc(e.action)}</strong> on <code>${esc(e.target_id)}</code> <span class="text-slate-400">at ${esc(e.timestamp)}</span></div>
        <div class="text-sm text-slate-300">${esc(e.detail)}</div>
        <code class="text-xs text-slate-400">${esc(e.entry_hash.slice(0, 20))}… follows ${esc(e.prev_hash.slice(0, 8))}…</code></li>`).join("");
    }

    // ---- Blast radius ------------------------------------------------------
    function allSources() {
      const out = {};
      Object.values(SCENARIOS).forEach((sc) => sc.nodes.filter((n) => n.label === "DataSource").forEach((n) => { out[n.id] = n.title; }));
      return out;
    }
    function clientBlast(sourceId) {
      const affected = [];
      Object.values(SCENARIOS).forEach((sc) => {
        const evIds = sc.edges.filter((e) => e.rel === "SOURCED_FROM" && e.to === sourceId).map((e) => e.from);
        if (!evIds.length) return;
        let total = 0, active = 0, sum = 0;
        sc.nodes.filter((n) => n.label === "Evidence").forEach((ev) => {
          const w = parseFloat(ev.props.causal_weight || "1"), s = parseFloat(ev.props.metric_score || "0");
          total += w;
          if (!evIds.includes(ev.id)) { active += w; sum += w * s; }
        });
        const pol = sc.nodes.find((n) => n.label === "PolicyRule");
        const threshold = parseFloat(pol ? pol.props.threshold : "0.72");
        const coverage = total ? active / total : 0, composite = total ? sum / total : 0;
        const changes = coverage < 0.5 || composite <= threshold;
        affected.push({ decision_id: sc.id, title: sc.title, evidence_ids: evIds, outcome_would_change: changes,
          reason: coverage < 0.5 ? `Evidence coverage falls to ${(coverage * 100).toFixed(0)}%, so the decision would be invalid.` : `Weighted score ${composite.toFixed(3)} vs threshold ${threshold.toFixed(2)}.` });
      });
      return { source_id: sourceId, assume_status: "REVOKED", affected_decisions: affected, total_decisions_scanned: Object.keys(SCENARIOS).length, total_affected: affected.length, neptune_execution: { mode: "OFFLINE_IN_MEMORY_GRAPH" } };
    }
    async function runBlastRadius() {
      const sourceId = $("blastSourceSelect").value;
      const body = $("blastResultBody"), sum = $("blastSummary");
      sum.textContent = "Scanning decisions…";
      body.innerHTML = "";
      let res = null;
      try {
        if (liveHttpMcpConnected) { const r = await callMcpTool("blast_radius_analysis", { source_id: sourceId, assume_status: "REVOKED" }); res = r.serverResult && r.serverResult.affected_decisions ? r.serverResult : null; if (r.serverResult && r.serverResult.status === "ERROR") { sum.textContent = r.serverResult.error; showToast("Revoke source failed: " + r.serverResult.error, "rose"); return; } }
      } catch (e) { res = null; }
      const live = Boolean(res);
      res = res || clientBlast(sourceId);
      blastHighlight = { sourceId, evidenceIds: new Set(res.affected_decisions.flatMap((a) => a.evidence_ids)), decisionIds: new Set(res.affected_decisions.map((a) => a.decision_id)) };
      sum.textContent = `${res.total_affected} of ${res.total_decisions_scanned} decisions rely on ${sourceId}. Mode: ${res.neptune_execution.mode}${live ? "" : " (computed in the browser)"}.`;
      body.innerHTML = res.affected_decisions.length ? res.affected_decisions.map((a) => `<tr class="border-t border-slate-800">
        <td class="py-2 pr-3"><code>${esc(a.decision_id)}</code><div class="text-slate-300">${esc(a.title)}</div></td>
        <td class="py-2 pr-3"><code>${esc(a.evidence_ids.join(", "))}</code></td>
        <td class="py-2 pr-3 ${a.outcome_would_change ? "text-rose-300 font-semibold" : "text-emerald-300"}">${a.outcome_would_change ? "Outcome would change" : "Outcome holds"}</td>
        <td class="py-2 text-slate-300">${esc(a.reason)}</td></tr>`).join("") : '<tr><td colspan="4" class="py-3 text-slate-300">No decision relies on this source. Pick another source to revoke.</td></tr>';
      renderGraph();
      showToast(`Revoke source: ${res.total_affected} decision(s) affected`, "amber");
    }

    // ---- Graph controls, exports, mobile nav, guided demo -------------------
    function zoomGraph(f, cx, cy) {
      const px = cx ?? graphView.x + graphView.w / 2, py = cy ?? graphView.y + graphView.h / 2;
      const nw = Math.max(240, Math.min(1920, graphView.w * f)), k = nw / graphView.w;
      graphView = { x: px - (px - graphView.x) * k, y: py - (py - graphView.y) * k, w: nw, h: graphView.h * k };
      applyGraphView();
    }
    function fitGraph() {
      const sc = getScenario();
      const nodes = sc.nodes.filter((n) => n.hop <= maxHops && (activeFilter === "ALL" || n.label === activeFilter));
      const pos = layoutVisibleNodes(sc, nodes);
      const xs = nodes.map((n) => pos[n.id].x), ys = nodes.map((n) => pos[n.id].y);
      if (!xs.length) return;
      const x0 = Math.min(...xs) - 90, x1 = Math.max(...xs) + 90, y0 = Math.min(...ys) - 60, y1 = Math.max(...ys) + 80;
      let w = Math.max(x1 - x0, 300), h = w * (GRAPH_H / GRAPH_W);
      if (y1 - y0 > h) { h = y1 - y0; w = h * (GRAPH_W / GRAPH_H); }
      graphView = { x: (x0 + x1) / 2 - w / 2, y: (y0 + y1) / 2 - h / 2, w, h };
      applyGraphView();
    }
    function download(name, blob) { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1500); }
    function serializeGraph() {
      const clone = $("neptuneGraphSvg").cloneNode(true);
      clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
      clone.setAttribute("viewBox", `0 0 ${GRAPH_W} ${GRAPH_H}`);
      clone.setAttribute("width", GRAPH_W); clone.setAttribute("height", GRAPH_H);
      clone.querySelectorAll(".edge-label:not(.on)").forEach((n) => n.remove());
      return new XMLSerializer().serializeToString(clone);
    }
    function exportGraphSvg() { download(`${getScenario().id}-graph.svg`, new Blob([serializeGraph()], { type: "image/svg+xml" })); showToast("Export graph as SVG: done", "emerald"); }
    function exportGraphPng() {
      const img = new Image();
      const url = URL.createObjectURL(new Blob([serializeGraph()], { type: "image/svg+xml;charset=utf-8" }));
      img.onload = () => {
        const c = document.createElement("canvas"); c.width = GRAPH_W * 2; c.height = GRAPH_H * 2;
        const ctx = c.getContext("2d"); ctx.fillStyle = "#0E1822"; ctx.fillRect(0, 0, c.width, c.height); ctx.drawImage(img, 0, 0, c.width, c.height);
        URL.revokeObjectURL(url);
        c.toBlob((b) => { download(`${getScenario().id}-graph.png`, b); showToast("Export graph as PNG: done", "emerald"); });
      };
      img.onerror = () => showToast("Export graph as PNG failed. Use Export graph as SVG instead.", "rose");
      img.src = url;
    }

    const DEMO_STEPS = [
      { cap: "Trace decision: the scan descends from the decision down to its data sources.", run: () => $("excavateBtn").click() },
      { cap: "Inspect evidence: open the first evidence record and read its stored fingerprint.", run: () => { const ev = getScenario().nodes.find((n) => n.label === "Evidence"); if (ev) selectGraphNode(ev); } },
      { cap: "Tamper with evidence: change one score without re-signing and watch the banner flip.", run: () => $("tamperEvidenceBtn").click() },
      { cap: "Restore evidence: the record returns to its verified state.", run: () => $("restoreEvidenceBtn").click() },
      { cap: "What-if: revoke the primary source and see whether the outcome still holds.", run: () => $("toggleSourceStaleBtn").click() }
    ];
    let demoIndex = -1;
    function demoGo(i) {
      if (i < 0 || i >= DEMO_STEPS.length) return;
      demoIndex = i;
      $("guidedDemoBar").classList.remove("hidden");
      $("demoCaption").textContent = DEMO_STEPS[i].cap;
      $("demoStepLabel").textContent = `Step ${i + 1} of ${DEMO_STEPS.length}`;
      $("demoProgress").style.width = ((i + 1) / DEMO_STEPS.length * 100) + "%";
      $("demoBackBtn").disabled = i === 0;
      $("demoNextBtn").textContent = i === DEMO_STEPS.length - 1 ? "Finish" : "Next step";
      DEMO_STEPS[i].run();
    }
    function demoExit() {
      $("guidedDemoBar").classList.add("hidden");
      demoIndex = -1;
      if (sourceRevoked) $("toggleSourceValidBtn").click();
    }

    window.addEventListener("DOMContentLoaded", () => {
      // Mobile menu
      $("mobileMenuBtn").addEventListener("click", () => {
        const open = $("mobileNav").classList.toggle("hidden") === false;
        $("mobileMenuBtn").setAttribute("aria-expanded", String(open));
      });
      $("mobileNav").querySelectorAll("a").forEach((a) => a.addEventListener("click", () => { $("mobileNav").classList.add("hidden"); $("mobileMenuBtn").setAttribute("aria-expanded", "false"); }));

      // Graph controls
      $("graphZoomInBtn").addEventListener("click", () => zoomGraph(0.8));
      $("graphZoomOutBtn").addEventListener("click", () => zoomGraph(1.25));
      $("graphFitBtn").addEventListener("click", fitGraph);
      $("graphResetViewBtn").addEventListener("click", () => { graphView = { x: 0, y: 0, w: GRAPH_W, h: GRAPH_H }; Object.keys(nodeOverrides).forEach((k) => delete nodeOverrides[k]); renderGraph(); });
      $("graphFullscreenBtn").addEventListener("click", () => { const st = $("graphStage"); if (document.fullscreenElement) document.exitFullscreen(); else if (st.requestFullscreen) st.requestFullscreen(); });
      $("pathFocusBtn").addEventListener("click", () => { focusPathMode = !focusPathMode; $("pathFocusBtn").setAttribute("aria-pressed", String(focusPathMode)); renderGraph(); });
      $("exportSvgBtn").addEventListener("click", exportGraphSvg);
      $("exportPngBtn").addEventListener("click", exportGraphPng);
      $("guidedDemoBtn").addEventListener("click", () => demoGo(0));
      $("demoNextBtn").addEventListener("click", () => (demoIndex >= DEMO_STEPS.length - 1 ? demoExit() : demoGo(demoIndex + 1)));
      $("demoBackBtn").addEventListener("click", () => demoGo(demoIndex - 1));
      $("demoRestartBtn").addEventListener("click", () => { if (sourceRevoked) $("toggleSourceValidBtn").click(); demoGo(0); });
      $("demoExitBtn").addEventListener("click", demoExit);

      const svg = $("neptuneGraphSvg");
      svg.addEventListener("wheel", (e) => {
        e.preventDefault();
        const pt = svg.createSVGPoint(); pt.x = e.clientX; pt.y = e.clientY;
        const p = pt.matrixTransform(svg.getScreenCTM().inverse());
        zoomGraph(e.deltaY > 0 ? 1.12 : 0.89, p.x, p.y);
      }, { passive: false });
      svg.addEventListener("pointerdown", (e) => { if (!graphDrag) graphPan = { sx: e.clientX, sy: e.clientY, vx: graphView.x, vy: graphView.y }; });
      window.addEventListener("pointermove", (e) => {
        const ctm = svg.getScreenCTM(); if (!ctm) return;
        if (graphDrag) {
          const dx = e.clientX - graphDrag.sx, dy = e.clientY - graphDrag.sy;
          if (Math.hypot(dx, dy) > 4) graphDrag.moved = true;
          if (graphDrag.moved) { nodeOverrides[graphDrag.key] = { x: graphDrag.origin.x + dx / ctm.a, y: graphDrag.origin.y + dy / ctm.d }; scheduleGraphRender(); }
        } else if (graphPan) {
          graphView.x = graphPan.vx - (e.clientX - graphPan.sx) / ctm.a;
          graphView.y = graphPan.vy - (e.clientY - graphPan.sy) / ctm.d;
          applyGraphView();
        }
      });
      window.addEventListener("pointerup", () => {
        if (graphDrag && !graphDrag.moved) selectGraphNode(graphDrag.node);
        graphDrag = null; graphPan = null;
      });

      // Summary, blast radius, audit log
      $("summaryAudience").addEventListener("change", renderDecisionSummary);
      const srcs = allSources();
      $("blastSourceSelect").innerHTML = Object.entries(srcs).map(([id, t]) => `<option value="${esc(id)}">${esc(t)}</option>`).join("");
      $("revokeSourceBtn").addEventListener("click", runBlastRadius);
      $("clearBlastBtn").addEventListener("click", () => { blastHighlight = null; $("blastSummary").textContent = "Pick a source and choose Revoke source to see which decisions depend on it."; $("blastResultBody").innerHTML = ""; renderGraph(); });
      $("refreshAuditBtn").addEventListener("click", renderAuditLog);
      document.querySelectorAll(".audit-tab-btn").forEach((b) => b.addEventListener("click", () => {
        document.querySelectorAll(".audit-tab-btn").forEach((x) => { x.setAttribute("aria-selected", "false"); x.classList.remove("bg-amber-500", "text-slate-950", "font-semibold", "shadow-sm"); x.classList.add("text-slate-300", "font-medium"); });
        b.setAttribute("aria-selected", "true"); b.classList.add("bg-amber-500", "text-slate-950", "font-semibold", "shadow-sm"); b.classList.remove("text-slate-300", "font-medium");
        $("panelBlast").classList.toggle("hidden", b.dataset.panel !== "blast");
        $("panelAudit").classList.toggle("hidden", b.dataset.panel !== "audit");
        if (b.dataset.panel === "audit") renderAuditLog();
      }));

      // Offline audit chain mirrors server-side side effects (live mode reads the server log)
      const firstEv = () => (getScenario().nodes.find((n) => n.label === "Evidence") || { id: "EV" }).id;
      $("tamperEvidenceBtn").addEventListener("click", () => { localAuditAppend("TAMPER", "tamper_evidence_property", firstEv(), "evidence score changed without re-signing"); });
      $("restoreEvidenceBtn").addEventListener("click", () => { localAuditAppend("RESTORE", "restore_tampered_evidence", getScenario().id, "evidence restored to verified state"); });
      $("runBedrockAgentBtn").addEventListener("click", () => { localAuditAppend("AGENT_RUN", "run_live_bedrock_decision_agent", "new-decision", "agent run requested"); });
      $("ingestForm").addEventListener("submit", () => { localAuditAppend("RECORD", "record_decision_artifact", "new-decision", "decision recorded from form"); });

      // -----------------------------------------------------------------------
      // Enterprise Governance: Timeline, Reconstruction & Decision Replay
      // -----------------------------------------------------------------------
      async function loadTimeline() {
        const sc = getScenario();
        const container = $("timelineContainer");
        if (!container) return;
        container.innerHTML = '<p class="text-xs text-slate-400">Loading chronological timeline...</p>';
        try {
          const res = await callMcpTool("get_decision_timeline", { decision_id: sc.id });
          const data = res.serverResult || (res.result && JSON.parse(res.result.content[0].text));
          if (!data || !data.timeline) {
            container.innerHTML = '<p class="text-xs text-rose-400">Failed to load timeline.</p>';
            return;
          }
          container.innerHTML = data.timeline.map((ev) => `
            <div class="bg-slate-900 border border-slate-800 rounded-lg p-2.5 text-xs space-y-1">
              <div class="flex items-center justify-between">
                <span class="font-mono text-cyan-400 font-semibold">${esc(ev.event_type)}</span>
                <span class="text-slate-400 font-mono text-[10px]">${esc(ev.timestamp)}</span>
              </div>
              <div class="text-slate-200">${esc(ev.summary)}</div>
              <div class="text-[10px] text-slate-400 font-mono">Actor: ${esc(ev.actor || "System")} • Entity: ${esc(ev.entity_id || "")}</div>
            </div>
          `).join("");
        } catch (err) {
          container.innerHTML = `<p class="text-xs text-rose-400">Error: ${esc(err.message)}</p>`;
        }
      }

      async function loadReconstruction() {
        const sc = getScenario();
        const container = $("reconstructionContainer");
        if (!container) return;
        container.innerHTML = '<p class="text-xs text-slate-400">Reconstructing decision from provenance...</p>';
        try {
          const res = await callMcpTool("reconstruct_decision_from_provenance", { decision_id: sc.id });
          const data = res.serverResult || (res.result && JSON.parse(res.result.content[0].text));
          if (!data) return;
          const ok = data.mathematically_reproducible;
          container.innerHTML = `
            <div class="bg-slate-900 border ${ok ? "border-emerald-500/40" : "border-rose-500/40"} rounded-lg p-3 text-xs space-y-2">
              <div class="flex items-center justify-between">
                <span class="font-mono font-bold ${ok ? "text-emerald-400" : "text-rose-400"}">${esc(data.reconstruction_verdict)}</span>
                <span class="px-2 py-0.5 rounded text-[10px] font-mono ${ok ? "bg-emerald-500/20 text-emerald-300" : "bg-rose-500/20 text-rose-300"}">${ok ? "REPRODUCIBLE" : "DISCREPANCY"}</span>
              </div>
              <div class="grid grid-cols-2 gap-2 text-[11px] font-mono">
                <div>Stored Outcome: <span class="text-white">${esc(data.comparison.stored_outcome)}</span></div>
                <div>Reconstructed: <span class="text-white">${esc(data.comparison.reconstructed_outcome)}</span></div>
                <div>Observed Metric: <span class="text-amber-300">${data.comparison.stored_metric}</span></div>
                <div>Recomputed Risk: <span class="text-cyan-300">${data.comparison.reconstructed_composite_risk}</span></div>
              </div>
              <div class="text-[11px] text-slate-400 pt-1 border-t border-slate-800">
                Policy: ${esc(data.governing_policy.name)} (Threshold: ${data.governing_policy.threshold})
              </div>
            </div>
          `;
        } catch (err) {
          container.innerHTML = `<p class="text-xs text-rose-400">Error: ${esc(err.message)}</p>`;
        }
      }

      async function loadDecisionReplay() {
        const sc = getScenario();
        const container = $("replayContainer");
        if (!container) return;
        container.innerHTML = '<p class="text-xs text-slate-400">Running forensic decision replay...</p>';
        try {
          const res = await callMcpTool("replay_historical_decision", { decision_id: sc.id });
          const d = res.serverResult || (res.result && JSON.parse(res.result.content[0].text));
          if (!d) return;
          container.innerHTML = `
            <div class="bg-slate-900/90 border border-amber-500/30 rounded-xl p-3 text-xs space-y-3">
              <div class="flex items-center justify-between border-b border-slate-800 pb-2">
                <div>
                  <span class="text-[10px] font-mono uppercase text-amber-400">Historical Replay: ${esc(d.decision.id)}</span>
                  <div class="text-white font-bold text-sm">${esc(d.decision.title)}</div>
                </div>
                <span class="px-2 py-0.5 rounded font-mono text-[10px] bg-rose-500/20 text-rose-300 border border-rose-500/40">${esc(d.decision.outcome)}</span>
              </div>
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono">
                <div class="p-2 rounded bg-slate-950 border border-slate-800">
                  <div class="text-slate-400 text-[10px]">1. Executing Agent:</div>
                  <div class="text-violet-300 font-semibold">${esc(d.executing_agent.agent_id)}</div>
                  <div class="text-slate-400 text-[10px]">Model: ${esc(d.executing_agent.model)}</div>
                </div>
                <div class="p-2 rounded bg-slate-950 border border-slate-800">
                  <div class="text-slate-400 text-[10px]">2. Governing Policy:</div>
                  <div class="text-rose-300 font-semibold">${esc(d.applied_policy.id)} (${esc(d.applied_policy.version)})</div>
                  <div class="text-slate-400 text-[10px]">Threshold: ${d.applied_policy.threshold} • HITL: ${d.applied_policy.mandatory_hitl}</div>
                </div>
              </div>
              <div class="p-2 rounded bg-slate-950 border border-slate-800 text-[11px] space-y-1">
                <div class="text-slate-400 text-[10px] font-mono">3. Available Raw Evidence (${d.available_evidence.length}):</div>
                ${d.available_evidence.map(ev => `
                  <div class="flex justify-between items-center text-slate-300 font-mono text-[10px]">
                    <span>● ${esc(ev.id)} (${esc(ev.source_id || "DS")}): ${esc(ev.summary.slice(0, 36))}...</span>
                    <span class="text-cyan-300">Score: ${ev.metric_score}</span>
                  </div>
                `).join("")}
              </div>
              <div class="p-2 rounded bg-slate-950 border border-slate-800 text-[11px] flex justify-between items-center">
                <span class="text-slate-400 font-mono text-[10px]">4. Human Governance:</span>
                <span class="font-mono text-[10px] ${d.human_governance.human_approval_present ? "text-emerald-300" : "text-slate-400"}">
                  ${d.human_governance.human_approval_present ? `Approved by ${esc(d.human_governance.approval_details.reviewer || "Reviewer")}` : "No Human Override"}
                </span>
              </div>
              <div class="p-2.5 rounded bg-amber-500/10 border border-amber-500/20 text-[11px] space-y-1">
                <div class="text-amber-400 font-bold font-mono text-[10px]">5. Counterfactual Sensitivity:</div>
                <div class="text-slate-300 text-[11px]">${esc(d.counterfactual_replay.explanation)}</div>
                <div class="font-mono text-[10px] text-slate-400">Verdict: <span class="text-amber-300">${esc(d.counterfactual_replay.counterfactual_verdict)}</span></div>
              </div>
            </div>
          `;
        } catch (err) {
          container.innerHTML = `<p class="text-xs text-rose-400">Error: ${esc(err.message)}</p>`;
        }
      }

      $("refreshTimelineBtn")?.addEventListener("click", loadTimeline);
      $("runReconstructBtn")?.addEventListener("click", loadReconstruction);
      $("runReplayBtn")?.addEventListener("click", loadDecisionReplay);

      // Re-evaluate Counterfactual diff button
      $("recomputeCfBtn")?.addEventListener("click", async () => {
        const sc = getScenario();
        const thresh = parseFloat($("cfSimThresh")?.textContent || "0.85");
        showToast("Re-evaluating counterfactual diff scenario...", "violet");
        try {
          const res = await callMcpTool("compare_counterfactual_decision", {
            decision_id: sc.id,
            simulated_threshold: thresh,
            revoked_source_ids_json: sourceRevoked ? '["DS-EXPERIAN-RT"]' : '[]',
          });
          const d = res.serverResult || (res.result && JSON.parse(res.result.content[0].text));
          if (d && d.side_by_side) {
            $("cfOrigThresh").textContent = d.side_by_side.original.policy_threshold;
            $("cfOrigScore").textContent = d.side_by_side.original.composite_score.toFixed(4);
            $("cfSimThresh").textContent = d.side_by_side.counterfactual.simulated_threshold;
            $("cfSimScore").textContent = d.side_by_side.counterfactual.composite_score.toFixed(4);
            $("cfSimCoverage").textContent = `${d.side_by_side.counterfactual.evidentiary_coverage_pct}%`;
            $("cfExplanationText").textContent = d.executive_explanation;
            showToast("Counterfactual scenario recomputed successfully", "emerald");
          }
        } catch (e) {
          showToast(`Error: ${e.message}`, "rose");
        }
      });

      // Human override form submit
      $("hitlOverrideForm")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const sc = getScenario();
        const reviewer = $("hitlReviewerInput").value.trim();
        const outcome = $("hitlOutcomeSelect").value;
        const justification = $("hitlJustificationInput").value.trim();

        showToast("Signing & recording human override...", "amber");
        try {
          const res = await callMcpTool("record_human_override", {
            decision_id: sc.id,
            reviewer: reviewer,
            override_outcome: outcome,
            justification: justification,
          });
          const d = res.serverResult || (res.result && JSON.parse(res.result.content[0].text));
          if (d && d.status === "SUCCESS") {
            showToast(`Override recorded by ${reviewer}: ${outcome}`, "emerald");
            renderAuditLog();
            if (activeInspectorTab === "timeline") loadTimeline();
          } else {
            showToast(`Override error: ${d?.error || "Unknown"}`, "rose");
          }
        } catch (err) {
          showToast(`Override failed: ${err.message}`, "rose");
        }
      });

      // Continuous scanner button
      $("scanAlertsBtn")?.addEventListener("click", async () => {
        showToast("Scanning decisions for evidence/policy invalidations...", "amber");
        const cont = $("alertsContainer");
        const badge = $("alertsCountBadge");
        cont.innerHTML = '<p class="text-xs text-slate-400">Scanning graph decisions...</p>';
        try {
          const res = await callMcpTool("scan_invalidated_decisions_alert", {});
          const d = res.serverResult || (res.result && JSON.parse(res.result.content[0].text));
          if (d && d.status === "SUCCESS") {
            badge.textContent = `${d.total_alerts} Alerts Active`;
            badge.className = `px-2 py-0.5 rounded-full text-[11px] font-mono border ${d.total_alerts > 0 ? "bg-rose-500/20 text-rose-300 border-rose-500/40" : "bg-emerald-500/20 text-emerald-400 border-emerald-500/40"}`;
            if (!d.alerts.length) {
              cont.innerHTML = '<div class="text-xs text-emerald-300 p-3 bg-emerald-950/40 rounded-lg border border-emerald-500/30">✓ All decisions hold. No upstream revocations, evidence staleness, or policy invalidations detected.</div>';
            } else {
              cont.innerHTML = d.alerts.map(a => `
                <div class="bg-slate-950 p-2.5 rounded-lg border border-rose-500/30 text-xs space-y-1">
                  <div class="flex items-center justify-between">
                    <span class="font-mono text-rose-400 font-semibold">${esc(a.anomaly_type)}</span>
                    <span class="text-[10px] font-mono text-slate-400">${esc(a.decision_id)}</span>
                  </div>
                  <div class="text-slate-300">${esc(a.reason)}</div>
                  <div class="text-[10px] text-amber-300 font-mono">Remediation: ${esc(a.remediation)}</div>
                </div>
              `).join("");
            }
          }
        } catch (err) {
          cont.innerHTML = `<p class="text-xs text-rose-400">Scanner error: ${esc(err.message)}</p>`;
        }
      });

      renderIntegrityExtras();
      renderDecisionSummary();
      // Auto-trace on first load
      setTimeout(() => { if (!excavationTimer) runExcavationAnimation(); }, 900);
    });
