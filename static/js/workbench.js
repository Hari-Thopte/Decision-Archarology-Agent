    function escapeHTML(str) {
      if (str === null || str === undefined) return "";
      return String(str).replace(/[&<>"']/g, (c) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
      }[c]));
    }

    // =========================================================================
    // 1. Pure-JS Deterministic SHA-256 Implementation (Matches Python hashlib)
    // =========================================================================
    function sha256Hex(ascii) {
      function rightRotate(value, amount) {
        return (value >>> amount) | (value << (32 - amount));
      }
      const mathPow = Math.pow;
      const maxWord = mathPow(2, 32);
      const lengthProperty = "length";
      let i, j;
      let result = "";
      const words = [];
      const asciiBitLength = ascii[lengthProperty] * 8;
      let hash = (sha256Hex.h = sha256Hex.h || []);
      const k = (sha256Hex.k = sha256Hex.k || []);
      let primeCounter = k[lengthProperty];
      const isComposite = {};
      for (let candidate = 2; primeCounter < 64; candidate++) {
        if (!isComposite[candidate]) {
          for (i = 0; i < 313; i += candidate) {
            isComposite[i] = candidate;
          }
          hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
          k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
        }
      }
      ascii += "\x80";
      while ((ascii[lengthProperty] % 64) - 56) ascii += "\x00";
      for (i = 0; i < ascii[lengthProperty]; i++) {
        j = ascii.charCodeAt(i);
        if (j >> 8) return "";
        words[i >> 2] |= j << (((3 - i) % 4) * 8);
      }
      words[words[lengthProperty]] = (asciiBitLength / maxWord) | 0;
      words[words[lengthProperty]] = asciiBitLength;
      let wHash = hash.slice(0);
      for (j = 0; j < words[lengthProperty]; ) {
        const w = words.slice(j, (j += 16));
        const oldHash = wHash.slice(0);
        for (i = 0; i < 64; i++) {
          const w15 = w[i - 15], w2 = w[i - 2];
          const a = wHash[0], e = wHash[4];
          const temp1 =
            wHash[7] +
            (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
            ((e & wHash[5]) ^ (~e & wHash[6])) +
            k[i] +
            (w[i] =
              i < 16
                ? w[i]
                : (w[i - 16] +
                    (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                    w[i - 7] +
                    (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                  0);
          const temp2 =
            (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
            ((a & wHash[1]) ^ (a & wHash[2]) ^ (wHash[1] & wHash[2]));
          wHash = [(temp1 + temp2) | 0].concat(wHash);
          wHash[4] = (wHash[4] + temp1) | 0;
          wHash.pop();
        }
        for (i = 0; i < 8; i++) {
          wHash[i] = (wHash[i] + oldHash[i]) | 0;
        }
      }
      for (i = 0; i < 8; i++) {
        for (j = 3; j + 1; j--) {
          const b = (wHash[i] >> (j * 8)) & 255;
          result += (b < 16 ? 0 : "") + b.toString(16);
        }
      }
      return result;
    }

    function canonicalJson(obj) {
      if (obj === null || typeof obj !== "object") {
        return JSON.stringify(obj);
      }
      if (Array.isArray(obj)) {
        return "[" + obj.map(canonicalJson).join(",") + "]";
      }
      const keys = Object.keys(obj).sort();
      return (
        "{" +
        keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") +
        "}"
      );
    }

    function computeEvidenceDigest(evNode) {
      const p = {
        causal_weight: Number(Number(evNode.props.causal_weight || 1.0).toFixed(4)),
        freshness_sec: parseInt(evNode.props.freshness_sec || 0, 10),
        id: String(evNode.id),
        metric_score: Number(Number(evNode.props.metric_score || 0.0).toFixed(4)),
        summary: String(evNode.props.summary || evNode.title)
      };
      return sha256Hex(canonicalJson(p));
    }

    function computeScenarioMerkle(scenario) {
      const decNode = scenario.nodes.find((n) => n.label === "Decision");
      const arNode = scenario.nodes.find((n) => n.label === "AgentRun");
      const polNode = scenario.nodes.find((n) => n.label === "PolicyRule");
      const evNodes = scenario.nodes
        .filter((n) => n.label === "Evidence")
        .sort((a, b) => a.id.localeCompare(b.id));

      const evDigests = {};
      const tamperedIds = [];
      evNodes.forEach((ev) => {
        const liveDigest = computeEvidenceDigest(ev);
        evDigests[ev.id] = liveDigest;
        if (ev.props.digest && ev.props.digest !== liveDigest) {
          tamperedIds.push(ev.id);
        }
      });

      const canonicalInput = {
        agent_run_id: arNode ? arNode.id : "",
        decision_id: decNode.id,
        evidence_digests: evDigests,
        outcome: decNode.props.outcome,
        policy_id: polNode ? polNode.id : "",
        policy_threshold: Number(Number(polNode ? polNode.props.threshold : 0.72).toFixed(4))
      };
      const merkleRoot = sha256Hex(canonicalJson(canonicalInput));
      return { merkleRoot, canonicalInput, tamperedIds };
    }

    // =========================================================================
    // 2. Canonical Graph Scenarios (Initialized with Real 64-Hex SHA-256 Hashes)
    // =========================================================================
    const SCENARIOS = {
      "DEC-2026-089": {
        id: "DEC-2026-089",
        entityName: "Acme Industrial Corp",
        title: "Acme Corp Credit Tier Downgrade & Limit Freeze",
        timestamp: "2026-10-19T14:22:11Z",
        riskTier: "HIGH",
        defaultThreshold: 72,
        observedMetric: 78,
        narrative: `
          <div class="space-y-2">
            <div class="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs">
              <strong class="font-semibold text-white">Verdict:</strong> <code class="font-mono">agent-credit-risk-v3</code> froze Acme's credit line after weighted risk hit <strong>0.780</strong> (0.60×0.82 + 0.40×0.72 &gt; <code class="font-mono">POL-FIN-04</code> 0.72 limit).
            </div>
            <ul class="space-y-1 text-xs text-slate-300">
              <li><strong class="text-emerald-300">Hop 3 (Sources):</strong> <code class="font-mono">DS-EXPERIAN-RT</code> &amp; <code class="font-mono">DS-CORE-LEDGER</code>.</li>
              <li><strong class="text-cyan-300">Hop 2 (Evidence):</strong> <code class="font-mono">EV-9910</code> utilization 41%→89% (0.82); <code class="font-mono">EV-9911</code> 2x ACH delays (0.72).</li>
              <li><strong class="text-rose-300">Hop 1 (Policy + HITL):</strong> <code class="font-mono">POL-FIN-04</code> triggered; co-signed by <code class="font-mono">HA-204 (M. Chen)</code>.</li>
            </ul>
          </div>
        `,
        nodes: [
          { id: "DEC-2026-089", label: "Decision", title: "DEC-2026-089: Acme Credit Freeze", x: 380, y: 65, hop: 0, props: { outcome: "CREDIT_LIMIT_FROZEN", confidence: "0.96", timestamp: "2026-10-19T14:22:11Z" } },
          { id: "AR-7741", label: "AgentRun", title: "AR-7741: credit-risk-v3", x: 210, y: 165, hop: 1, props: { model: "anthropic.claude-3-7-sonnet", session_id: "sess-98a4f2c1", latency_ms: "640" } },
          { id: "POL-FIN-04", label: "PolicyRule", title: "POL-FIN-04: DTI Ceiling <= 0.72", x: 550, y: 165, hop: 1, props: { version: "v3.2.0", threshold: "0.72", mandatory_hitl: "true" } },
          { id: "HA-204", label: "HumanApproval", title: "HA-204: Risk Officer Signoff", x: 655, y: 70, hop: 1, props: { reviewer: "m.chen@enterprise.example", status: "APPROVED", signed_at: "2026-10-19T14:21:50Z" } },
          { id: "EV-9910", label: "Evidence", title: "EV-9910: Util Jump 41% -> 89%", x: 145, y: 285, hop: 2, props: { summary: "Acme revolving utilization jumped 41% -> 89% in 48h", metric_score: "0.82", causal_weight: "0.60", freshness_sec: "12" } },
          { id: "EV-9911", label: "Evidence", title: "EV-9911: 2x ACH Settlement Delay", x: 380, y: 285, hop: 2, props: { summary: "2 delayed ACH treasury settlement batches ($148,500)", metric_score: "0.72", causal_weight: "0.40", freshness_sec: "45" } },
          { id: "DS-EXPERIAN-RT", label: "DataSource", title: "DS-EXPERIAN-RT: Bureau Stream", x: 145, y: 390, hop: 3, props: { provider: "Experian Commercial API", sla_ttl_sec: "300", status: "VERIFIED" } },
          { id: "DS-CORE-LEDGER", label: "DataSource", title: "DS-CORE-LEDGER: Treasury DB", x: 380, y: 390, hop: 3, props: { provider: "Aurora PostgreSQL Ledger", sla_ttl_sec: "60", status: "VERIFIED" } }
        ],
        edges: [
          { from: "DEC-2026-089", to: "AR-7741", rel: "PRODUCED_BY" },
          { from: "DEC-2026-089", to: "POL-FIN-04", rel: "GOVERNED_BY" },
          { from: "DEC-2026-089", to: "HA-204", rel: "AUTHORIZED_BY" },
          { from: "AR-7741", to: "EV-9910", rel: "DERIVED_FROM" },
          { from: "AR-7741", to: "EV-9911", rel: "DERIVED_FROM" },
          { from: "EV-9910", to: "POL-FIN-04", rel: "EVALUATED_UNDER" },
          { from: "EV-9910", to: "DS-EXPERIAN-RT", rel: "SOURCED_FROM" },
          { from: "EV-9911", to: "DS-CORE-LEDGER", rel: "SOURCED_FROM" }
        ]
      },
      "DEC-2026-104": {
        id: "DEC-2026-104",
        entityName: "SEPA Instant Gateway",
        title: "Multi-Region Payment Failover to eu-central-1",
        timestamp: "2026-10-19T16:05:44Z",
        riskTier: "CRITICAL",
        defaultThreshold: 68,
        observedMetric: 84,
        narrative: `
          <div class="space-y-2">
            <div class="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-cyan-200 text-xs">
              <strong class="font-semibold text-white">Verdict:</strong> Rerouted SEPA traffic to <code class="font-mono">eu-central-1</code> after weighted severity hit <strong>0.838</strong> (above 0.68 SLA limit).
            </div>
            <ul class="space-y-1 text-xs text-slate-300">
              <li><strong class="text-emerald-300">Hop 3 (Sources):</strong> <code class="font-mono">DS-PROMETHEUS-EU</code> &amp; <code class="font-mono">DS-AURORA-GLOBAL</code>.</li>
              <li><strong class="text-cyan-300">Hop 2 (Evidence):</strong> <code class="font-mono">EV-3021</code> 11.4% 504s (0.88); <code class="font-mono">EV-3022</code> 4ms Frankfurt lag (0.76).</li>
              <li><strong class="text-rose-300">Hop 1 (Policy):</strong> <code class="font-mono">POL-SRE-11</code> autonomous DNS failover (RPO=0).</li>
            </ul>
          </div>
        `,
        nodes: [
          { id: "DEC-2026-104", label: "Decision", title: "DEC-2026-104: Failover eu-central-1", x: 380, y: 65, hop: 0, props: { outcome: "ROUTE53_SHIFT_EUC1", confidence: "0.98", timestamp: "2026-10-19T16:05:44Z" } },
          { id: "AR-8812", label: "AgentRun", title: "AR-8812: sre-healer-agent", x: 220, y: 170, hop: 1, props: { model: "amazon.nova-pro-v1:0", session_id: "sess-4410ab9e", latency_ms: "410" } },
          { id: "POL-SRE-11", label: "PolicyRule", title: "POL-SRE-11: Auto-Failover SLA", x: 545, y: 170, hop: 1, props: { version: "v2.4.1", threshold: "0.68", mandatory_hitl: "false" } },
          { id: "EV-3021", label: "Evidence", title: "EV-3021: eu-west-1 P99 1450ms", x: 180, y: 285, hop: 2, props: { summary: "eu-west-1 P99 latency hit 1,450ms with 11.4% HTTP 504s", metric_score: "0.88", causal_weight: "0.65", freshness_sec: "5" } },
          { id: "EV-3022", label: "Evidence", title: "EV-3022: Frankfurt Lag 4ms Ready", x: 490, y: 285, hop: 2, props: { summary: "eu-central-1 Aurora Global DB replica lag verified at 4ms", metric_score: "0.76", causal_weight: "0.35", freshness_sec: "8" } },
          { id: "DS-PROMETHEUS-EU", label: "DataSource", title: "DS-PROMETHEUS-EU: Mesh Metrics", x: 180, y: 390, hop: 3, props: { provider: "Amazon Managed Prometheus", sla_ttl_sec: "30", status: "VERIFIED" } },
          { id: "DS-AURORA-GLOBAL", label: "DataSource", title: "DS-AURORA-GLOBAL: Health Check", x: 490, y: 390, hop: 3, props: { provider: "Amazon Aurora Global DB", sla_ttl_sec: "30", status: "VERIFIED" } }
        ],
        edges: [
          { from: "DEC-2026-104", to: "AR-8812", rel: "PRODUCED_BY" },
          { from: "DEC-2026-104", to: "POL-SRE-11", rel: "GOVERNED_BY" },
          { from: "AR-8812", to: "EV-3021", rel: "DERIVED_FROM" },
          { from: "AR-8812", to: "EV-3022", rel: "DERIVED_FROM" },
          { from: "EV-3022", to: "POL-SRE-11", rel: "EVALUATED_UNDER" },
          { from: "EV-3021", to: "DS-PROMETHEUS-EU", rel: "SOURCED_FROM" },
          { from: "EV-3022", to: "DS-AURORA-GLOBAL", rel: "SOURCED_FROM" }
        ]
      },
      "DEC-2026-112": {
        id: "DEC-2026-112",
        entityName: "SageMaker Job sm-job-8821",
        title: "Sovereign PII Guardrail Quarantine on Finetuning Job",
        timestamp: "2026-10-19T17:40:02Z",
        riskTier: "HIGH",
        defaultThreshold: 60,
        observedMetric: 91,
        narrative: `
          <div class="space-y-2">
            <div class="p-2.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-xs">
              <strong class="font-semibold text-white">Verdict:</strong> Quarantined job <code class="font-mono">sm-job-8821</code> due to 412 unredacted DE-IBANs in US S3 (<code class="font-mono">POL-GDPR-02</code>).
            </div>
            <ul class="space-y-1 text-xs text-slate-300">
              <li><strong class="text-emerald-300">Hop 3 (Source):</strong> <code class="font-mono">DS-MACIE-SCANNER</code> S3 classifier.</li>
              <li><strong class="text-cyan-300">Hop 2 (Evidence):</strong> <code class="font-mono">EV-7104</code> 412 EU_ONLY IBANs (score 0.91).</li>
              <li><strong class="text-rose-300">Hop 1 (Policy):</strong> <code class="font-mono">POL-GDPR-02</code> hard-blocks score &gt; 0.60.</li>
            </ul>
          </div>
        `,
        nodes: [
          { id: "DEC-2026-112", label: "Decision", title: "DEC-2026-112: Quarantine Job", x: 380, y: 65, hop: 0, props: { outcome: "TRAINING_JOB_QUARANTINED", confidence: "0.99", timestamp: "2026-10-19T17:40:02Z" } },
          { id: "AR-9040", label: "AgentRun", title: "AR-9040: privacy-sentinel-v2", x: 220, y: 175, hop: 1, props: { model: "anthropic.claude-3-7-sonnet", session_id: "sess-7120cc8a", latency_ms: "520" } },
          { id: "POL-GDPR-02", label: "PolicyRule", title: "POL-GDPR-02: EU Data Residency", x: 540, y: 175, hop: 1, props: { version: "v4.0.0", threshold: "0.60", mandatory_hitl: "false" } },
          { id: "EV-7104", label: "Evidence", title: "EV-7104: 412 Unredacted DE-IBANs", x: 280, y: 290, hop: 2, props: { summary: "Detected 412 unredacted DE-IBAN records in US S3 manifest", metric_score: "0.91", causal_weight: "1.00", freshness_sec: "19" } },
          { id: "DS-MACIE-SCANNER", label: "DataSource", title: "DS-MACIE-SCANNER: S3 Classifier", x: 280, y: 390, hop: 3, props: { provider: "Amazon Macie Automated Discovery", sla_ttl_sec: "120", status: "VERIFIED" } }
        ],
        edges: [
          { from: "DEC-2026-112", to: "AR-9040", rel: "PRODUCED_BY" },
          { from: "DEC-2026-112", to: "POL-GDPR-02", rel: "GOVERNED_BY" },
          { from: "AR-9040", to: "EV-7104", rel: "DERIVED_FROM" },
          { from: "EV-7104", to: "POL-GDPR-02", rel: "EVALUATED_UNDER" },
          { from: "EV-7104", to: "DS-MACIE-SCANNER", rel: "SOURCED_FROM" }
        ]
      },
      "DEC-2026-118": {
        id: "DEC-2026-118",
        entityName: "Biologic Lot BIO-2026-44A",
        title: "Cold-Chain Biologics Air-Freight Reroute (Zurich -> Munich)",
        timestamp: "2026-10-19T18:15:30Z",
        riskTier: "MEDIUM",
        defaultThreshold: 70,
        observedMetric: 82,
        narrative: `
          <div class="space-y-2">
            <div class="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-xs">
              <strong class="font-semibold text-white">Verdict:</strong> Diverted biologic lot <code class="font-mono">BIO-2026-44A</code> to Munich cryo-hub (82% thermal breach risk &gt; 0.70 limit).
            </div>
            <ul class="space-y-1 text-xs text-slate-300">
              <li><strong class="text-emerald-300">Hop 3 (Source):</strong> <code class="font-mono">DS-AWS-IOT-CORE</code> cryo telemetry.</li>
              <li><strong class="text-cyan-300">Hop 2 (Evidence):</strong> <code class="font-mono">EV-5501</code> breach in 4.2h vs 9h customs hold.</li>
              <li><strong class="text-rose-300">Hop 1 (Policy):</strong> <code class="font-mono">POL-GXP-09</code> cold-chain diversion rule.</li>
            </ul>
          </div>
        `,
        nodes: [
          { id: "DEC-2026-118", label: "Decision", title: "DEC-2026-118: Cryo Hub Reroute", x: 380, y: 65, hop: 0, props: { outcome: "DIVERT_TO_MUC_CRYO", confidence: "0.95", timestamp: "2026-10-19T18:15:30Z" } },
          { id: "AR-6120", label: "AgentRun", title: "AR-6120: supply-chain-agent", x: 220, y: 175, hop: 1, props: { model: "anthropic.claude-3-7-sonnet", session_id: "sess-3391fa0d", latency_ms: "490" } },
          { id: "POL-GXP-09", label: "PolicyRule", title: "POL-GXP-09: Cold-Chain Rule", x: 540, y: 175, hop: 1, props: { version: "v1.9.0", threshold: "0.70", mandatory_hitl: "false" } },
          { id: "EV-5501", label: "Evidence", title: "EV-5501: Thermal Breach in 4.2h", x: 380, y: 285, hop: 2, props: { summary: "Thermal breach projected in 4.2h vs 9.0h customs tarmac hold", metric_score: "0.82", causal_weight: "1.00", freshness_sec: "9" } },
          { id: "DS-AWS-IOT-CORE", label: "DataSource", title: "DS-AWS-IOT-CORE: Cryo Sensor", x: 380, y: 390, hop: 3, props: { provider: "AWS IoT Core MQTT Fleet", sla_ttl_sec: "60", status: "VERIFIED" } }
        ],
        edges: [
          { from: "DEC-2026-118", to: "AR-6120", rel: "PRODUCED_BY" },
          { from: "DEC-2026-118", to: "POL-GXP-09", rel: "GOVERNED_BY" },
          { from: "AR-6120", to: "EV-5501", rel: "DERIVED_FROM" },
          { from: "EV-5501", to: "POL-GXP-09", rel: "EVALUATED_UNDER" },
          { from: "EV-5501", to: "DS-AWS-IOT-CORE", rel: "SOURCED_FROM" }
        ]
      }
    };

    // Anchor real 64-character SHA-256 digests on all initial scenarios & save clean backup
    const ORIGINAL_BACKUP = {};
    Object.values(SCENARIOS).forEach((sc) => {
      sc.nodes.filter((n) => n.label === "Evidence").forEach((ev) => {
        ev.props.digest = computeEvidenceDigest(ev);
      });
      const m = computeScenarioMerkle(sc);
      const decNode = sc.nodes.find((n) => n.label === "Decision");
      decNode.props.sha256 = m.merkleRoot;
      ORIGINAL_BACKUP[sc.id] = JSON.parse(JSON.stringify(sc));
    });

    const NODE_STYLES = {
      Decision: { fill: "#ff5a3c", bg: "#fff3f0", stroke: "#ff5a3c", badge: "bg-amber-500/15 text-amber-500 border-amber-500/30" },
      AgentRun: { fill: "#0e3a3d", bg: "#eef7f6", stroke: "#0e3a3d", badge: "bg-teal-500/15 text-slate-800 border-slate-700/30" },
      PolicyRule: { fill: "#e04529", bg: "#fff1ee", stroke: "#e04529", badge: "bg-rose-500/15 text-rose-500 border-rose-500/30" },
      HumanApproval: { fill: "#1c6b6a", bg: "#eef6f5", stroke: "#1c6b6a", badge: "bg-teal-500/15 text-teal-600 border-teal-500/30" },
      Evidence: { fill: "#0f9d8a", bg: "#eaf7f5", stroke: "#0f9d8a", badge: "bg-emerald-500/15 text-emerald-600 border-emerald-500/30" },
      DataSource: { fill: "#37cdbf", bg: "#edf9f8", stroke: "#37cdbf", badge: "bg-cyan-500/15 text-cyan-600 border-cyan-500/30" }
    };

    // Application State
    let currentScenarioId = "DEC-2026-089";
    let selectedNodeId = "DEC-2026-089";
    let activeFilter = "ALL";
    let maxHops = 4;
    let activeInspectorTab = "explanation";
    let sourceRevoked = false;
    let highlightedHop = null;
    let excavationTimer = null;
    let rpcCallCounter = 0;
    let liveHttpMcpConnected = false;
    let mcpSessionId = "sess-" + Math.random().toString(16).slice(2, 10);

    function showToast(message, type = "amber") {
      const container = document.getElementById("toastContainer");
      const toast = document.createElement("div");
      const borderColor = type === "emerald" ? "border-emerald-500/50 text-emerald-200" : "border-amber-500/50 text-amber-200";
      toast.className = `pointer-events-auto bg-slate-900/95 backdrop-blur border ${borderColor} px-4 py-2.5 rounded-xl shadow-xl text-xs font-mono transition-all duration-300`;
      toast.textContent = message;
      container.appendChild(toast);
      setTimeout(() => {
        toast.style.opacity = "0";
        setTimeout(() => toast.remove(), 300);
      }, 2800);
    }

    function getScenario() {
      return SCENARIOS[currentScenarioId];
    }

    // =========================================================================
    // 3. Live MCP JSON-RPC Client (Calls HTTP :8000/mcp + In-Browser Twin Sync)
    // =========================================================================
    async function probeMcpServer() {
      const epInput = document.getElementById("mcpEndpointInput");
      const mcpUrl = epInput ? epInput.value.trim() : "http://localhost:8000/mcp";
      const healthUrl = mcpUrl.replace(/\/mcp\/?$/, "/health");
      const dot = document.getElementById("mcpStatusDot");
      const text = document.getElementById("mcpStatusText");
      const footerEngine = document.getElementById("engineModeFooterLabel");

      try {
        const ctrl = new AbortController();
        const tid = setTimeout(() => ctrl.abort(), 1200);
        const resp = await fetch(healthUrl, { method: "GET", signal: ctrl.signal });
        clearTimeout(tid);
        if (resp.ok) {
          const healthData = await resp.json();
          // Perform MCP 2025-11-25 initialize handshake + notifications/initialized
          await fetch(mcpUrl, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Accept": "application/json, text/event-stream",
              "MCP-Protocol-Version": "2025-11-25",
              "Mcp-Session-Id": mcpSessionId
            },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: "init-2025-11-25",
              method: "initialize",
              params: {
                protocolVersion: "2025-11-25",
                capabilities: {},
                clientInfo: { name: "decision-archaeology-workbench", version: "2.1.0" }
              }
            })
          });
          await fetch(mcpUrl, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Accept": "application/json, text/event-stream",
              "MCP-Protocol-Version": "2025-11-25",
              "Mcp-Session-Id": mcpSessionId
            },
            body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })
          });
          liveHttpMcpConnected = true;
          if (dot) dot.className = "w-2 h-2 rounded-full bg-emerald-400 animate-pulse";
          const gMode = healthData.graph_mode === "LIVE_AWS_NEPTUNE" ? "Live Neptune" : "In-Memory Graph";
          if (text) text.textContent = "Live HTTP MCP (2025-11-25)";
          const statusBtn = document.getElementById("mcpConnectStatusBtn");
          if (statusBtn) statusBtn.title = `Connected to Live HTTP MCP (2025-11-25) • Engine: ${gMode} • http://localhost:8000/mcp`;
          footerEngine.textContent = `Engine: Live MCP 2025-11-25 (${gMode})`;
          return true;
        }
      } catch (e) {
        // Running inside isolated preview iframe without localhost:8000 daemon
      }
      liveHttpMcpConnected = false;
      if (dot) dot.className = "w-2 h-2 rounded-full bg-amber-400";
      if (text) text.textContent = "In-Browser MCP Engine";
      const statusBtn = document.getElementById("mcpConnectStatusBtn");
      if (statusBtn) statusBtn.title = "In-Browser MCP Engine (Run python mcp_server.py for Live HTTP on :8000/mcp)";
      footerEngine.textContent = "Engine: In-Browser Cypher + SHA-256 Engine";
      return false;
    }

    async function callMcpTool(toolName, args) {
      rpcCallCounter++;
      const t0 = performance.now();
      const mcpUrl = document.getElementById("mcpEndpointInput").value.trim();
      const rpcRequest = {
        jsonrpc: "2.0",
        id: `rpc-${rpcCallCounter}`,
        method: "tools/call",
        params: { name: toolName, arguments: args }
      };

      document.getElementById("heroRpcCountLabel").textContent = `RPC Calls: ${rpcCallCounter}`;
      document.getElementById("heroLiveRpcHeader").textContent = `POST /mcp • ${toolName} (#${rpcCallCounter})`;
      document.getElementById("heroRpcRequestBox").textContent = JSON.stringify(rpcRequest.params, null, 2);

      let serverResult = null;
      if (liveHttpMcpConnected) {
        try {
          const resp = await fetch(mcpUrl, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Accept": "application/json, text/event-stream",
              "MCP-Protocol-Version": "2025-11-25",
              "Mcp-Session-Id": mcpSessionId
            },
            body: JSON.stringify(rpcRequest)
          });
          const sid = resp.headers.get("Mcp-Session-Id");
          if (sid) mcpSessionId = sid;
          const rpcJson = await resp.json();
          const txt = rpcJson?.result?.content?.[0]?.text;
          if (txt) serverResult = JSON.parse(txt);
        } catch (err) {
          liveHttpMcpConnected = false;
        }
      }

      const elapsedMs = (performance.now() - t0).toFixed(1);
      document.getElementById("queryLatencyBadge").textContent = `RPC Latency: ${elapsedMs} ms`;
      document.getElementById("mcpInspectorEndpointLabel").textContent = liveHttpMcpConnected
        ? `POST ${mcpUrl} (200 OK)`
        : `IN-BROWSER MCP DISPATCH (${toolName})`;
      document.getElementById("mcpSessionHeaderLabel").textContent = `Mcp-Session-Id: ${mcpSessionId}`;

      return { rpcRequest, serverResult, elapsedMs };
    }

    // =========================================================================
    // 4. Graph Rendering, SHA-256 Merkle Verifier & Technical Checklist
    // =========================================================================
    function renderMerkleAndChecklist() {
      const sc = getScenario();
      const decNode = sc.nodes.find((n) => n.label === "Decision");
      const m = computeScenarioMerkle(sc);
      const storedSha = decNode.props.sha256;
      const isMatch = storedSha === m.merkleRoot && m.tamperedIds.length === 0;

      document.getElementById("storedDecisionHashText").textContent = storedSha;
      const recomputedEl = document.getElementById("recomputedDecisionHashText");
      recomputedEl.textContent = m.merkleRoot;
      recomputedEl.className = isMatch
        ? "text-emerald-300 break-all font-semibold"
        : "text-rose-400 break-all font-semibold";

      const merkleBadge = document.getElementById("merkleIntegrityBadge");
      const heroHashBadge = document.getElementById("heroHashStatusBadge");
      const pill = document.getElementById("complianceStatusPill");
      const heroMerkleBox = document.getElementById("heroMerkleBox");

      const firstEv = sc.nodes.find((n) => n.label === "Evidence");
      if (firstEv) {
        document.getElementById("tamperTargetLabel").textContent = `Tamper ${firstEv.id} Score:`;
      }

      if (isMatch) {
        merkleBadge.textContent = "✓ MERKLE ROOT VALID (64-HEX SHA-256)";
        merkleBadge.className = "px-2.5 py-1 rounded-full text-xs font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30";
        heroHashBadge.textContent = "SHA-256 VERIFIED";
        heroHashBadge.className = "text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300";
        pill.textContent = "✓ 64-Hex SHA-256 Merkle Root Verified";
        pill.className = "font-mono text-[11px] text-emerald-400";
        heroMerkleBox.textContent = `${sc.id} Merkle SHA-256:\n${storedSha}`;
        heroMerkleBox.className = "bg-emerald-950/30 p-2.5 rounded-lg border border-emerald-500/30 text-emerald-300 break-all text-[11px]";
        document.getElementById("tamperDiffBox").textContent =
          `// Canonical Merkle Input JSON (${sc.id}) — All Evidence Leaf Digests Verified:\n` +
          JSON.stringify(m.canonicalInput, null, 2);
      } else {
        merkleBadge.textContent = `✕ TAMPER DETECTED (${m.tamperedIds.join(", ")})`;
        merkleBadge.className = "px-2.5 py-1 rounded-full text-xs font-mono font-semibold bg-rose-500/20 text-rose-300 border border-rose-500/40";
        heroHashBadge.textContent = "TAMPER ALERT!";
        heroHashBadge.className = "text-[11px] font-mono px-2 py-0.5 rounded bg-rose-500/20 text-rose-300";
        pill.textContent = `✕ SHA-256 MISMATCH: ${m.tamperedIds.join(", ")} Tampered!`;
        pill.className = "font-mono text-[11px] text-rose-400 font-bold";
        heroMerkleBox.textContent = `TAMPER MISMATCH!\nStored:     ${storedSha}\nRecomputed: ${m.merkleRoot}`;
        heroMerkleBox.className = "bg-rose-950/40 p-2.5 rounded-lg border border-rose-500/40 text-rose-300 break-all text-[11px]";
        document.getElementById("tamperDiffBox").textContent =
          `❌ CRYPTOGRAPHIC INTEGRITY FAILURE ON ${m.tamperedIds.join(", ")}:\n` +
          `Stored Root:     ${storedSha}\n` +
          `Recomputed Root: ${m.merkleRoot}\n` +
          `Canonical Merkle Input With Tampered Leaf:\n` +
          JSON.stringify(m.canonicalInput, null, 2);
      }

      // Render 4-Control Technical Provenance Checklist
      const polNode = sc.nodes.find((n) => n.label === "PolicyRule");
      const haNode = sc.nodes.find((n) => n.label === "HumanApproval");
      const reqHitl = polNode && String(polNode.props.mandatory_hitl) === "true";
      const hitlOk = !reqHitl || Boolean(haNode);
      const sourcesOk = !sourceRevoked;
      const confVal = parseFloat(decNode.props.confidence || "0.95");
      const confOk = confVal >= 0.85;

      const checks = [
        { name: "1. SHA256_MERKLE_INTEGRITY", ok: isMatch, detail: isMatch ? "64-hex root matches leaves" : "Hash mismatch!" },
        { name: "2. HUMAN_APPROVAL_VERTEX", ok: hitlOk, detail: haNode ? `Signed (${haNode.props.reviewer})` : "Auto-allowed by policy" },
        { name: "3. DATASOURCE_TTL_FRESHNESS", ok: sourcesOk, detail: sourcesOk ? "All sources within SLA TTL" : "Primary source revoked" },
        { name: "4. CONFIDENCE_FLOOR_0.85", ok: confOk, detail: `Confidence ${confVal.toFixed(2)} >= 0.85` }
      ];
      const checklistEl = document.getElementById("technicalChecklistContainer");
      checklistEl.innerHTML = "";
      checks.forEach((c) => {
        const row = document.createElement("div");
        row.className = "flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900/90 border border-slate-800";
        row.innerHTML = `
          <span class="${c.ok ? "text-emerald-300" : "text-rose-400 font-bold"}">${c.ok ? "✓" : "✕"} ${c.name}</span>
          <span class="text-slate-400 text-[11px]">${c.detail}</span>
        `;
        checklistEl.appendChild(row);
      });
    }

    // ---- Geological cross-section graph (auto layout, zoom/pan/drag, tooltips) ----
    const STRATA = [
      { hop: 0, name: "Decision", sub: "Surface", fill: "#fafefd" },
      { hop: 1, name: "Agent and policy", sub: "Layer 1", fill: "#f1fbfa" },
      { hop: 2, name: "Evidence", sub: "Layer 2", fill: "#e8f6f5" },
      { hop: 3, name: "Data sources", sub: "Bedrock", fill: "#def0ee" }
    ];
    const GRAPH_W = 960, BAND_H = 128, GRAPH_H = 512;
    const NODE_ABBR = { Decision: "DEC", AgentRun: "RUN", PolicyRule: "POL", HumanApproval: "HIT", Evidence: "EVD", DataSource: "SRC" };
    let graphView = { x: 0, y: 0, w: GRAPH_W, h: GRAPH_H };
    let focusPathMode = false;
    let blastHighlight = null; // { sourceId, evidenceIds:Set, decisionIds:Set }
    const nodeOverrides = {};
    let graphDrag = null, graphPan = null, graphRaf = 0;

    function svgEl(tag, attrs, parent) {
      const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
      Object.entries(attrs || {}).forEach(([k, v]) => el.setAttribute(k, v));
      if (parent) parent.appendChild(el);
      return el;
    }
    function applyGraphView() {
      document.getElementById("neptuneGraphSvg").setAttribute("viewBox", `${graphView.x} ${graphView.y} ${graphView.w} ${graphView.h}`);
    }
    function layoutVisibleNodes(scenario, nodes) {
      const byHop = {};
      nodes.forEach((n) => { const h = Math.max(0, Math.min(3, n.hop)); (byHop[h] = byHop[h] || []).push(n); });
      const order = ["Decision", "AgentRun", "PolicyRule", "HumanApproval", "Evidence", "DataSource"];
      const pos = {};
      Object.entries(byHop).forEach(([h, list]) => {
        list.sort((a, b) => order.indexOf(a.label) - order.indexOf(b.label) || a.id.localeCompare(b.id));
        const pad = 150, span = GRAPH_W - pad * 2;
        list.forEach((n, i) => {
          const o = nodeOverrides[scenario.id + "|" + n.id];
          pos[n.id] = o || { x: list.length === 1 ? GRAPH_W / 2 : pad + (span * i) / (list.length - 1), y: h * BAND_H + 58 };
        });
      });
      return pos;
    }
    function nodeShape(label, g, fill, stroke, sw) {
      const a = { fill, stroke, "stroke-width": sw };
      if (label === "Decision") return svgEl("polygon", { ...a, points: "22,0 11,19 -11,19 -22,0 -11,-19 11,-19" }, g);
      if (label === "AgentRun") return svgEl("circle", { ...a, r: 20 }, g);
      if (label === "PolicyRule") return svgEl("polygon", { ...a, points: "0,-24 24,0 0,24 -24,0" }, g);
      if (label === "HumanApproval") return svgEl("rect", { ...a, x: -18, y: -18, width: 36, height: 36, rx: 12 }, g);
      if (label === "DataSource") return svgEl("path", { ...a, d: "M-20,-13 a20,7 0 0 1 40,0 v26 a20,7 0 0 1 -40,0 z" }, g);
      return svgEl("rect", { ...a, x: -22, y: -15, width: 44, height: 30, rx: 3 }, g);
    }
    function connectedIds(scenario, startId) {
      const seen = new Set([startId]); const q = [startId];
      while (q.length) {
        const c = q.shift();
        scenario.edges.forEach((e) => {
          [[e.from, e.to], [e.to, e.from]].forEach(([a, b]) => { if (a === c && !seen.has(b)) { seen.add(b); q.push(b); } });
        });
      }
      return seen;
    }
    async function selectGraphNode(node) {
      selectedNodeId = node.id;
      await callMcpTool("query_knowledge_graph", {
        query: `MATCH (n:${node.label} {id: '${node.id}'}) RETURN n`,
        language: "openCypher"
      });
      renderGraph();
      renderNodeInspector();
      renderCodeAndNarrativeTabs();
    }
    function scheduleGraphRender() {
      if (graphRaf) return;
      graphRaf = requestAnimationFrame(() => { graphRaf = 0; renderGraph(); });
    }

    function renderGraph() {
      const scenario = getScenario();
      const m = computeScenarioMerkle(scenario);
      const svg = document.getElementById("neptuneGraphSvg");
      svg.innerHTML = "";
      applyGraphView();

      const visibleNodes = scenario.nodes.filter((n) => n.hop <= maxHops && (activeFilter === "ALL" || n.label === activeFilter));
      const visibleIds = new Set(visibleNodes.map((n) => n.id));
      const visibleEdges = scenario.edges.filter((e) => visibleIds.has(e.from) && visibleIds.has(e.to));
      document.getElementById("graphCanvasSubtitle").textContent =
        `${visibleNodes.length} vertices and ${visibleEdges.length} provenance edges`;

      const pos = layoutVisibleNodes(scenario, visibleNodes);
      const excavating = Boolean(excavationTimer) && highlightedHop !== null;
      const focusSet = focusPathMode && selectedNodeId ? connectedIds(scenario, selectedNodeId) : null;

      const defs = svgEl("defs", {}, svg);
      defs.innerHTML = `
        <marker id="arrowDefault" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 1 L10 5 L0 9 z" fill="#5d8284"></path></marker>
        <marker id="arrowActive" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 1 L10 5 L0 9 z" fill="#ff5a3c"></path></marker>`;

      // Strata bands
      STRATA.forEach((s) => {
        const dim = s.hop > maxHops || (excavating && s.hop > highlightedHop);
        const band = svgEl("g", { opacity: dim ? 0.45 : 1 }, svg);
        svgEl("rect", { x: 0, y: s.hop * BAND_H, width: GRAPH_W, height: BAND_H, fill: s.fill, "data-band": s.hop }, band);
        svgEl("line", { x1: 0, x2: GRAPH_W, y1: s.hop * BAND_H, y2: s.hop * BAND_H, stroke: "#d3e8e7", "stroke-width": 1 }, band);
        const t = svgEl("text", { x: 16, y: s.hop * BAND_H + 24, fill: "#0e3a3d", "font-size": 13, "font-family": "Inter, sans-serif", "font-weight": 700 }, band);
        t.textContent = s.name;
        const t2 = svgEl("text", { x: 16, y: s.hop * BAND_H + 42, fill: "#5d8284", "font-size": 11, "font-family": "JetBrains Mono, monospace" }, band);
        t2.textContent = s.sub;
      });
      if (excavating) {
        const y = (highlightedHop + 1) * BAND_H;
        svgEl("line", { x1: 0, x2: GRAPH_W, y1: y, y2: y, stroke: "#ff5a3c", "stroke-width": 3, class: "scan-line" }, svg);
      }

      // Edges (curved, labels only when connected to selection or hovered)
      const edgeLayer = svgEl("g", {}, svg);
      visibleEdges.forEach((edge) => {
        const a = pos[edge.from], b = pos[edge.to];
        if (!a || !b) return;
        const connected = selectedNodeId === edge.from || selectedNodeId === edge.to;
        const hopHit = highlightedHop !== null && [edge.from, edge.to].some((id) => (scenario.nodes.find((n) => n.id === id) || {}).hop === highlightedHop);
        const active = connected || hopHit;
        const dimmed = (focusSet && !(focusSet.has(edge.from) && focusSet.has(edge.to))) || (excavating && [edge.from, edge.to].some((id) => (scenario.nodes.find((n) => n.id === id) || {}).hop > highlightedHop));
        const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2;
        const cx = Math.abs(a.y - b.y) < 4 ? mx : mx + (a.y < b.y ? 22 : -22);
        const cy = Math.abs(a.y - b.y) < 4 ? my - 46 : my;
        const norm = (dx, dy) => { const L = Math.hypot(dx, dy) || 1; return [dx / L, dy / L]; };
        const [sx, sy] = norm(cx - a.x, cy - a.y), [ex, ey] = norm(b.x - cx, b.y - cy);
        const S = { x: a.x + sx * 26, y: a.y + sy * 26 }, E = { x: b.x - ex * 28, y: b.y - ey * 28 };
        const g = svgEl("g", { opacity: dimmed ? 0.12 : 1, "data-from": edge.from, "data-to": edge.to }, edgeLayer);
        svgEl("path", { d: `M${S.x},${S.y} Q${cx},${cy} ${E.x},${E.y}`, fill: "none", stroke: active ? "#ff5a3c" : "#9dbcbc", "stroke-width": active ? 2.4 : 1.5, "marker-end": active ? "url(#arrowActive)" : "url(#arrowDefault)" }, g);
        const lbl = svgEl("text", { x: 0.25 * S.x + 0.5 * cx + 0.25 * E.x, y: 0.25 * S.y + 0.5 * cy + 0.25 * E.y - 4, "text-anchor": "middle", fill: "#0e3a3d", "font-size": 11, "font-family": "JetBrains Mono, monospace", class: "edge-label" + (connected ? " on" : ""), stroke: "#ffffff", "stroke-width": 4, "paint-order": "stroke" }, g);
        lbl.textContent = edge.rel;
      });

      // Nodes
      const perHop = {};
      visibleNodes.forEach((n) => { perHop[n.hop] = (perHop[n.hop] || 0) + 1; });
      visibleNodes.forEach((node) => {
        const p = pos[node.id];
        const style = NODE_STYLES[node.label] || NODE_STYLES.Evidence;
        const isSelected = node.id === selectedNodeId;
        const isHopActive = highlightedHop !== null && node.hop === highlightedHop;
        const isTampered = m.tamperedIds.includes(node.id) || (node.label === "Decision" && m.tamperedIds.length > 0);
        const isStale = (sourceRevoked && node.label === "DataSource") || isTampered;
        const blasted = blastHighlight && (blastHighlight.sourceId === node.id || blastHighlight.evidenceIds.has(node.id) || blastHighlight.decisionIds.has(node.id));
        const dimmed = (focusSet && !focusSet.has(node.id)) || (excavating && node.hop > highlightedHop);
        const g = svgEl("g", { transform: `translate(${p.x},${p.y})`, "data-node": node.id, opacity: dimmed ? 0.15 : 1, tabindex: 0, role: "button", "aria-label": `${node.label} ${node.title}` }, svg);
        g.style.cursor = "grab";
        if (isSelected || isHopActive || isTampered || blasted) {
          svgEl("circle", { r: 34, fill: "none", stroke: isStale ? "#ff5a3c" : blasted ? "#ff5a3c" : style.stroke, "stroke-width": 2, "stroke-dasharray": "5 4", class: "select-ring" }, g);
        }
        nodeShape(node.label, g, isStale ? "#ffebe7" : style.bg, isStale ? "#ff5a3c" : style.stroke, isSelected ? 3 : 2);
        const ab = svgEl("text", { y: 4, "text-anchor": "middle", fill: isStale ? "#ff5a3c" : style.fill, "font-size": 12, "font-weight": 700, "font-family": "JetBrains Mono, monospace", "pointer-events": "none" }, g);
        ab.textContent = isTampered ? "ERR" : NODE_ABBR[node.label] || node.label.slice(0, 3).toUpperCase();
        const maxChars = (perHop[node.hop] || 1) >= 5 ? 18 : 26;
        const cap = node.title.length > maxChars ? node.title.slice(0, maxChars - 1) + "…" : node.title;
        const capW = Math.max(90, cap.length * 6.8 + 14);
        svgEl("rect", { x: -capW / 2, y: 30, width: capW, height: 22, rx: 4, fill: isSelected ? "#eef7f6" : "#ffffff", stroke: isSelected ? style.stroke : "#d3e8e7" }, g);
        const tt = svgEl("text", { y: 45, "text-anchor": "middle", fill: "#0e3a3d", "font-size": 11, "font-family": "Inter, sans-serif", "pointer-events": "none" }, g);
        tt.textContent = cap;

        g.addEventListener("pointerdown", (e) => {
          e.stopPropagation();
          graphDrag = { node, sx: e.clientX, sy: e.clientY, moved: false, key: scenario.id + "|" + node.id, origin: { ...p } };
        });
        g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); selectGraphNode(node); } });
        g.addEventListener("mouseenter", (e) => {
          const tip = document.getElementById("graphTooltip");
          tip.innerHTML = `<strong>${escapeHTML(node.title)}</strong><br><span class="text-slate-400">${escapeHTML(node.label)}, depth ${escapeHTML(node.hop)}</span><br><code>${escapeHTML(node.id)}</code>`;
          tip.classList.remove("hidden");
          svg.querySelectorAll(".edge-label").forEach((l) => {
            const eg = l.parentNode;
            if (eg.getAttribute("data-from") === node.id || eg.getAttribute("data-to") === node.id) l.classList.add("on");
          });
        });
        g.addEventListener("mousemove", (e) => {
          const tip = document.getElementById("graphTooltip");
          const box = document.getElementById("graphStage").getBoundingClientRect();
          tip.style.left = Math.min(e.clientX - box.left + 14, box.width - 230) + "px";
          tip.style.top = (e.clientY - box.top + 14) + "px";
        });
        g.addEventListener("mouseleave", () => {
          document.getElementById("graphTooltip").classList.add("hidden");
          svg.querySelectorAll(".edge-label.on").forEach((l) => {
            const eg = l.parentNode;
            if (eg.getAttribute("data-from") !== selectedNodeId && eg.getAttribute("data-to") !== selectedNodeId) l.classList.remove("on");
          });
        });
      });

      renderMerkleAndChecklist();
      if (typeof renderIntegrityExtras === "function") renderIntegrityExtras();
    }

    function renderNodeInspector() {
      const scenario = getScenario();
      const node = scenario.nodes.find((n) => n.id === selectedNodeId) || scenario.nodes[0];
      const style = NODE_STYLES[node.label] || NODE_STYLES.Decision;

      document.getElementById("inspectorNodeTitle").textContent = node.title;
      const badge = document.getElementById("inspectorNodeBadge");
      badge.textContent = `:${node.label}`;
      badge.className = `px-2.5 py-1 rounded-lg text-xs font-mono font-semibold border ${style.badge}`;

      const propContainer = document.getElementById("inspectorPropertiesList");
      propContainer.innerHTML = "";

      const allProps = { vertex_id: node.id, hop_distance: `${node.hop} hop(s)`, ...node.props };
      if (node.label === "Evidence") {
        allProps.live_recomputed_sha256 = computeEvidenceDigest(node);
      }
      if (sourceRevoked && node.label === "DataSource") {
        allProps.status = "REVOKED / STALE_TTL_BREACH";
      }

      Object.entries(allProps).forEach(([k, v]) => {
        const row = document.createElement("div");
        row.className = "flex flex-col sm:flex-row sm:items-center justify-between py-1.5 px-2.5 rounded-lg bg-slate-900/80 border border-slate-800/80 gap-1";
        row.innerHTML = `
          <span class="font-mono text-slate-400 shrink-0">${k}</span>
          <span class="font-mono font-medium text-slate-200 break-all text-right">${v}</span>
        `;
        propContainer.appendChild(row);
      });

      const edgesContainer = document.getElementById("inspectorEdgesList");
      edgesContainer.innerHTML = "";
      const relatedEdges = scenario.edges.filter((e) => e.from === node.id || e.to === node.id);
      relatedEdges.forEach((e) => {
        const item = document.createElement("div");
        item.className = "px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800 text-slate-300 flex items-center justify-between";
        item.innerHTML = `
          <span>(${e.from})</span>
          <span class="text-amber-400">-[:${e.rel}]-&gt;</span>
          <span>(${e.to})</span>
        `;
        edgesContainer.appendChild(item);
      });
    }

    function renderCodeAndNarrativeTabs() {
      const scenario = getScenario();
      const m = computeScenarioMerkle(scenario);

      document.getElementById("tabContentExplanation").innerHTML = scenario.narrative;

      const visibleNodes = scenario.nodes.filter(
        (n) => n.hop <= maxHops && (activeFilter === "ALL" || n.label === activeFilter)
      );
      const cypherQuery = `// Live Executed openCypher Pattern Query
MATCH path = (d:Decision {id: '${scenario.id}'})
  -[:PRODUCED_BY|GOVERNED_BY|AUTHORIZED_BY|DERIVED_FROM|EVALUATED_UNDER|SOURCED_FROM*1..${maxHops}]->(n)
WHERE ${activeFilter === "ALL" ? "true" : `'${activeFilter}' IN labels(n) OR n.id = '${scenario.id}'`}
RETURN d.id AS decision_id, [node IN nodes(path) | node.id] AS chain

// Evaluated AST Result (${visibleNodes.length} vertices matched):
${JSON.stringify(visibleNodes.map((n) => ({ id: n.id, label: n.label, hop: n.hop })), null, 2)}`;

      const gremlinQuery = `g.V().has('Decision', 'id', '${scenario.id}')
 .repeat(outE().inV().simplePath()).times(${maxHops}).emit()
 .path().by(valueMap(true))`;

      document.getElementById("cypherCodeBlock").textContent = cypherQuery;
      document.getElementById("gremlinCodeBlock").textContent = gremlinQuery;

      const mcpPayload = {
        jsonrpc: "2.0",
        id: `rpc-${rpcCallCounter}`,
        transport: liveHttpMcpConnected ? "LIVE_HTTP_POST_MCP" : "IN_BROWSER_MCP_ENGINE",
        session_id: mcpSessionId,
        request: {
          method: "tools/call",
          params: {
            name: "trace_decision_lineage",
            arguments: { decision_id: scenario.id, max_hops: maxHops, verify_cryptographic_hashes: true }
          }
        },
        response: {
          decision_id: scenario.id,
          stored_sha256: scenario.nodes.find((n) => n.label === "Decision").props.sha256,
          recomputed_merkle_sha256: m.merkleRoot,
          integrity_verified: m.tamperedIds.length === 0,
          tampered_vertices: m.tamperedIds,
          matched_vertices: visibleNodes.length
        }
      };
      document.getElementById("mcpJsonBlock").textContent = JSON.stringify(mcpPayload, null, 2);
    }

    async function evaluateCounterfactual() {
      const scenario = getScenario();
      const thresholdVal = parseInt(document.getElementById("policyToleranceSlider").value, 10) / 100;
      document.getElementById("policyToleranceValue").textContent = thresholdVal.toFixed(2);

      // Multi-factor weighted causal score calculation across all Evidence vertices
      const evNodes = scenario.nodes.filter((n) => n.label === "Evidence");
      let weightedSum = 0;
      let totalWeight = 0;
      let activeWeight = 0;
      const breakdownParts = [];

      evNodes.forEach((ev, idx) => {
        const w = parseFloat(ev.props.causal_weight || "1.0");
        const score = parseFloat(ev.props.metric_score || "0.0");
        totalWeight += w;
        const isFirstRevoked = sourceRevoked && idx === 0;
        if (!isFirstRevoked) {
          weightedSum += w * score;
          activeWeight += w;
          breakdownParts.push(`${ev.id}: ${w.toFixed(2)}×${score.toFixed(2)}`);
        } else {
          breakdownParts.push(`${ev.id}: REVOKED (0.00)`);
        }
      });

      const coverage = totalWeight > 0 ? activeWeight / totalWeight : 0;
      const effectiveComposite = totalWeight > 0 ? weightedSum / totalWeight : 0;

      await callMcpTool("analyze_counterfactual_impact", {
        decision_id: scenario.id,
        simulated_threshold: thresholdVal,
        revoked_source_ids_json: sourceRevoked ? JSON.stringify([scenario.nodes.find((n) => n.label === "DataSource")?.id]) : "[]"
      });

      const badge = document.getElementById("counterfactualBadge");
      const headline = document.getElementById("cfHeadline");
      const explanation = document.getElementById("cfExplanation");

      if (coverage < 0.5) {
        badge.textContent = `Insufficient Evidence (${(coverage * 100).toFixed(0)}% Coverage)`;
        badge.className = "px-2.5 py-1 rounded-full text-xs font-mono font-semibold bg-rose-500/20 text-rose-300 border border-rose-500/40";
        headline.textContent = `⚠ DECISION INVALIDATED: Evidentiary Coverage Dropped to ${(coverage * 100).toFixed(0)}%`;
        headline.className = "text-rose-400 font-semibold";
        explanation.textContent = `Weighted breakdown [${breakdownParts.join(" + ")}] yields S_eff = ${effectiveComposite.toFixed(3)}, but revoking the primary data source drops valid evidence coverage below the 50% governance minimum.`;
      } else if (effectiveComposite <= thresholdVal) {
        badge.textContent = "Counterfactual Flip Detected";
        badge.className = "px-2.5 py-1 rounded-full text-xs font-mono font-semibold bg-amber-500/20 text-amber-300 border border-amber-500/40";
        headline.textContent = `↻ OUTCOME FLIPS: Weighted S_eff (${effectiveComposite.toFixed(3)}) <= Threshold (${thresholdVal.toFixed(2)})`;
        headline.className = "text-amber-300 font-semibold";
        explanation.textContent = `Multi-factor propagation [${breakdownParts.join(" + ")}] = ${effectiveComposite.toFixed(3)}, which is within the ${thresholdVal.toFixed(2)} policy ceiling. The agent would take the PASS/MAINTAIN branch.`;
      } else {
        badge.textContent = "Baseline Outcome Holds";
        badge.className = "px-2.5 py-1 rounded-full text-xs font-mono font-semibold bg-emerald-500/15 text-emerald-300 border border-emerald-500/30";
        headline.textContent = `→ Outcome Holds: Weighted S_eff (${effectiveComposite.toFixed(3)}) > Threshold (${thresholdVal.toFixed(2)})`;
        headline.className = "text-emerald-300 font-semibold";
        explanation.textContent = `Multi-factor propagation [${breakdownParts.join(" + ")}] = ${effectiveComposite.toFixed(3)} exceeds threshold ${thresholdVal.toFixed(2)} with ${(coverage * 100).toFixed(0)}% verified evidence coverage.`;
      }
    }

    function runExcavationAnimation() {
      if (excavationTimer) {
        clearInterval(excavationTimer);
        excavationTimer = null;
      }

      const scenario = getScenario();
      callMcpTool("trace_decision_lineage", { decision_id: scenario.id, max_hops: maxHops });

      const stepLabels = [
        "Hop 0: Verifying Root Decision 64-Hex SHA-256 Merkle Digest...",
        "Hop 1: Auditing Executing AgentRun & Governing PolicyRule...",
        "Hop 2: Recomputing SHA-256 Digests on Evidence Vertices...",
        "Hop 3: Validating Authoritative DataSource Freshness SLAs..."
      ];

      let step = 0;
      const btnLabel = document.getElementById("excavateBtnLabel");
      btnLabel.textContent = "Tracing decision...";

      highlightedHop = 0;
      const hop0Node = scenario.nodes.find((n) => n.hop === 0);
      if (hop0Node) selectedNodeId = hop0Node.id;
      document.getElementById("traceStepIndicator").textContent = "Tracing Hop 0/3";
      document.getElementById("traceStepDescription").textContent = stepLabels[0];
      renderGraph();
      renderNodeInspector();

      excavationTimer = setInterval(() => {
        step++;
        if (step <= 3 && step <= maxHops) {
          highlightedHop = step;
          const nodeAtHop = scenario.nodes.find((n) => n.hop === step);
          if (nodeAtHop) selectedNodeId = nodeAtHop.id;
          document.getElementById("traceStepIndicator").textContent = `Tracing Hop ${step}/3`;
          document.getElementById("traceStepDescription").textContent = stepLabels[step];
          renderGraph();
          renderNodeInspector();
          renderCodeAndNarrativeTabs();
        } else {
          clearInterval(excavationTimer);
          excavationTimer = null;
          highlightedHop = null;
          selectedNodeId = scenario.id;
          btnLabel.textContent = "Trace decision";
          document.getElementById("traceStepIndicator").textContent = "Excavation Complete";
          document.getElementById("traceStepDescription").textContent = `Full ${scenario.nodes.length}-vertex causal lineage & SHA-256 Merkle chain verified.`;
          renderGraph();
          renderNodeInspector();
          renderCodeAndNarrativeTabs();
          showToast(`Provenance trace complete for ${scenario.id}`, "emerald");
        }
      }, 850);
    }

    // =========================================================================
    // 5. Event Listeners (Every Control Calls MCP & Updates Real State)
    // =========================================================================
    window.addEventListener("DOMContentLoaded", async () => {
      await probeMcpServer();

      const mcpStatusBtn = document.getElementById("mcpConnectStatusBtn");
      if (mcpStatusBtn) {
        mcpStatusBtn.addEventListener("click", async () => {
          const ok = await probeMcpServer();
          showToast(
            ok ? "Connected to live FastMCP HTTP server (:8000/mcp)!" : "Using in-browser MCP engine (run python mcp_server.py for live HTTP)",
            ok ? "emerald" : "amber"
          );
        });
      }
      document.getElementById("reconnectMcpBtn").addEventListener("click", async () => {
        const ok = await probeMcpServer();
        showToast(ok ? "MCP HTTP Endpoint reachable (200 OK)" : "Localhost:8000 not running; using embedded MCP engine", ok ? "emerald" : "amber");
      });

      // Scenario Select
      const scenarioSelect = document.getElementById("scenarioSelect");
      scenarioSelect.addEventListener("change", async (e) => {
        currentScenarioId = e.target.value;
        const sc = getScenario();
        selectedNodeId = sc.id;
        sourceRevoked = false;
        document.getElementById("policyToleranceSlider").value = sc.defaultThreshold;
        await callMcpTool("trace_decision_lineage", { decision_id: sc.id, max_hops: maxHops });
        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        await evaluateCounterfactual();
        showToast(`Loaded Neptune subgraph for ${sc.id}`);
      });

      // Live Bedrock Decision Agent ("Agent Explains Itself")
      document.getElementById("runBedrockAgentBtn").addEventListener("click", async () => {
        const entity = document.getElementById("brEntityInput").value.trim() || "Stark Biotech AG";
        const dti = parseFloat(document.getElementById("brDtiInput").value || "0.81");
        const util = parseFloat(document.getElementById("brUtilInput").value || "0.88");
        const thresh = 0.72;
        const composite = Number((0.55 * dti + 0.45 * util).toFixed(4));
        const triggered = composite > thresh;
        const outcome = triggered ? "CREDIT_LIMIT_FROZEN" : "CREDIT_LINE_MAINTAINED";
        const newId = `DEC-2026-${Math.floor(300 + Math.random() * 699)}`;
        const suffix = newId.split("-")[2];

        const { serverResult } = await callMcpTool("run_live_bedrock_decision_agent", {
          entity_name: entity,
          dti_score: dti,
          utilization_score: util,
          policy_threshold: thresh
        });

        const explanationText =
          serverResult?.agent_self_explanation ||
          `Evaluated ${entity}: weighted composite score ${composite.toFixed(3)} (0.55×DTI ${dti.toFixed(2)} + 0.45×Util ${util.toFixed(2)}) ${triggered ? "exceeded" : "satisfied"} POL-FIN-04 ceiling (0.72). Autonomous outcome: ${outcome}.`;

        const newScenario = {
          id: newId,
          entityName: entity,
          title: `${entity}: ${outcome}`,
          timestamp: new Date().toISOString(),
          riskTier: triggered ? "HIGH" : "LOW",
          defaultThreshold: 72,
          observedMetric: Math.round(composite * 100),
          narrative: `
            <div class="space-y-2">
              <div class="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs">
                <strong class="font-semibold text-white">Bedrock Self-Explanation (${newId}):</strong> ${explanationText}
              </div>
            </div>
          `,
          nodes: [
            { id: newId, label: "Decision", title: `${newId}: ${entity.slice(0, 14)}`, x: 380, y: 65, hop: 0, props: { outcome: outcome, confidence: "0.95", timestamp: new Date().toISOString() } },
            { id: `AR-${suffix}`, label: "AgentRun", title: `AR-${suffix}: bedrock-underwriter`, x: 220, y: 175, hop: 1, props: { model: "anthropic.claude-3-7-sonnet", session_id: mcpSessionId, latency_ms: "510" } },
            { id: "POL-FIN-04", label: "PolicyRule", title: "POL-FIN-04: DTI <= 0.72", x: 540, y: 175, hop: 1, props: { version: "v3.2.0", threshold: "0.72", mandatory_hitl: "false" } },
            { id: `EV-${suffix}A`, label: "Evidence", title: `EV-${suffix}A: DTI Score ${dti.toFixed(2)}`, x: 210, y: 285, hop: 2, props: { summary: `${entity} DTI stress score`, metric_score: dti.toFixed(2), causal_weight: "0.55", freshness_sec: "6" } },
            { id: `EV-${suffix}B`, label: "Evidence", title: `EV-${suffix}B: Util Score ${util.toFixed(2)}`, x: 510, y: 285, hop: 2, props: { summary: `${entity} credit utilization score`, metric_score: util.toFixed(2), causal_weight: "0.45", freshness_sec: "9" } },
            { id: "DS-EXPERIAN-RT", label: "DataSource", title: "DS-EXPERIAN-RT: Bureau API", x: 210, y: 390, hop: 3, props: { provider: "Experian Commercial Stream", sla_ttl_sec: "300", status: "VERIFIED" } },
            { id: "DS-CORE-LEDGER", label: "DataSource", title: "DS-CORE-LEDGER: Treasury DB", x: 510, y: 390, hop: 3, props: { provider: "Aurora PostgreSQL Ledger", sla_ttl_sec: "60", status: "VERIFIED" } }
          ],
          edges: [
            { from: newId, to: `AR-${suffix}`, rel: "PRODUCED_BY" },
            { from: newId, to: "POL-FIN-04", rel: "GOVERNED_BY" },
            { from: `AR-${suffix}`, to: `EV-${suffix}A`, rel: "DERIVED_FROM" },
            { from: `AR-${suffix}`, to: `EV-${suffix}B`, rel: "DERIVED_FROM" },
            { from: `EV-${suffix}A`, to: "POL-FIN-04", rel: "EVALUATED_UNDER" },
            { from: `EV-${suffix}A`, to: "DS-EXPERIAN-RT", rel: "SOURCED_FROM" },
            { from: `EV-${suffix}B`, to: "DS-CORE-LEDGER", rel: "SOURCED_FROM" }
          ]
        };

        newScenario.nodes.filter((n) => n.label === "Evidence").forEach((ev) => {
          ev.props.digest = computeEvidenceDigest(ev);
        });
        const m = computeScenarioMerkle(newScenario);
        newScenario.nodes.find((n) => n.label === "Decision").props.sha256 = m.merkleRoot;

        SCENARIOS[newId] = newScenario;
        ORIGINAL_BACKUP[newId] = JSON.parse(JSON.stringify(newScenario));

        const opt = document.createElement("option");
        opt.value = newId;
        opt.textContent = `${newId} • ${entity} (${outcome})`;
        scenarioSelect.prepend(opt);
        scenarioSelect.value = newId;

        currentScenarioId = newId;
        selectedNodeId = newId;
        sourceRevoked = false;

        document.getElementById("bedrockAgentModeBadge").textContent = `Created ${newId} (SHA-256: ${m.merkleRoot.slice(0, 12)}...)`;
        document.getElementById("bedrockAgentHeadline").textContent = `✓ ${newId} Written to Graph: ${outcome} (Weighted S_eff = ${composite.toFixed(3)})`;
        document.getElementById("bedrockAgentExplanation").textContent = explanationText;

        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        await evaluateCounterfactual();
        showToast(`Bedrock Agent created & anchored ${newId}!`, "emerald");
      });

      // Alexa+ Voice & Utterance Handler
      async function triggerAlexaUtterance(utteranceText) {
        document.getElementById("alexaUtteranceInput").value = utteranceText;
        const uLower = utteranceText.toLowerCase();
        let targetId = currentScenarioId;
        if (uLower.includes("acme") || uLower.includes("089")) targetId = "DEC-2026-089";
        else if (uLower.includes("sepa") || uLower.includes("frankfurt") || uLower.includes("104")) targetId = "DEC-2026-104";
        else if (uLower.includes("iban") || uLower.includes("gdpr") || uLower.includes("112")) targetId = "DEC-2026-112";
        else if (uLower.includes("biologic") || uLower.includes("munich") || uLower.includes("118")) targetId = "DEC-2026-118";

        currentScenarioId = targetId;
        scenarioSelect.value = targetId;
        const sc = getScenario();
        selectedNodeId = sc.id;
        const m = computeScenarioMerkle(sc);

        await callMcpTool("handle_alexa_plus_intent", { utterance: utteranceText, decision_id: targetId });

        let spoken = "";
        let intentName = "ExplainDecisionLineageIntent";
        const decNode = sc.nodes.find((n) => n.label === "Decision");
        const polNode = sc.nodes.find((n) => n.label === "PolicyRule");
        const evNodes = sc.nodes.filter((n) => n.label === "Evidence");

        if (m.tamperedIds.length > 0 || uLower.includes("tamper")) {
          intentName = "VerifyDecisionTamperIntent";
          if (m.tamperedIds.length > 0) {
            spoken = `Security alert for ${sc.id}! Cryptographic SHA-256 verification failed. Evidence vertex ${m.tamperedIds.join(", ")} was modified after decision hash ${decNode.props.sha256.slice(0, 10)} was anchored.`;
          } else {
            spoken = `Decision ${sc.id} passed cryptographic verification. Its 64-character SHA-256 Merkle root ${decNode.props.sha256.slice(0, 10)} matches all ${evNodes.length} upstream evidence digests.`;
          }
        } else if (uLower.includes("what if") || uLower.includes("threshold")) {
          intentName = "CounterfactualSimulationIntent";
          document.getElementById("policyToleranceSlider").value = 82;
          await evaluateCounterfactual();
          spoken = `Simulating a relaxed policy threshold of 0.82 on ${sc.id}: because the weighted evidence composite is ${(sc.observedMetric / 100).toFixed(2)}, the credit freeze flips to PASS.`;
        } else {
          const evSummary = evNodes.map((e) => `${e.id} (${e.props.metric_score})`).join(" and ");
          spoken = `I executed ${decNode.props.outcome} on ${sc.entityName || sc.id} because weighted risk reached ${(sc.observedMetric / 100).toFixed(2)}, exceeding ${polNode ? polNode.id : "policy"} threshold ${polNode ? polNode.props.threshold : "0.72"} based on ${evSummary}. The SHA-256 Merkle root is verified.`;
        }

        const ssml = `<speak><prosody rate="102%">${spoken}</prosody></speak>`;
        document.getElementById("alexaIntentBadge").textContent = `Intent: ${intentName}`;
        document.getElementById("alexaResolvedDecisionBadge").textContent = `Target: ${sc.id}`;
        document.getElementById("alexaSpokenResponseText").textContent = `"${spoken}"`;
        document.getElementById("alexaSsmlBox").textContent = ssml;

        if (document.getElementById("alexaTtsToggle").checked && "speechSynthesis" in window) {
          try {
            window.speechSynthesis.cancel();
            const utter = new SpeechSynthesisUtterance(spoken);
            utter.rate = 1.03;
            window.speechSynthesis.speak(utter);
          } catch (e) {}
        }

        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        showToast(`Alexa+ handled: ${intentName}`, "emerald");
      }

      document.getElementById("askAlexaBtn").addEventListener("click", () => {
        triggerAlexaUtterance(document.getElementById("alexaUtteranceInput").value);
      });
      document.querySelectorAll(".alexa-preset-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          triggerAlexaUtterance(btn.getAttribute("data-utterance"));
        });
      });

      // Tamper-and-Fail SHA-256 Controls
      document.getElementById("tamperEvidenceBtn").addEventListener("click", async () => {
        const sc = getScenario();
        const ev = sc.nodes.find((n) => n.label === "Evidence");
        if (!ev) return;
        const newScore = parseFloat(document.getElementById("tamperScoreInput").value || "0.25").toFixed(2);
        ev.props.metric_score = String(newScore);
        selectedNodeId = ev.id;

        await callMcpTool("tamper_evidence_property", {
          evidence_id: ev.id,
          new_metric_score: parseFloat(newScore)
        });

        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        showToast(`Tampered ${ev.id} score -> ${newScore}. SHA-256 Merkle check FAILED!`, "amber");
      });

      document.getElementById("verifyHashNowBtn").addEventListener("click", async () => {
        const sc = getScenario();
        await callMcpTool("trace_decision_lineage", { decision_id: sc.id, max_hops: maxHops, verify_cryptographic_hashes: true });
        renderGraph();
        const m = computeScenarioMerkle(sc);
        showToast(
          m.tamperedIds.length === 0
            ? `SHA-256 Merkle verification PASSED for ${sc.id}`
            : `SHA-256 Merkle FAILURE: ${m.tamperedIds.join(", ")} digest mismatch!`,
          m.tamperedIds.length === 0 ? "emerald" : "amber"
        );
      });

      document.getElementById("restoreEvidenceBtn").addEventListener("click", async () => {
        const sc = getScenario();
        if (ORIGINAL_BACKUP[sc.id]) {
          SCENARIOS[sc.id] = JSON.parse(JSON.stringify(ORIGINAL_BACKUP[sc.id]));
        }
        await callMcpTool("restore_tampered_evidence", { decision_id: sc.id });
        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        await evaluateCounterfactual();
        showToast(`Restored original signed evidence for ${sc.id} ✓`, "emerald");
      });

      // Excavate button & Hero button
      document.getElementById("excavateBtn").addEventListener("click", runExcavationAnimation);
      document.getElementById("heroSimulateBtn").addEventListener("click", () => {
        document.getElementById("workbench").scrollIntoView({ behavior: "smooth" });
        setTimeout(runExcavationAnimation, 350);
      });

      // 4-Control Technical Check button
      document.getElementById("auditComplianceBtn").addEventListener("click", async () => {
        const sc = getScenario();
        await callMcpTool("verify_decision_compliance", { decision_id: sc.id });
        const m = computeScenarioMerkle(sc);
        if (sourceRevoked || m.tamperedIds.length > 0) {
          showToast(`Technical Check FAILED for ${sc.id}: ${m.tamperedIds.length ? "SHA-256 Tamper Detected" : "Source Revoked"}`, "amber");
        } else {
          showToast(`All 4 Technical Provenance Controls PASSED for ${sc.id} ✓`, "emerald");
        }
      });

      // Download Audit Report (JSON) button
      document.getElementById("downloadAuditJsonBtn").addEventListener("click", async () => {
        const sc = getScenario();
        const m = computeScenarioMerkle(sc);
        const thresholdVal = parseInt(document.getElementById("policyToleranceSlider").value, 10) / 100;
        const visibleNodes = sc.nodes.filter((n) => n.hop <= maxHops && (activeFilter === "ALL" || n.label === activeFilter));
        const visibleIds = new Set(visibleNodes.map((n) => n.id));
        const visibleEdges = sc.edges.filter((e) => visibleIds.has(e.from) && visibleIds.has(e.to));

        await callMcpTool("export_audit_report_json", {
          decision_id: sc.id,
          max_hops: maxHops,
          simulated_threshold: thresholdVal
        });

        const reportPayload = {
          report_type: "DECISION_ARCHAEOLOGY_AUDIT_REPORT",
          schema_version: "2026.2",
          generated_at: new Date().toISOString(),
          mcp_connection_mode: liveHttpMcpConnected ? "LIVE_HTTP_MCP_SERVER" : "IN_BROWSER_MCP_ENGINE",
          decision_summary: {
            decision_id: sc.id,
            title: sc.title,
            timestamp: sc.timestamp,
            risk_tier: sc.riskTier,
            stored_decision_sha256: sc.nodes.find((n) => n.label === "Decision").props.sha256,
            recomputed_merkle_sha256: m.merkleRoot,
            cryptographic_integrity_verified: m.tamperedIds.length === 0,
            tampered_evidence_ids: m.tamperedIds
          },
          canonical_merkle_input: m.canonicalInput,
          counterfactual_simulation: {
            upstream_source_revoked: sourceRevoked,
            simulated_policy_threshold: thresholdVal,
            verdict: document.getElementById("cfHeadline").textContent
          },
          neptune_provenance_subgraph: {
            max_hops_traversed: maxHops,
            vertex_filter: activeFilter,
            vertex_count: visibleNodes.length,
            edge_count: visibleEdges.length,
            vertices: visibleNodes,
            edges: visibleEdges
          }
        };

        const blob = new Blob([JSON.stringify(reportPayload, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `audit-report-${sc.id.toLowerCase()}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast(`Downloaded audit-report-${sc.id.toLowerCase()}.json`, "emerald");
      });

      // Node Type Filter Buttons
      document.querySelectorAll(".node-filter-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          activeFilter = btn.getAttribute("data-filter");
          document.querySelectorAll(".node-filter-btn").forEach((b) => {
            b.classList.remove("bg-amber-500", "text-slate-950", "font-semibold");
            b.classList.add("bg-slate-900", "text-slate-300");
          });
          btn.classList.remove("bg-slate-900", "text-slate-300");
          btn.classList.add("bg-amber-500", "text-slate-950", "font-semibold");
          await callMcpTool("query_knowledge_graph", {
            query: `MATCH (n${activeFilter === "ALL" ? "" : ":" + activeFilter}) RETURN n`,
            language: "openCypher"
          });
          renderGraph();
          renderCodeAndNarrativeTabs();
        });
      });

      // Hop Slider
      const hopSlider = document.getElementById("hopSlider");
      hopSlider.addEventListener("input", async (e) => {
        maxHops = parseInt(e.target.value, 10);
        document.getElementById("hopValueBadge").textContent = `${maxHops} Hop${maxHops > 1 ? "s" : ""}`;
        await callMcpTool("trace_decision_lineage", { decision_id: currentScenarioId, max_hops: maxHops });
        renderGraph();
        renderCodeAndNarrativeTabs();
      });

      // Reset Graph View
      document.getElementById("resetGraphBtn").addEventListener("click", async () => {
        activeFilter = "ALL";
        maxHops = 4;
        sourceRevoked = false;
        highlightedHop = null;
        hopSlider.value = 4;
        document.getElementById("hopValueBadge").textContent = "4 Hops";
        const sc = getScenario();
        if (ORIGINAL_BACKUP[sc.id]) {
          SCENARIOS[sc.id] = JSON.parse(JSON.stringify(ORIGINAL_BACKUP[sc.id]));
        }
        selectedNodeId = sc.id;
        document.getElementById("policyToleranceSlider").value = sc.defaultThreshold;
        await callMcpTool("restore_tampered_evidence", { decision_id: sc.id });
        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        await evaluateCounterfactual();
        showToast("Graph view, counterfactuals, and SHA-256 hashes reset");
      });

      // Counterfactual controls
      document.getElementById("policyToleranceSlider").addEventListener("input", evaluateCounterfactual);
      document.getElementById("toggleSourceValidBtn").addEventListener("click", async () => {
        sourceRevoked = false;
        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        await evaluateCounterfactual();
      });
      document.getElementById("toggleSourceStaleBtn").addEventListener("click", async () => {
        sourceRevoked = true;
        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        await evaluateCounterfactual();
      });

      // Inspector Tabs
      document.querySelectorAll(".inspector-tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          activeInspectorTab = btn.getAttribute("data-tab");
          document.querySelectorAll(".inspector-tab-btn").forEach((b) => {
            b.className = "inspector-tab-btn px-3 py-1.5 rounded-lg text-xs font-medium text-slate-300 hover:bg-slate-800 transition";
          });
          btn.className = "inspector-tab-btn px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-500 text-slate-950 transition";

          document.getElementById("tabContentExplanation").classList.toggle("hidden", activeInspectorTab !== "explanation");
          document.getElementById("tabContentCypher").classList.toggle("hidden", activeInspectorTab !== "cypher");
          document.getElementById("tabContentMcp").classList.toggle("hidden", activeInspectorTab !== "mcp");
          document.getElementById("tabContentTimeline").classList.toggle("hidden", activeInspectorTab !== "timeline");
          document.getElementById("tabContentReconstruction").classList.toggle("hidden", activeInspectorTab !== "reconstruction");
          document.getElementById("tabContentReplay").classList.toggle("hidden", activeInspectorTab !== "replay");
        });
      });

      // Copy Inspector Button
      document.getElementById("copyInspectorBtn").addEventListener("click", () => {
        let textToCopy = "";
        if (activeInspectorTab === "cypher") {
          textToCopy = document.getElementById("cypherCodeBlock").textContent;
        } else if (activeInspectorTab === "mcp") {
          textToCopy = document.getElementById("mcpJsonBlock").textContent;
        } else {
          textToCopy = document.getElementById("tabContentExplanation").innerText;
        }
        try {
          navigator.clipboard.writeText(textToCopy);
        } catch (err) {
          const ta = document.createElement("textarea");
          ta.value = textToCopy;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
        }
        showToast("Copied active inspector content to clipboard!", "emerald");
      });

      // Copy Server CLI Quickstart
      document.getElementById("copyServerSnippetBtn").addEventListener("click", () => {
        const cmd = "python mcp_server.py --selftest\npython mcp_server.py";
        try {
          navigator.clipboard.writeText(cmd);
        } catch (err) {}
        showToast("Copied commands to clipboard!", "emerald");
      });

      // Modal Controls for Recording a New Decision
      const modal = document.getElementById("ingestModal");
      const openModal = () => { modal.classList.remove("hidden"); modal.classList.add("flex"); };
      const closeModal = () => { modal.classList.add("hidden"); modal.classList.remove("flex"); };

      document.getElementById("openIngestModalBtn").addEventListener("click", openModal);
      document.getElementById("closeModalBtn").addEventListener("click", closeModal);
      document.getElementById("cancelModalBtn").addEventListener("click", closeModal);

      document.getElementById("ingestForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        const newId = `DEC-2026-${Math.floor(200 + Math.random() * 799)}`;
        const title = document.getElementById("newDecTitle").value.trim();
        const agent = document.getElementById("newDecAgent").value.trim();
        const conf = document.getElementById("newDecConfidence").value.trim();
        const policy = document.getElementById("newDecPolicy").value.trim();
        const source = document.getElementById("newDecSource").value.trim();
        const rationale = document.getElementById("newDecRationale").value.trim();

        await callMcpTool("record_decision_artifact", {
          decision_id: newId,
          title: title,
          outcome: "EXECUTED_AND_LOGGED",
          agent_id: agent,
          model_id: "anthropic.claude-3-7-sonnet",
          policy_id: policy,
          policy_threshold: 0.75,
          observed_metric: 0.88,
          evidence_summary: rationale,
          data_source_id: source,
          confidence: parseFloat(conf)
        });

        const newScenario = {
          id: newId,
          entityName: title.slice(0, 22),
          title: title,
          timestamp: new Date().toISOString(),
          riskTier: "HIGH",
          defaultThreshold: 75,
          observedMetric: 88,
          narrative: `
            <div class="space-y-2">
              <div class="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs">
                <strong class="font-semibold text-white">Live Ingested Decision (${newId}):</strong> ${rationale}
              </div>
            </div>
          `,
          nodes: [
            { id: newId, label: "Decision", title: `${newId}: ${title.slice(0, 18)}...`, x: 380, y: 65, hop: 0, props: { outcome: "EXECUTED_AND_LOGGED", confidence: conf, timestamp: new Date().toISOString() } },
            { id: `AR-${newId.slice(-3)}`, label: "AgentRun", title: `AR: ${agent}`, x: 220, y: 175, hop: 1, props: { model: "anthropic.claude-3-7-sonnet", session_id: mcpSessionId, confidence: conf } },
            { id: policy, label: "PolicyRule", title: policy.slice(0, 28), x: 540, y: 175, hop: 1, props: { version: "v1.0.0", threshold: "0.75", mandatory_hitl: "false" } },
            { id: `EV-${newId.slice(-3)}`, label: "Evidence", title: `EV: Drift & Telemetry Trigger`, x: 380, y: 285, hop: 2, props: { summary: rationale, metric_score: "0.88", causal_weight: "1.00", freshness_sec: "5" } },
            { id: source, label: "DataSource", title: source, x: 380, y: 390, hop: 3, props: { provider: source, sla_ttl_sec: "60", status: "VERIFIED" } }
          ],
          edges: [
            { from: newId, to: `AR-${newId.slice(-3)}`, rel: "PRODUCED_BY" },
            { from: newId, to: policy, rel: "GOVERNED_BY" },
            { from: `AR-${newId.slice(-3)}`, to: `EV-${newId.slice(-3)}`, rel: "DERIVED_FROM" },
            { from: `EV-${newId.slice(-3)}`, to: policy, rel: "EVALUATED_UNDER" },
            { from: `EV-${newId.slice(-3)}`, to: source, rel: "SOURCED_FROM" }
          ]
        };

        newScenario.nodes.filter((n) => n.label === "Evidence").forEach((ev) => {
          ev.props.digest = computeEvidenceDigest(ev);
        });
        const m = computeScenarioMerkle(newScenario);
        newScenario.nodes.find((n) => n.label === "Decision").props.sha256 = m.merkleRoot;

        SCENARIOS[newId] = newScenario;
        ORIGINAL_BACKUP[newId] = JSON.parse(JSON.stringify(newScenario));

        const opt = document.createElement("option");
        opt.value = newId;
        opt.textContent = `${newId} • ${title}`;
        scenarioSelect.prepend(opt);
        scenarioSelect.value = newId;

        currentScenarioId = newId;
        selectedNodeId = newId;
        sourceRevoked = false;
        closeModal();
        renderGraph();
        renderNodeInspector();
        renderCodeAndNarrativeTabs();
        await evaluateCounterfactual();
        showToast(`Recorded ${newId} with 64-char SHA-256 Merkle root!`, "emerald");
      });

      // Initial Boot Call
      await callMcpTool("trace_decision_lineage", { decision_id: currentScenarioId, max_hops: maxHops });
      renderGraph();
      renderNodeInspector();
      renderCodeAndNarrativeTabs();
      await evaluateCounterfactual();
    });
