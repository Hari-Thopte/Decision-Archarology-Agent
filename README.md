# Decision Archaeology Agent

**A Traceable AI Agent That Explains Decisions Using a Knowledge Graph for Full Provenance, SHA-256 Merkle Integrity, and Counterfactual Analysis**

*Submission for the **Amazon AppDev 2026 Hackathon** • Licensed under the **MIT License** (`LICENSE`)*

![Decision Graph Browser](docs/screenshots/graph-browser.png)

## 1. Problem Statement & Motivation

Enterprise AI agents execute high-stakes operational decisions—freezing commercial credit lines, shifting multi-region payment traffic, quarantining ML training jobs for data residency compliance, and rerouting cold-chain pharma shipments. Traditional vector RAG logs and flat observability traces record *what* text was retrieved or *which* prompt was called, but they fail to answer the three questions regulators, SREs, and risk officers ask after an incident:

1. **Causal Provenance ("Why did the agent do this?"):** Which exact combination of telemetry streams, extracted evidence metrics, policy rule versions, and human sign-offs caused the decision?
2. **Cryptographic Integrity ("Can we prove the audit trail wasn't altered post-hoc?"):** Do the evidence payloads and policy thresholds match the immutable 64-character SHA-256 Merkle root recorded at execution time?
3. **Counterfactual Blast Radius ("What if an upstream data source was revoked or a policy threshold changed?"):** If an upstream API feed is invalidated or a risk ceiling shifts from `0.72` to `0.82`, does the decision hold or flip?

**Decision Archaeology Agent** models every agent decision as a directed provenance subgraph exposed over a spec-compliant **Model Context Protocol (MCP `2025-11-25`) Streamable HTTP server** (`mcp_server.py`) with a live interactive graph workbench (`index.html`), real 64-character SHA-256 Merkle tamper detection, and a **Simulated Alexa+ Voice Experience**.

## 2. Offline vs. Live AWS (Bedrock & Neptune) Paths

> [!IMPORTANT]
> **Two Explicit Execution Paths — Never Silently Mislabeled**
>
> | Mode | Trigger / Env Vars | Knowledge Graph | Underwriting & Summary Agent | Fallback Behavior |
> | :--- | :--- | :--- | :--- | :--- |
> | **Offline / Local (Default)** | No `NEPTUNE_ENDPOINT`, no AWS creds | `OFFLINE_IN_MEMORY_GRAPH` (in-memory property graph + local openCypher evaluator) | `OFFLINE_DETERMINISTIC_FALLBACK` (Basel II CRE20 weighted risk formula + deterministic templates) | Zero-config, deterministic, runs 24-check `--selftest` |
> | **Live AWS Mode** | `NEPTUNE_ENDPOINT=...` + AWS credentials (`AWS_REGION`, `AWS_ACCESS_KEY_ID` / IAM role) | `LIVE_AWS_NEPTUNE` (`boto3.client('neptunedata')` over HTTPS `:8182`) | `LIVE_AWS_BEDROCK_CONVERSE` (`claude-haiku-4-5` -> `nova-pro` -> `nova-2-lite` -> `claude-sonnet-5`) | Falls back unless `STRICT_AWS_MODE=true` is set |
>
> Set `STRICT_AWS_MODE=true` (and optionally `STRICT_NEPTUNE_MODE=true`) in production to fail fast instead of falling back to offline mode.

**What is real and what is simulated (short version).** Real and verified offline: all **36 MCP tools**, the MCP `2025-11-25` Streamable HTTP handshake, per-tool RBAC (`viewer`/`operator`/`reviewer`/`admin`), the SHA-256 leaf and binary Merkle-root/inclusion-proof computation, tamper detection, the declarative Policy Engine, and the hash-chained HMAC/KMS audit log; `python mcp_server.py --selftest` exercises these with no AWS account. Simulated by default: the knowledge graph is an in-memory property graph with a local openCypher evaluator (not Neptune), the underwriting agent uses a deterministic Basel II risk formula (not Bedrock), and the Alexa+ experience is a web-app simulation with browser text-to-speech, not a deployed Alexa skill. The Neptune and Bedrock code paths (`neptunedata` and `bedrock-runtime` Converse) are written but have **not yet been run end to end against real AWS**; only queries routed through `execute_open_cypher` / `execute_gremlin` and bundle persistence are wired to Neptune. Every response labels its mode (`LIVE_AWS_*` vs `OFFLINE_*`) so a fallback is never presented as a cloud call.

To ensure complete transparency for judges and reviewers, every component in this repository explicitly reports its active execution mode in both API responses and UI badges—never silently mislabeling an offline fallback as a live cloud call:

| Component | Live AWS Mode (When Deployed / Credentials Set) | Offline / Local Mode (Zero-Config Default) | How It Is Labeled in UI & JSON |
| :--- | :--- | :--- | :--- |
| **MCP Server (`mcp_server.py`)** | Runs **FastMCP** (`transport="streamable-http"`) on `:8000/mcp` implementing **MCP Spec `2025-11-25`** (`initialize`, `notifications/initialized` -> `202`, `tools/list` with JSON Schemas, `tools/call`). | When viewed inside an isolated preview iframe without `localhost:8000`, uses the embedded browser MCP engine; when `python mcp_server.py` is running locally, uses **Live HTTP MCP (`:8000/mcp`)**. | Header badge reads **`Live HTTP MCP (2025-11-25)`** when connected to `:8000/mcp`, or **`In-Browser MCP Engine`** when offline. |
| **Knowledge Graph** | Queries **Amazon Neptune Serverless** (`db.serverless`, Engine `1.4.8.0`) over HTTPS `:8182` via `boto3.client('neptunedata').execute_open_cypher_query(...)`. | Offline mode uses an **in-memory property graph** with the exact same 14 MCP tools and a local `openCypher` pattern evaluator (`MATCH`, `WHERE`, `*1..k` path hops). | JSON field `neptune_execution.mode` reports **`LIVE_AWS_NEPTUNE`** or **`OFFLINE_IN_MEMORY_GRAPH`**. |
| **Decision Underwriting Agent** | Calls **Amazon Bedrock Converse API** (`boto3.client('bedrock-runtime').converse(...)`), trying `global.anthropic.claude-haiku-4-5-20251001-v1:0`, `apac.amazon.nova-pro-v1:0`, `global.amazon.nova-2-lite-v1:0`, and `in.anthropic.claude-sonnet-5`. | Without AWS credentials, uses a deterministic weighted risk formula ($0.55 \cdot \text{DTI} + 0.45 \cdot \text{Util}$) and writes the same provenance subgraph. (Set `STRICT_AWS_MODE=true` to disable fallback.) | JSON field `bedrock_execution_mode` and UI badge report **`LIVE_AWS_BEDROCK_CONVERSE`** or **`OFFLINE_DETERMINISTIC_FALLBACK`**. |
| **Alexa+ Voice Experience** | Includes `alexa_plus_mcp_config.json` to bind an Alexa+ Agent Skill to the `/mcp` endpoint. | Uses the declared **Simulated Alexa+ Voice Experience (Web App Track)** in `index.html`, calling `handle_alexa_plus_intent` over MCP and speaking `<speak>` SSML via Web Speech TTS. | Panel header and JSON `mode` explicitly read **`SIMULATED_ALEXA_PLUS_WEB_APP`**. |
| **SHA-256 Merkle Verification** | Computes real **64-character hexadecimal SHA-256 digests** (`hashlib.sha256` in Python and byte-identical SHA-256 in JS) over canonical JSON in all modes. | Byte-identical 64-character SHA-256 leaf and Merkle root verification with live tamper-and-fail detection. | Displays full 64-char stored vs. recomputed hashes; turns red (`✕ TAMPER DETECTED`) when evidence is edited. |

## 3. System Architecture

```
+-----------------------------------------------------------------------------------+
|               Auditor / SRE / Risk Officer Web Workbench (index.html)             |
|   • Interactive SVG Graph Canvas      • Live SHA-256 Tamper-and-Fail Demo         |
|   • Simulated Alexa+ Voice Console    • One-Click Forensic JSON Report Exporter   |
+-----------------------------------------+-----------------------------------------+
                                          |
                                          | HTTP JSON-RPC 2.0 / SSE (POST /mcp)
                                          | Header: MCP-Protocol-Version: 2025-11-25
                                          | Header: Mcp-Session-Id: sess-xxxx
                                          v
+-----------------------------------------------------------------------------------+
|          Decision Archaeology FastMCP Server (mcp_server.py • Port 8000)          |
|   • Default: FastMCP(stateless_http=True).run(transport="streamable-http")        |
|   • Spec 2025-11-25 Handshake + 14 Registered Tools with JSON Schema inputSchema  |
|   • Companion UI Server on Port 8080 (or combined on Port 8000 via --combined-http)|
+-------------------+-------------------------------------------+-------------------+
                    |                                           |
                    | boto3.client("bedrock-runtime")           | boto3.client("neptunedata")
                    | .converse() (or Offline Fallback)         | HTTPS :8182 (or Offline Graph)
                    v                                           v
+---------------------------------------+   +---------------------------------------+
|     Amazon Bedrock Foundation Models  |   |   Amazon Neptune Serverless Cluster   |
|  • Claude 3.7 Sonnet / 3.5 Sonnet     |   |  • Engine 1.4.8.0 (1.0 - 8.0 NCUs)    |
|  • Amazon Nova Pro                    |   |  • Least-Privilege SG (:8182 Ingress) |
|  • Writes self-explaining :Decision   |   |  • Seeded via seed_neptune.cypher     |
+---------------------------------------+   +---------------------------------------+
```

## 4. Amazon Neptune Knowledge Graph Ontology

Every autonomous decision is represented as a directed provenance subgraph with six vertex labels and six directed edge types:

| Vertex Label | Key Properties | Description |
| :--- | :--- | :--- |
| `:Decision` | `id`, `entity_name`, `title`, `outcome`, `risk_tier`, `confidence`, `observed_metric`, `sha256`, `timestamp` | Root decision artifact anchoring the 64-character SHA-256 Merkle root |
| `:AgentRun` | `id`, `agent_id`, `model`, `execution_mode`, `session_id`, `latency_ms` | Specific agent invocation and model execution mode metadata |
| `:PolicyRule` | `id`, `name`, `version`, `framework`, `threshold`, `mandatory_hitl` | Operational policy threshold evaluated during decision execution |
| `:HumanApproval` | `id`, `reviewer`, `status`, `signed_at` | Human-in-the-loop sign-off vertex |
| `:Evidence` | `id`, `summary`, `metric_score`, `causal_weight`, `freshness_sec`, `digest` | Extracted metric or anomaly claim with its own 64-char SHA-256 leaf `digest` |
| `:DataSource` | `id`, `provider`, `sla_ttl_sec`, `trust_weight`, `region`, `status` | Upstream database, telemetry stream, or commercial bureau API |

### Directed Provenance Edges (Isolated Per-Decision DAG)

* `(Decision)-[:PRODUCED_BY]->(AgentRun)`
* `(Decision)-[:GOVERNED_BY]->(PolicyRule)`
* `(Decision)-[:AUTHORIZED_BY]->(HumanApproval)`
* `(AgentRun)-[:DERIVED_FROM]->(Evidence)`
* `(Evidence)-[:EVALUATED_UNDER]->(PolicyRule)`
* `(Evidence)-[:SOURCED_FROM]->(DataSource)`

## 5. FastMCP Server Tools Reference (`mcp_server.py` — Spec `2025-11-25`)

| # | Tool Name | Purpose |
| :--- | :--- | :--- |
| 1 | `trace_decision_lineage` | Traverses `MATCH path = (d:Decision {id: $id})-[*1..k]->(n)`, returns vertices/edges, and verifies the 64-char SHA-256 Merkle root against all `:Evidence` leaf digests. |
| 2 | `tamper_evidence_property` | Mutates an `:Evidence` vertex's `metric_score` or `summary` in-place *without* re-signing the Decision hash so auditors can see SHA-256 verification fail visibly. |
| 3 | `restore_tampered_evidence` | Restores modified evidence vertices back to their original cryptographically signed values. |
| 4 | `analyze_counterfactual_impact` | Multi-factor counterfactual simulator that propagates evidence causal weights (weights), source revocation (revoked or not), and SLA freshness across graph edges. |
| 5 | `run_live_bedrock_decision_agent` | Calls Amazon Bedrock Converse API (or offline deterministic fallback), makes an underwriting decision, writes its own provenance subgraph, and explains itself. |
| 6 | `handle_alexa_plus_intent` | Powers the **Simulated Alexa+ Voice Experience** (*"Alexa, why did you freeze the Acme credit line?"*), returning spoken SSML and highlighted graph vertices. |
| 7 | `verify_decision_compliance` | Evaluates 4 technical provenance graph invariants (`SHA256_MERKLE_HASH_INTEGRITY`, `HUMAN_APPROVAL_VERTEX_CHECK`, `DATASOURCE_TTL_FRESHNESS`, `CONFIDENCE_THRESHOLD_FLOOR`). |
| 8 | `query_knowledge_graph` | Executes read-only `openCypher` or `Gremlin` queries with regex guardrails blocking mutation clauses (`CREATE`, `MERGE`, `DELETE`, `SET`, `DROP`). |
| 9 | `record_decision_artifact` | Writes a new `:Decision` subgraph into Neptune and computes its 64-char SHA-256 Merkle root. |
| 10 | `search_decisions_by_context` | Searches historical `:Decision` vertices by `agent_id`, `policy_id`, `risk_tier`, or `keyword`. |
| 11 | `export_audit_report_json` | Generates the complete downloadable forensic JSON bundle (`DECISION_ARCHAEOLOGY_FORENSIC_BUNDLE`). |
| 12 | `generate_decision_summary` | Plain-language summary of a decision for an executive, auditor or engineer audience. Uses Bedrock Converse when credentials exist, otherwise a deterministic template labelled `OFFLINE_DETERMINISTIC_FALLBACK`. |
| 13 | `blast_radius_analysis` | Finds every decision whose `:Evidence` is `SOURCED_FROM` a given `:DataSource` and reports whether each outcome would change if the source were revoked. |
| 14 | `get_audit_log` | Returns the hash-chained chain-of-custody log (tamper, restore, record, agent run) with `chain_valid` recomputed from scratch. |

## 6. 60-Second Zero-Config Quickstart (No AWS Required)

```bash
pip install -r requirements.txt   # pins mcp>=1.23,<2

# 1. Run all 24 offline self-tests
python mcp_server.py --selftest

# 2. Start the server in local --dev mode (auto-sets MCP_AUTH_TOKEN=dev-local-token)
python mcp_server.py --combined-http --dev
```

Open **`http://127.0.0.1:8000/`** (3D Architectural Visualizer), **`http://127.0.0.1:8000/index.html`** (Full Workbench), or **`http://127.0.0.1:8000/graph`** (Graph Browser) and connect with token `dev-local-token` (or pass `--dev` without `--combined-http` to use FastMCP on `:8000/mcp` + UI on `:8080`).

A live static preview (using the embedded in-browser MCP engine) is also deployed on Vercel at **`https://decision-archaeology-agent.vercel.app/`**.

For production or **Live AWS Neptune Serverless + Bedrock** setup, see [`docs/AWS_SETUP.md`](docs/AWS_SETUP.md).

### Verify with the Official `mcp` Python Client

```python
import asyncio
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

async def verify_mcp_server():
    mcp_url = "http://localhost:8000/mcp"
    headers = {"MCP-Protocol-Version": "2025-11-25"}
    async with streamablehttp_client(mcp_url, headers=headers, timeout=30) as (read_stream, write_stream, _):
        async with ClientSession(read_stream, write_stream) as session:
            init = await session.initialize()
            print("Negotiated Protocol Version:", init.protocolVersion)

            tools = await session.list_tools()
            print(f"Discovered {len(tools.tools)} MCP Tools:", [t.name for t in tools.tools])

            # 1. Verify intact SHA-256 Merkle lineage
            res = await session.call_tool("trace_decision_lineage", {"decision_id": "DEC-2026-089", "max_hops": 4})
            print("Lineage Response:", res.content[0].text[:240])

            # 2. Trigger tamper-and-fail demo via MCP
            await session.call_tool("tamper_evidence_property", {"evidence_id": "EV-9910", "new_metric_score": 0.25})
            tampered = await session.call_tool("trace_decision_lineage", {"decision_id": "DEC-2026-089", "max_hops": 4})
            print("Tampered Check:", tampered.content[0].text[:240])

            # 3. Restore original evidence
            await session.call_tool("restore_tampered_evidence", {"decision_id": "DEC-2026-089"})

asyncio.run(verify_mcp_server())
```

## 7. Deploying Live Amazon Neptune & Bedrock

Live AWS setup is optional and documented in [`docs/AWS_SETUP.md`](docs/AWS_SETUP.md). Set `NEPTUNE_ENDPOINT` and `STRICT_AWS_MODE=true` when running against a live VPC Neptune Serverless cluster and Bedrock models.

## 8. Summary of Product Feedback & Friction Log (`PRODUCT_FEEDBACK.md`)

Full details are in [`PRODUCT_FEEDBACK.md`](./PRODUCT_FEEDBACK.md). Key highlights:
1. **MCP Protocol Version Negotiation (`2025-03-26` vs. `2025-11-25`):** Clients and SDK versions send different protocol versions; the server pins `2025-11-25` and negotiates down to `2025-06-18` / `2025-03-26` when a client asks for an older one.
2. **Neptune Serverless VPC Reachability from AgentCore MicroVMs:** Neptune endpoints are VPC-only (`:8182`); adding a single CLI flag in `@aws/agentcore` to attach the microVM Security Group (`ClientSecurityGroupId`) to Neptune's inbound `8182` rule would streamline setup.
3. **FastMCP is not browser-ready by default:** CORS preflight returned `405`, there was no `/health` route, and responses were SSE. Fixed with `CORSMiddleware`, a custom `/health` route, and `json_response=True`.
5. **`mcp>=1.8.0` now resolves to mcp 2.x (FastMCP renamed):** pinned `mcp>=1.23,<2`.
4. **Local Alexa+ MCP CLI Simulator:** A local CLI test harness (`alexa-plus mcp test --endpoint ...`) would make testing voice utterances against local MCP servers much faster prior to skill deployment.

## 9. Failure Modes, Recovery, ADRs & Limitations

- **Failure Modes & Recovery:** See [`docs/FAILURE_MODES_AND_RECOVERY.md`](docs/FAILURE_MODES_AND_RECOVERY.md) for symptoms, root causes, and recovery procedures (tamper detection, audit chain corruption, Neptune VPC `:8182` timeouts, Bedrock throttling, `401`/`403` RBAC errors, `mcp 2.x` SDK mismatch, and Policy Engine violations).
- **Architecture Decision Records:** See [`docs/ADR.md`](docs/ADR.md) for concise design notes on dual-mode execution, SHA-256 Merkle provenance, modular package layout, MCP `2025-11-25` transport, and the Policy Engine.

### Limitations & Known Issues
- **Live AWS End-to-End Verification:** `neptunedata` and `bedrock-runtime` paths are implemented and unit-tested with mocks, but require an active AWS VPC + Neptune Serverless cluster (`:8182`) and Bedrock model access for live end-to-end execution.
- **Local openCypher Evaluator Scope:** The offline evaluator supports `MATCH` node/property filters, `*1..k` path traversals, and `LIMIT`; complex aggregations (`COUNT`, `GROUP BY`, `OPTIONAL MATCH`) require a live Neptune cluster.
- **Alexa+ Experience:** Runs as a declared Web App simulation (`SIMULATED_ALEXA_PLUS_WEB_APP`) using Web Speech TTS unless bound to an Alexa+ Developer Preview skill via `alexa_plus_mcp_config.json`.
- **Single-Node Disk Persistence:** Offline custom decisions (`data/custom_decisions.json`), policies (`data/policies.json`), and audit logs (`data/audit_log.jsonl`) are local-disk stores; multi-replica deployments should use Neptune + KMS.

## 10. Repository File Manifest

* `mcp_server.py` — Thin CLI entrypoint (`--selftest`, `--combined-http`, or FastMCP + UI) delegating to `archaeology/`
* `archaeology/` — Modular server package: `config.py`, `auth.py`, `crypto.py`, `graph.py`, `storage.py`, `policy.py`, `integrations.py` (GitHub, Slack, Linear, Jira, Notion), `tools/` (`core.py`, `graph_query.py`, `imports.py`, `admin.py`, `registry.py` — 36 MCP tools), `http_server.py`, and `selftest.py`
* `landing.html`, `index.html` & `graph.html` — 3D Architectural Provenance Visualizer (`/`), Full Workbench (`/index.html`), and Graph Browser (`/graph` with Counterfactual Visual Diff, Policy Check, Portable Trace + Merkle Export, and Reset Demo)
* `static/` — Frontend assets (`css/styles.css`, `js/workbench.js`, `js/features.js`, `js/tailwindcss.js`, `favicon.svg`)
* `vercel.json` & `.vercelignore` — Static Vercel deployment configuration and route rewrites
* `tests/` — Integration & contract test suite (`python -m unittest discover -s tests`)
* `docs/FAILURE_MODES_AND_RECOVERY.md` & `docs/ADR.md` — Operational recovery guide and Architecture Decision Records
* `deploy_and_seed_neptune.py` — Amazon Neptune Serverless seeding script and CloudFormation generator
* `seed_neptune.cypher` — 52 standalone `openCypher` `MERGE` statements with 64-char SHA-256 hashes
* `neptune-serverless-stack.yaml` — Least-privilege CloudFormation template (`ClientSecurityGroupId` ingress on `:8182`)
* `alexa_plus_mcp_config.json` — Alexa+ MCP skill connector configuration & web simulation mapping
* `PRODUCT_FEEDBACK.md` — Detailed AWS & Alexa+ developer friction log and recommendations
* `LICENSE` — MIT License
* `Dockerfile` & `requirements.txt` — Container build files for Amazon Bedrock AgentCore Runtime
