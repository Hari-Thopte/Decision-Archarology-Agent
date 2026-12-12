# Architecture Decision Records (ADR)

One-page design notes for **Decision Archaeology Agent**.

---

## ADR-001: Dual-Mode Graph & Agent Execution (`OFFLINE_*` vs `LIVE_AWS_*`)
- **Context:** Reviewers, CI pipelines, and local developers often lack live AWS VPC access to Amazon Neptune (`:8182`) or Bedrock credentials, while production deployments require real AWS services.
- **Decision:** Implement an explicit dual-mode architecture (`archaeology/storage.py`, `archaeology/tools.py`) where every response and UI badge explicitly labels its execution mode (`LIVE_AWS_NEPTUNE` vs `OFFLINE_IN_MEMORY_GRAPH`, `LIVE_AWS_BEDROCK_CONVERSE` vs `OFFLINE_DETERMINISTIC_FALLBACK`), and provide `STRICT_AWS_MODE=true` to disable fallbacks in production.
- **Consequences:** Zero-config local quickstart and deterministic CI (`--selftest`), with zero ambiguity about whether a result came from AWS or local evaluation.

## ADR-002: SHA-256 Binary Merkle Tree + Hash-Chained Audit Log
- **Context:** Flat logs can be silently edited after an incident. Auditors need cryptographic proof that evidence payloads and policy thresholds match the decision recorded at execution time.
- **Decision:** Anchor every `:Decision` with a 64-char SHA-256 Merkle root over canonical JSON (`archaeology/crypto.py`), generate RFC 6962-style binary Merkle inclusion proofs (`export_portable_decision_trace`), and maintain a thread-safe, hash-chained `audit_log.jsonl` signed via AWS KMS or HMAC-SHA256.
- **Consequences:** Any post-hoc mutation of an `:Evidence` vertex or audit log entry (deletion, reordering, truncation, payload edit) is deterministically detected.

## ADR-003: Modular Package Split (`archaeology/`)
- **Context:** `mcp_server.py` had grown to 5,200+ lines mixing config, auth, crypto, graph evaluation, storage, tools, HTTP transport, and selftests.
- **Decision:** Split into focused modules (`config.py`, `auth.py`, `crypto.py`, `graph.py`, `storage.py`, `policy.py`, `integrations.py`, `tools.py`, `http_server.py`, `selftest.py`) while keeping `mcp_server.py` as a thin entrypoint re-exporting public symbols.
- **Consequences:** Cleaner separation of concerns, easier unit/contract testing, and backward compatibility for existing CLI invocations (`python mcp_server.py --selftest`).

## ADR-004: MCP `2025-11-25` Streamable HTTP with `json_response=True`
- **Context:** Browser workbenches (`index.html`, `graph.html`) use `fetch().json()`, whereas default FastMCP SSE responses and missing CORS/health routes broke browser clients.
- **Decision:** Pin `mcp[cli]>=1.23,<2`, configure `json_response=True`, expose `/health`, wrap with CORS + RBAC middleware, and maintain `SpecCompliantMCP2025Handler` as a zero-dependency `--combined-http` fallback.
- **Consequences:** Works identically with official MCP Python clients and browser UIs.

## ADR-005: Declarative Policy Engine (`archaeology/policy.py`)
- **Context:** Technical provenance checks alone did not let operators express custom governance constraints (e.g., `Decision.confidence >= 0.97`).
- **Decision:** Add a declarative policy engine evaluating built-in invariants (Merkle integrity, mandatory HITL, confidence floor, SLA TTL, source status) plus runtime-registered custom constraints persisted to `data/policies.json`.
- **Consequences:** Decisions violating stated constraints are automatically flagged with severity and remediation guidance.
