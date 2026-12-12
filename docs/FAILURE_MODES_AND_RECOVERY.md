# Failure Modes & Recovery Guide

This document describes the known failure modes of the **Decision Archaeology Agent**, how each failure surfaces in logs/API responses/UI, and exact recovery steps.

---

## 1. Cryptographic Tamper Detected (Merkle Root Mismatch)

- **Symptom:** `trace_decision_lineage` returns `cryptographic_provenance.integrity_verified: false` with non-empty `tampered_evidence_vertex_ids`. UI badge turns red (`Merkle: MISMATCH` / `TAMPER DETECTED`). `scan_invalidated_decisions_alert` emits a `CRITICAL` alert.
- **Root Cause:** An `:Evidence` vertex's `metric_score` or `summary` was modified without re-signing the `:Decision` Merkle root (either via `tamper_evidence_property` demo or unauthorized database mutation).
- **Recovery:**
  1. Inspect the audit trail via `get_audit_log` or `get_decision_timeline` to see who/what modified the vertex.
  2. For demo/simulation recovery: invoke `restore_tampered_evidence(decision_id="ALL")` (requires `admin` role) or click **Reset Demo** in the UI.
  3. For production incidents: freeze downstream automated actions, export the forensic evidence via `export_portable_decision_trace`, and re-ingest verified data from the upstream `:DataSource`.

## 2. Audit Log Chain or Signature Failure

- **Symptom:** `get_audit_log` returns `chain_valid: false`, `signatures_valid: false`, and a list of `violations` (e.g., `Sequence anomaly`, `Broken hash chain`, `Entry hash mismatch`, or `HMAC-SHA256 signature mismatch`).
- **Root Cause:**
  - `data/audit_log.jsonl` was truncated, reordered, or edited manually.
  - `AUDIT_HMAC_SECRET` or `KMS_KEY_ID` changed between server restarts without rotating/re-anchoring.
- **Recovery:**
  1. Restore `AUDIT_HMAC_SECRET` (or `KMS_KEY_ID` + `AUDIT_HMAC_SECRET_ENCRYPTED`) to the exact key that signed the existing log.
  2. If the file was corrupted or truncated, restore `data/audit_log.jsonl` from backup, or archive the corrupted log and start a fresh chain.

## 3. Amazon Neptune Unreachable / VPC Timeout (`:8182`)

- **Symptom:** Warning `Neptune query failed (...); using offline in-memory graph` in offline-fallback mode, or `RuntimeError: STRICT_AWS_MODE enabled and Amazon Neptune query failed` when `STRICT_AWS_MODE=true`.
- **Root Cause:** Neptune Serverless clusters are VPC-private on port `8182`. Local machines or microVMs outside the VPC cannot reach `NEPTUNE_ENDPOINT`.
- **Recovery:**
  1. **Local Development:** Unset `NEPTUNE_ENDPOINT` and `STRICT_AWS_MODE` to run cleanly in `OFFLINE_IN_MEMORY_GRAPH` mode.
  2. **Live AWS:** Verify the client Security Group is attached to Neptune's inbound `:8182` rule (`ClientSecurityGroupId` in `neptune-serverless-stack.yaml`), or open an SSH bastion/VPN tunnel to the VPC.
  3. Verify IAM permissions (`neptune-db:ReadDataViaQuery`, `neptune-db:WriteDataViaQuery`).

## 4. Amazon Bedrock Throttling / Model Access Denied

- **Symptom:** Warning `Bedrock candidate <model_id> failed (...)`. If all 3 candidates (`claude-3-7-sonnet`, `claude-3-5-sonnet`, `nova-pro`) fail:
  - With `STRICT_AWS_MODE=false` (default): falls back to `OFFLINE_DETERMINISTIC_FALLBACK` (Basel II CRE20 formula).
  - With `STRICT_AWS_MODE=true`: raises `RuntimeError`.
- **Recovery:**
  1. Enable model access for Claude 3.7 Sonnet / 3.5 Sonnet / Amazon Nova Pro in the Amazon Bedrock console for `AWS_REGION`.
  2. Verify `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` or IAM role has `bedrock:InvokeModel`.
  3. Override the primary model via `BEDROCK_MODEL_ID` if needed.

## 5. Authentication (`401`) & RBAC (`403`) Errors

- **Symptom:**
  - `401 Unauthorized (-32001)` on `/mcp` calls.
  - `403 Forbidden (-32003)`: `role '<role>' is not authorized to invoke '<tool>'`.
  - Server refuses to start: `FATAL: MCP_AUTH_TOKEN environment variable is required`.
- **Recovery:**
  1. Set `MCP_AUTH_TOKEN` before starting `mcp_server.py`.
  2. Ensure the UI or client sends `Authorization: Bearer <token>` or `x-api-key: <token>`.
  3. Use a token mapped to the required role (`viewer` < `operator` < `reviewer` < `admin`) via `MCP_VIEWER_TOKEN`, `MCP_OPERATOR_TOKEN`, `MCP_REVIEWER_TOKEN`, `MCP_ADMIN_TOKEN`, or `MCP_RBAC_TOKENS`.

## 6. `FastMCP` Import Error (`mcp 2.x` vs `1.x`)

- **Symptom:** Startup warning: `FastMCP not importable (No module named 'mcp.server.fastmcp'...)`. Server falls back to the built-in `SpecCompliantMCP2025Handler`.
- **Root Cause:** `mcp>=2.0` renamed `FastMCP` to `MCPServer`.
- **Recovery:** Pin `pip install "mcp[cli]>=1.23,<2"` (already pinned in `requirements.txt`), or run with `--combined-http` to use the built-in MCP `2025-11-25` server intentionally.

## 7. Policy Engine Constraint Violations (`VIOLATIONS_FLAGGED`)

- **Symptom:** `evaluate_policy_constraints` returns `status: "VIOLATIONS_FLAGGED"` with `CRITICAL`/`HIGH`/`MEDIUM` violations (e.g., missing HITL approval, stale evidence TTL, revoked DataSource, or custom rule breach).
- **Recovery:**
  - Missing HITL approval: record a reviewer sign-off using `record_human_override` (requires `reviewer` or `admin` role).
  - Stale/revoked DataSource: run `blast_radius_analysis` to identify all affected decisions and re-run with fresh telemetry.
