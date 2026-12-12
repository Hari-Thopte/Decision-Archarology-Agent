"""Authentication, RBAC role resolution, and audit HMAC secret loading."""

from __future__ import annotations

import hmac
import json
import os
from typing import Any, Dict, Optional, Set

from archaeology.config import KMS_KEY_ID, logger


def _load_audit_hmac_secret() -> str:
    """Load the audit HMAC secret from KMS or environment."""
    if KMS_KEY_ID:
        try:
            import boto3  # type: ignore[import-untyped]

            kms = boto3.client("kms")
            response = kms.decrypt(
                CiphertextBlob=bytes.fromhex(os.getenv("AUDIT_HMAC_SECRET_ENCRYPTED", ""))
            )
            return response["Plaintext"].decode("utf-8")
        except Exception as exc:
            logger.error("Failed to retrieve audit secret from KMS: %s", exc)
            raise RuntimeError("Unable to obtain audit HMAC secret from KMS")
    secret = os.getenv("AUDIT_HMAC_SECRET")
    if not secret:
        if os.getenv("ENVIRONMENT", "development").lower() != "production":
            return "decision-archaeology-audit-master-secret-2026"
        raise RuntimeError("AUDIT_HMAC_SECRET environment variable is required in production")
    return secret


AUDIT_HMAC_SECRET = _load_audit_hmac_secret()
MCP_AUTH_TOKEN = os.getenv("MCP_AUTH_TOKEN", "").strip()

VALID_ROLES: Set[str] = {"viewer", "operator", "reviewer", "admin"}

TOOL_ROLES: Dict[str, Set[str]] = {
    # Read-only / Audit / Inspection tools
    "trace_decision_lineage": {"viewer", "operator", "reviewer", "admin"},
    "analyze_counterfactual_impact": {"viewer", "operator", "reviewer", "admin"},
    "verify_decision_compliance": {"viewer", "operator", "reviewer", "admin"},
    "query_knowledge_graph": {"viewer", "operator", "reviewer", "admin"},
    "search_decisions_by_context": {"viewer", "operator", "reviewer", "admin"},
    "export_audit_report_json": {"viewer", "operator", "reviewer", "admin"},
    "export_portable_decision_trace": {"viewer", "operator", "reviewer", "admin"},
    "generate_decision_summary": {"viewer", "operator", "reviewer", "admin"},
    "blast_radius_analysis": {"viewer", "operator", "reviewer", "admin"},
    "get_audit_log": {"viewer", "operator", "reviewer", "admin"},
    "get_merkle_inclusion_proof": {"viewer", "operator", "reviewer", "admin"},
    "verify_merkle_inclusion_proof": {"viewer", "operator", "reviewer", "admin"},
    "verify_audit_signature": {"viewer", "operator", "reviewer", "admin"},
    "diff_two_decisions": {"viewer", "operator", "reviewer", "admin"},
    "time_travel_graph_query": {"viewer", "operator", "reviewer", "admin"},
    "reconstruct_decision_from_provenance": {"viewer", "operator", "reviewer", "admin"},
    "get_decision_timeline": {"viewer", "operator", "reviewer", "admin"},
    "compare_counterfactual_decision": {"viewer", "operator", "reviewer", "admin"},
    "compare_policy_versions": {"viewer", "operator", "reviewer", "admin"},
    "export_audit_verification_report": {"viewer", "operator", "reviewer", "admin"},
    "scan_invalidated_decisions_alert": {"viewer", "operator", "reviewer", "admin"},
    "replay_historical_decision": {"viewer", "operator", "reviewer", "admin"},
    "evaluate_policy_constraints": {"viewer", "operator", "reviewer", "admin"},
    # Operator tools (agent execution, ingestion, external import)
    "run_live_bedrock_decision_agent": {"operator", "reviewer", "admin"},
    "handle_alexa_plus_intent": {"operator", "reviewer", "admin"},
    "record_decision_artifact": {"operator", "reviewer", "admin"},
    "ingest_opentelemetry_trace": {"operator", "reviewer", "admin"},
    "import_github_decision": {"operator", "reviewer", "admin"},
    "import_slack_decision": {"operator", "reviewer", "admin"},
    "import_linear_decision": {"operator", "reviewer", "admin"},
    "import_jira_decision": {"operator", "reviewer", "admin"},
    "import_notion_decision": {"operator", "reviewer", "admin"},
    # Reviewer tools (HITL approvals & overrides & policy registration)
    "record_human_override": {"reviewer", "admin"},
    "register_policy_constraint": {"reviewer", "admin"},
    # Admin-only tools (tamper simulation & evidence restoration)
    "tamper_evidence_property": {"admin"},
    "restore_tampered_evidence": {"admin"},
}


def _load_rbac_tokens() -> Dict[str, str]:
    """Loads role-mapped bearer tokens from environment variables."""
    tokens: Dict[str, str] = {}
    for role_name, env_key in (
        ("viewer", "MCP_VIEWER_TOKEN"),
        ("operator", "MCP_OPERATOR_TOKEN"),
        ("reviewer", "MCP_REVIEWER_TOKEN"),
        ("admin", "MCP_ADMIN_TOKEN"),
    ):
        val = os.getenv(env_key, "").strip()
        if val:
            tokens[val] = role_name

    raw_rbac = os.getenv("MCP_RBAC_TOKENS", "").strip()
    if raw_rbac:
        if raw_rbac.startswith("{"):
            try:
                parsed = json.loads(raw_rbac)
                if isinstance(parsed, dict):
                    for tok, role in parsed.items():
                        r = str(role).strip().lower()
                        if str(tok).strip() and r in VALID_ROLES:
                            tokens[str(tok).strip()] = r
            except Exception as exc:
                logger.warning("Failed to parse MCP_RBAC_TOKENS JSON: %s", exc)
        else:
            for item in raw_rbac.split(","):
                if ":" in item:
                    tok, role = item.split(":", 1)
                    r = role.strip().lower()
                    if tok.strip() and r in VALID_ROLES:
                        tokens[tok.strip()] = r
    return tokens


RBAC_TOKENS: Dict[str, str] = _load_rbac_tokens()


def _extract_bearer_or_api_key(headers: Any) -> str:
    auth_header = headers.get("Authorization", "") or headers.get("authorization", "")
    api_key_header = headers.get("x-api-key", "") or headers.get("X-API-Key", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    if api_key_header:
        return api_key_header.strip()
    return ""


def _resolve_auth_role(headers: Any) -> Optional[str]:
    """Validates Bearer token or x-api-key and returns the authenticated RBAC role, or None."""
    presented = _extract_bearer_or_api_key(headers)
    if not presented:
        return None
    if MCP_AUTH_TOKEN and hmac.compare_digest(presented, MCP_AUTH_TOKEN):
        default_role = os.getenv("MCP_AUTH_ROLE", "admin").strip().lower()
        return default_role if default_role in VALID_ROLES else "admin"
    for tok, role in RBAC_TOKENS.items():
        if hmac.compare_digest(presented, tok):
            return role
    return None


def _is_authenticated_headers(headers: Any) -> bool:
    """Validates Bearer token or x-api-key against required MCP_AUTH_TOKEN or RBAC_TOKENS. Never fails open."""
    return _resolve_auth_role(headers) is not None


def _is_tool_authorized(role: Optional[str], tool_name: str) -> bool:
    """Checks whether `role` is permitted to invoke `tool_name` (fail-closed to admin-only)."""
    if not role or role not in VALID_ROLES:
        return False
    allowed = TOOL_ROLES.get(tool_name, {"admin"})
    return role in allowed
