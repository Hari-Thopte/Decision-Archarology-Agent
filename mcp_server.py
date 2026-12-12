#!/usr/bin/env python3
"""
Decision Archaeology Agent — Spec-Compliant FastMCP Server (MCP 2025-11-25)
===========================================================================
Thin entrypoint delegating to the modular `archaeology` package:
  - `archaeology.config`: Environment, AWS/Neptune/Bedrock config, FastMCP instance
  - `archaeology.auth`: Bearer/x-api-key auth, per-tool RBAC, KMS/HMAC secret loading
  - `archaeology.crypto`: SHA-256 Merkle trees, inclusion proofs, hash-chained audit log
  - `archaeology.graph`: openCypher evaluator, BFS subgraph extraction, mutation guardrails
  - `archaeology.storage`: NeptuneArchaeologyStore (Live Neptune + Offline In-Memory)
  - `archaeology.policy`: Declarative Policy Engine for flagging constraint violations
  - `archaeology.integrations`: GitHub, Slack, Linear, Jira, and Notion connectors
  - `archaeology.tools`: 36 MCP 2025-11-25 tools, resources, and prompts
  - `archaeology.http_server`: Streamable HTTP & FastMCP server
  - `archaeology.selftest`: 24-check self-test suite (`--selftest`)
"""

from __future__ import annotations

import sys

from archaeology.auth import MCP_AUTH_TOKEN, RBAC_TOKENS, TOOL_ROLES, VALID_ROLES
from archaeology.config import (
    ALLOWED_ORIGINS,
    AWS_REGION,
    BEDROCK_MODEL_CANDIDATES,
    HAS_FASTMCP,
    MCP_PROTOCOL_VERSION,
    NEPTUNE_ENDPOINT,
    STRICT_AWS_MODE,
    STRICT_NEPTUNE_MODE,
    SUPPORTED_PROTOCOL_VERSIONS,
    mcp,
)
from archaeology.crypto import (
    compute_decision_merkle_sha256,
    compute_evidence_digest,
    generate_merkle_inclusion_proof,
    sha256_hex,
    verify_audit_log_integrity,
    verify_merkle_inclusion_proof_path,
)
from archaeology.http_server import SpecCompliantMCP2025Handler, run_server
from archaeology.selftest import _run_selftest
from archaeology.storage import NeptuneArchaeologyStore, graph_store
from archaeology.tools import TOOL_REGISTRY, TOOL_SCHEMAS

__all__ = [
    "ALLOWED_ORIGINS",
    "AWS_REGION",
    "BEDROCK_MODEL_CANDIDATES",
    "HAS_FASTMCP",
    "MCP_AUTH_TOKEN",
    "MCP_PROTOCOL_VERSION",
    "NEPTUNE_ENDPOINT",
    "NeptuneArchaeologyStore",
    "RBAC_TOKENS",
    "STRICT_AWS_MODE",
    "STRICT_NEPTUNE_MODE",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "SpecCompliantMCP2025Handler",
    "TOOL_REGISTRY",
    "TOOL_ROLES",
    "TOOL_SCHEMAS",
    "VALID_ROLES",
    "_run_selftest",
    "compute_decision_merkle_sha256",
    "compute_evidence_digest",
    "generate_merkle_inclusion_proof",
    "graph_store",
    "mcp",
    "run_server",
    "sha256_hex",
    "verify_audit_log_integrity",
    "verify_merkle_inclusion_proof_path",
]

if __name__ == "__main__":
    if "--selftest" in sys.argv:
        _run_selftest()
    else:
        run_server(sys.argv)
