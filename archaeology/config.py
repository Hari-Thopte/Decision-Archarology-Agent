"""Configuration, environment loading, and shared constants for Decision Archaeology Agent."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Automatically load environment variables from .env file if present
_env_file = PROJECT_ROOT / ".env"
if _env_file.exists():
    try:
        with open(_env_file, "r", encoding="utf-8") as _f:
            for _line in _f:
                _line = _line.strip()
                if _line and not _line.startswith("#") and "=" in _line:
                    _k, _v = _line.split("=", 1)
                    _k = _k.strip()
                    _v = _v.strip().strip('"').strip("'")
                    if _k and _k not in os.environ:
                        os.environ[_k] = _v
    except Exception:
        pass

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:
    boto3 = None  # type: ignore[assignment]
    Config = None  # type: ignore[assignment]
    BotoCoreError = Exception  # type: ignore[assignment,misc]
    ClientError = Exception  # type: ignore[assignment,misc]

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("decision-archaeology-mcp")

MCP_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = {"2025-11-25", "2025-06-18", "2025-03-26"}

STRICT_NEPTUNE_MODE = os.getenv("STRICT_NEPTUNE_MODE", "false").lower() == "true"
STRICT_AWS_MODE = os.getenv("STRICT_AWS_MODE", "false").lower() == "true"

AWS_REGION = os.getenv("AWS_REGION", "us-west-2")
NEPTUNE_ENDPOINT = os.getenv("NEPTUNE_ENDPOINT", "")
NEPTUNE_PORT = int(os.getenv("NEPTUNE_PORT", "8182"))
NEPTUNE_READ_ONLY_ROLE_ARN = os.getenv("NEPTUNE_READ_ONLY_ROLE_ARN", "")
NEPTUNE_WRITE_ROLE_ARN = os.getenv("NEPTUNE_WRITE_ROLE_ARN", "")
KMS_KEY_ID = os.getenv("KMS_KEY_ID", "")

MAX_REQUEST_BODY_SIZE = 2 * 1024 * 1024  # 2MB body limit

DATA_DIR = PROJECT_ROOT / "data"
CUSTOM_DECISIONS_FILE = DATA_DIR / "custom_decisions.json"
AUDIT_LOG_FILE = DATA_DIR / "audit_log.jsonl"
POLICIES_FILE = DATA_DIR / "policies.json"

ALLOWED_ORIGINS: Set[str] = {
    "http://localhost:8000",
    "http://localhost:8080",
    "http://127.0.0.1:8000",
    "http://127.0.0.1:8080",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "null",
}
_env_origins = os.getenv("MCP_ALLOWED_ORIGINS", "")
if _env_origins:
    if _env_origins.strip() == "*":
        ALLOWED_ORIGINS.add("*")
    else:
        for _o in _env_origins.split(","):
            if _o.strip():
                ALLOWED_ORIGINS.add(_o.strip())

BEDROCK_MODEL_CANDIDATES: List[str] = [
    os.getenv("BEDROCK_MODEL_ID", "global.anthropic.claude-haiku-4-5-20251001-v1:0"),
    "apac.amazon.nova-pro-v1:0",
    "global.amazon.nova-2-lite-v1:0",
    "in.anthropic.claude-sonnet-5",
]

MUTATING_TOOLS: Set[str] = {
    "tamper_evidence_property",
    "restore_tampered_evidence",
    "record_decision_artifact",
    "ingest_opentelemetry_trace",
    "record_human_override",
    "register_policy_constraint",
}

# FastMCP initialization (with graceful fallback when mcp 2.x or no mcp is installed)
try:
    from mcp.server.fastmcp import FastMCP

    HAS_FASTMCP = True
except ImportError as _fastmcp_exc:
    HAS_FASTMCP = False
    logger.warning(
        "FastMCP not importable (%s). Falling back to the built-in MCP 2025-11-25 "
        "HTTP server. For the FastMCP path: pip install 'mcp[cli]>=1.23,<2'.",
        str(_fastmcp_exc)[:120],
    )

    class FastMCP:  # type: ignore[no-redef]
        def __init__(self, name: str, **kwargs: Any) -> None:
            self.name = name
            self.settings = kwargs

        def tool(self, name: Optional[str] = None, description: Optional[str] = None):
            def decorator(fn: Callable[..., str]):
                return fn

            return decorator

        def resource(self, uri: str):
            def decorator(fn: Callable[..., str]):
                return fn

            return decorator

        def custom_route(self, path: str, methods: Optional[List[str]] = None, **kwargs: Any):
            def decorator(fn: Callable[..., Any]):
                return fn

            return decorator

        def prompt(self, name: Optional[str] = None):
            def decorator(fn: Callable[..., str]):
                return fn

            return decorator


mcp = FastMCP(
    "DecisionArchaeologyAgent",
    host=os.getenv("MCP_HOST", "0.0.0.0"),
    port=int(os.getenv("MCP_PORT", "8000")),
    stateless_http=True,
    json_response=True,
)
