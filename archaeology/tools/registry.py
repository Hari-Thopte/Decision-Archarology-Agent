"""Shared MCP 2025-11-25 Tool Registry and JSON Schema Generator."""

from __future__ import annotations

import inspect
from typing import Any, Callable, Dict, List

from archaeology.config import mcp

TOOL_REGISTRY: Dict[str, Callable[..., str]] = {}
TOOL_SCHEMAS: Dict[str, Dict[str, Any]] = {}


def _build_json_schema_from_signature(fn: Callable[..., Any]) -> Dict[str, Any]:
    """Generates a valid MCP `2025-11-25` JSON Schema `inputSchema` from Python type annotations."""
    sig = inspect.signature(fn)
    properties: Dict[str, Any] = {}
    required: List[str] = []

    for param_name, param in sig.parameters.items():
        ann = str(param.annotation)
        if "int" in ann:
            json_type = "integer"
        elif "float" in ann:
            json_type = "number"
        elif "bool" in ann:
            json_type = "boolean"
        else:
            json_type = "string"

        prop_entry: Dict[str, Any] = {"type": json_type}
        if param.default is not inspect.Parameter.empty and param.default is not None:
            prop_entry["default"] = param.default
        properties[param_name] = prop_entry

        if param.default is inspect.Parameter.empty:
            required.append(param_name)

    return {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }


def register_mcp_tool(fn: Callable[..., str]) -> Callable[..., str]:
    """Registers a tool with both FastMCP and the MCP 2025-11-25 schema registry."""
    name = fn.__name__
    TOOL_REGISTRY[name] = fn
    TOOL_SCHEMAS[name] = {
        "name": name,
        "description": (fn.__doc__ or "").strip(),
        "inputSchema": _build_json_schema_from_signature(fn),
    }
    return mcp.tool()(fn)
