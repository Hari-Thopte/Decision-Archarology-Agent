"""Spec-Compliant MCP 2025-11-25 Streamable HTTP + FastMCP + Web Workbench UI Server."""

from __future__ import annotations

import json
import os
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

import archaeology.auth as auth_mod
from archaeology.auth import (
    TOOL_ROLES,
    _is_authenticated_headers,
    _is_tool_authorized,
    _resolve_auth_role,
)
from archaeology.config import (
    ALLOWED_ORIGINS,
    HAS_FASTMCP,
    MAX_REQUEST_BODY_SIZE,
    MCP_PROTOCOL_VERSION,
    NEPTUNE_ENDPOINT,
    PROJECT_ROOT,
    SUPPORTED_PROTOCOL_VERSIONS,
    logger,
    mcp,
)
from archaeology.crypto import _audit_append
from archaeology.storage import graph_store
from archaeology.tools import (
    TOOL_REGISTRY,
    TOOL_SCHEMAS,
    decision_audit_investigation_prompt,
    get_graph_ontology_schema,
)


@mcp.custom_route("/health", methods=["GET"])
async def _health_route(request: Any) -> Any:
    """Health probe used by the workbench badge (FastMCP mode)."""
    from starlette.responses import JSONResponse

    return JSONResponse(
        {
            "status": "ok",
            "server": "DecisionArchaeologyAgent-FastMCP",
            "mcp_protocol_version": MCP_PROTOCOL_VERSION,
            "fastmcp_sdk_installed": HAS_FASTMCP,
            "mcp_endpoint": "/mcp",
            "graph_mode": "LIVE_AWS_NEPTUNE" if graph_store.live_neptune_connected else "OFFLINE_IN_MEMORY_GRAPH",
            "alexa_plus_mode": "SIMULATED_ALEXA_PLUS_WEB_APP",
        }
    )


class SpecCompliantMCP2025Handler(BaseHTTPRequestHandler):
    """
    Implements the Model Context Protocol (MCP) `2025-11-25` Streamable HTTP
    specification along with UI hosting (`GET /`, `GET /graph`) and health checks (`GET /health`).
    """

    def _get_allowed_origin(self) -> Optional[str]:
        req_origin = self.headers.get("Origin", "")
        if not req_origin:
            return None
        if "*" in ALLOWED_ORIGINS:
            return "*"
        if req_origin in ALLOWED_ORIGINS:
            return req_origin
        return None

    def _is_authenticated(self) -> bool:
        return _is_authenticated_headers(self.headers)

    def _current_role(self) -> Optional[str]:
        return _resolve_auth_role(self.headers)

    def _send_cors_headers(
        self,
        content_type: str = "application/json",
        session_id: str = "sess-mcp-2025-11-25",
    ) -> None:
        self.send_header("Content-Type", content_type)
        allowed_origin = self._get_allowed_origin()
        if allowed_origin:
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Authorization, x-api-key",
        )
        self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id, MCP-Protocol-Version")
        self.send_header("Mcp-Session-Id", session_id)
        self.send_header("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)

    def do_OPTIONS(self) -> None:
        req_origin = self.headers.get("Origin", "")
        if req_origin and "*" not in ALLOWED_ORIGINS and req_origin not in ALLOWED_ORIGINS:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b'{"error":"Forbidden: Untrusted Origin"}')
            return
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_DELETE(self) -> None:
        """MCP 2025-11-25 Streamable HTTP session termination."""
        if not self._is_authenticated():
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Bearer")
            self._send_cors_headers("application/json")
            self.end_headers()
            self.wfile.write(
                b'{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized: valid Bearer token or x-api-key required"}}'
            )
            return
        self.send_response(200)
        self._send_cors_headers("application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"session_terminated"}')

    def do_GET(self) -> None:
        if self.path.startswith("/health"):
            self.send_response(200)
            self._send_cors_headers("application/json")
            self.end_headers()
            payload = {
                "status": "ok",
                "server": "DecisionArchaeologyAgent-FastMCP",
                "mcp_protocol_version": MCP_PROTOCOL_VERSION,
                "fastmcp_sdk_installed": HAS_FASTMCP,
                "mcp_endpoint": "/mcp",
                "auth_required": True,
                "rbac_enabled": True,
                "authenticated_role": self._current_role(),
                "graph_mode": "LIVE_AWS_NEPTUNE" if graph_store.live_neptune_connected else "OFFLINE_IN_MEMORY_GRAPH",
                "neptune_endpoint": NEPTUNE_ENDPOINT or None,
                "bedrock_credentials_configured": bool(os.getenv("AWS_ACCESS_KEY_ID") or os.getenv("AWS_PROFILE")),
                "alexa_plus_mode": "SIMULATED_ALEXA_PLUS_WEB_APP",
                "registered_tools": list(TOOL_REGISTRY.keys()) if self._is_authenticated() else [],
            }
            self.wfile.write(json.dumps(payload).encode("utf-8"))
            return

        if self.path.startswith("/mcp"):
            if not self._is_authenticated():
                self.send_response(401)
                self.send_header("WWW-Authenticate", "Bearer")
                self._send_cors_headers("application/json")
                self.end_headers()
                self.wfile.write(
                    b'{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized: valid Bearer token or x-api-key required"}}'
                )
                return
            if "text/event-stream" in self.headers.get("Accept", ""):
                self.send_response(200)
                self._send_cors_headers("text/event-stream")
                self.end_headers()
                self.wfile.write(b": mcp-streamable-http-2025-11-25-keepalive\n\n")
                return

        clean_path = self.path.split("?", 1)[0]
        if clean_path.startswith("/static/"):
            static_root = (PROJECT_ROOT / "static").resolve()
            rel_part = clean_path[len("/static/"):].lstrip("/")
            target = (static_root / rel_part).resolve()
            if target.is_relative_to(static_root) and target.is_file():
                ext = target.suffix.lower()
                ctype = (
                    "text/css; charset=utf-8" if ext == ".css"
                    else "application/javascript; charset=utf-8" if ext == ".js"
                    else "image/svg+xml" if ext == ".svg"
                    else "image/png" if ext == ".png"
                    else "application/octet-stream"
                )
                self.send_response(200)
                self._send_cors_headers(ctype)
                self.end_headers()
                self.wfile.write(target.read_bytes())
            else:
                self.send_response(404)
                self._send_cors_headers("text/plain")
                self.end_headers()
                self.wfile.write(b"Static asset not found.")
            return

        if clean_path in ("/graph", "/graph.html", "/browser"):
            graph_html_path = PROJECT_ROOT / "graph.html"
            if graph_html_path.exists():
                self.send_response(200)
                self._send_cors_headers("text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(graph_html_path.read_bytes())
            else:
                self.send_response(404)
                self._send_cors_headers("text/plain")
                self.end_headers()
                self.wfile.write(b"graph.html not found.")
            return

        if clean_path in ("", "/", "/landing", "/landing.html"):
            landing_html_path = PROJECT_ROOT / "landing.html"
            if landing_html_path.exists():
                self.send_response(200)
                self._send_cors_headers("text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(landing_html_path.read_bytes())
            else:
                self.send_response(404)
                self._send_cors_headers("text/plain")
                self.end_headers()
                self.wfile.write(b"landing.html not found.")
            return

        html_path = PROJECT_ROOT / "index.html"
        if html_path.exists():
            self.send_response(200)
            self._send_cors_headers("text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(html_path.read_bytes())
        else:
            self.send_response(404)
            self._send_cors_headers("text/plain")
            self.end_headers()
            self.wfile.write(b"index.html not found.")

    def _handle_single_rpc(self, rpc: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], int]:
        """Processes a single JSON-RPC 2.0 message per MCP 2025-11-25 spec."""
        method = rpc.get("method", "")
        params = rpc.get("params", {}) or {}
        is_notification = "id" not in rpc
        req_id = rpc.get("id")

        if is_notification or method.startswith("notifications/"):
            return None, 202

        if method == "initialize":
            client_version = params.get("protocolVersion", MCP_PROTOCOL_VERSION)
            negotiated = (
                client_version if client_version in SUPPORTED_PROTOCOL_VERSIONS else MCP_PROTOCOL_VERSION
            )
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": negotiated,
                        "serverInfo": {"name": "DecisionArchaeologyAgent", "version": "2.1.0"},
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"subscribe": False, "listChanged": False},
                            "prompts": {"listChanged": False},
                        },
                    },
                },
                200,
            )

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}, 200

        if method == "tools/list":
            role = self._current_role()
            if not role:
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32001,
                            "message": "Unauthorized: tools/list requires authentication. Provide Authorization: Bearer <token> or x-api-key.",
                        },
                    },
                    401,
                )
            tools_out = []
            for t_name, schema in TOOL_SCHEMAS.items():
                entry = dict(schema)
                entry["annotations"] = {
                    "allowedRoles": sorted(TOOL_ROLES.get(t_name, {"admin"})),
                    "callerAuthorized": _is_tool_authorized(role, t_name),
                }
                tools_out.append(entry)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_out, "callerRole": role}}, 200

        if method == "resources/list":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "resources": [
                            {
                                "uri": "neptune://schema/decision-archaeology",
                                "name": "Decision Archaeology Graph Ontology",
                                "mimeType": "application/json",
                            }
                        ]
                    },
                },
                200,
            )

        if method == "resources/read":
            uri = params.get("uri", "neptune://schema/decision-archaeology")
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "contents": [
                            {"uri": uri, "mimeType": "application/json", "text": get_graph_ontology_schema()}
                        ]
                    },
                },
                200,
            )

        if method == "prompts/list":
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "prompts": [
                            {
                                "name": "decision_audit_investigation_prompt",
                                "description": "Forensic decision audit workflow prompt",
                                "arguments": [{"name": "decision_id", "required": True}],
                            }
                        ]
                    },
                },
                200,
            )

        if method == "prompts/get":
            args = params.get("arguments", {}) or {}
            dec_id = args.get("decision_id", "DEC-2026-089")
            return (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "description": "Forensic audit prompt",
                        "messages": [
                            {
                                "role": "user",
                                "content": {"type": "text", "text": decision_audit_investigation_prompt(dec_id)},
                            }
                        ],
                    },
                },
                200,
            )

        if method == "tools/call":
            tool_name = params.get("name", "")
            tool_args = params.get("arguments", {}) or {}
            role = self._current_role()
            if not role:
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32001,
                            "message": f"Unauthorized: '{tool_name}' requires authentication. Provide Authorization: Bearer <token> or x-api-key.",
                        },
                    },
                    401,
                )
            fn = TOOL_REGISTRY.get(tool_name)
            if fn is None:
                return (
                    {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Tool not found: {tool_name}"}},
                    200,
                )
            if not _is_tool_authorized(role, tool_name):
                allowed_list = sorted(TOOL_ROLES.get(tool_name, {"admin"}))
                _audit_append(
                    "RBAC_DENIED",
                    tool_name,
                    tool_name,
                    f"Role '{role}' denied access to tool '{tool_name}' (allowed: {allowed_list})",
                )
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32003,
                            "message": f"Forbidden: role '{role}' is not authorized to invoke '{tool_name}'. Allowed roles: {allowed_list}",
                        },
                    },
                    403,
                )
            try:
                tool_output_str = fn(**tool_args)
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": tool_output_str}], "isError": False},
                    },
                    200,
                )
            except Exception as exc:
                return (
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": json.dumps({"status": "ERROR", "error": str(exc)})}],
                            "isError": True,
                        },
                    },
                    200,
                )

        return (
            {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}},
            200,
        )

    def do_POST(self) -> None:
        req_origin = self.headers.get("Origin", "")
        if req_origin and "*" not in ALLOWED_ORIGINS and req_origin not in ALLOWED_ORIGINS:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(
                b'{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Forbidden: Origin not allowed"}}'
            )
            return

        session_id = self.headers.get("Mcp-Session-Id") or f"sess-{uuid.uuid4().hex[:8]}"
        if not self._is_authenticated():
            self.send_response(401)
            self.send_header("WWW-Authenticate", "Bearer")
            self._send_cors_headers(session_id=session_id)
            self.end_headers()
            self.wfile.write(
                b'{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized: valid Bearer token or x-api-key required"}}'
            )
            return

        accept_header = self.headers.get("Accept", "application/json")
        cl_str = self.headers.get("Content-Length", "0")
        try:
            length = int(cl_str)
        except (ValueError, TypeError):
            self.send_response(400)
            self._send_cors_headers(session_id=session_id)
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Content-Length header"}}
                ).encode("utf-8")
            )
            return

        if length < 0 or length > MAX_REQUEST_BODY_SIZE:
            self.send_response(413)
            self._send_cors_headers(session_id=session_id)
            self.end_headers()
            self.wfile.write(
                json.dumps(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "Payload Too Large: Cap is 2MB"}}
                ).encode("utf-8")
            )
            return

        raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"

        try:
            parsed = json.loads(raw_body)
        except json.JSONDecodeError as exc:
            self.send_response(400)
            self._send_cors_headers(session_id=session_id)
            self.end_headers()
            self.wfile.write(
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}).encode("utf-8")
            )
            return

        if isinstance(parsed, list):
            responses = []
            for item in parsed:
                resp_obj, _ = self._handle_single_rpc(item)
                if resp_obj is not None:
                    responses.append(resp_obj)
            if not responses:
                self.send_response(202)
                self._send_cors_headers(session_id=session_id)
                self.end_headers()
                return
            out_body = json.dumps(responses)
            status_code = 200
        else:
            resp_obj, status_code = self._handle_single_rpc(parsed)
            if resp_obj is None:
                self.send_response(202)
                self._send_cors_headers(session_id=session_id)
                self.end_headers()
                return
            out_body = json.dumps(resp_obj)

        if "text/event-stream" in accept_header and "application/json" not in accept_header:
            self.send_response(status_code)
            self._send_cors_headers("text/event-stream", session_id=session_id)
            self.end_headers()
            sse_payload = f"event: message\ndata: {out_body}\n\n"
            self.wfile.write(sse_payload.encode("utf-8"))
        else:
            self.send_response(status_code)
            self._send_cors_headers("application/json", session_id=session_id)
            self.end_headers()
            self.wfile.write(out_body.encode("utf-8"))

    def log_message(self, fmt: str, *args: Any) -> None:
        logger.info("%s - %s", self.address_string(), fmt % args)


def run_server(argv: Optional[list] = None) -> None:
    """Starts either FastMCP Streamable HTTP + companion UI server or combined HTTP server."""
    args = argv if argv is not None else sys.argv
    if "--dev" in args and not auth_mod.MCP_AUTH_TOKEN:
        auth_mod.MCP_AUTH_TOKEN = "dev-local-token"
        logger.info(
            "Starting in --dev offline mode with ephemeral token: MCP_AUTH_TOKEN=dev-local-token "
            "(no AWS account required). Open http://127.0.0.1:8000/graph"
        )
    if not auth_mod.MCP_AUTH_TOKEN:
        logger.error(
            "FATAL: MCP_AUTH_TOKEN environment variable is required to start the server. "
            "Set MCP_AUTH_TOKEN=<secret> or pass --dev for local offline development."
        )
        sys.exit(1)

    if HAS_FASTMCP and "--combined-http" not in args:
        ui_port = int(os.getenv("UI_PORT", "8080"))
        mcp_host = os.getenv("MCP_HOST", "127.0.0.1")
        ui_server = ThreadingHTTPServer((mcp_host, ui_port), SpecCompliantMCP2025Handler)
        threading.Thread(target=ui_server.serve_forever, daemon=True).start()
        logger.info("Companion Workbench UI listening on http://%s:%d", mcp_host, ui_port)
        logger.info(
            "Starting FastMCP Streamable HTTP Server on http://%s:8000/mcp (spec=%s)",
            mcp_host,
            MCP_PROTOCOL_VERSION,
        )
        import uvicorn
        from starlette.middleware.base import BaseHTTPMiddleware
        from starlette.middleware.cors import CORSMiddleware
        from starlette.responses import JSONResponse

        class _SecurityMiddleware(BaseHTTPMiddleware):
            async def dispatch(self, request: Any, call_next: Any) -> Any:
                origin = request.headers.get("origin", "")
                if origin and "*" not in ALLOWED_ORIGINS and origin not in ALLOWED_ORIGINS:
                    return JSONResponse({"error": "Forbidden: Origin not allowed"}, status_code=403)
                cl_str = request.headers.get("content-length")
                if cl_str is not None:
                    try:
                        cl_val = int(cl_str)
                    except ValueError:
                        return JSONResponse({"error": "Invalid Content-Length"}, status_code=400)
                    if cl_val < 0 or cl_val > MAX_REQUEST_BODY_SIZE:
                        return JSONResponse({"error": "Payload Too Large (2MB cap)"}, status_code=413)
                if request.url.path.startswith("/mcp") and request.method != "OPTIONS":
                    role = _resolve_auth_role(request.headers)
                    if not role:
                        return JSONResponse(
                            {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "Unauthorized"}},
                            status_code=401,
                            headers={"WWW-Authenticate": "Bearer"},
                        )
                    if request.method == "POST":
                        try:
                            raw_body = await request.body()
                            if raw_body:
                                rpc_payload = json.loads(raw_body.decode("utf-8"))
                                rpc_items = rpc_payload if isinstance(rpc_payload, list) else [rpc_payload]
                                for item in rpc_items:
                                    if isinstance(item, dict) and item.get("method") == "tools/call":
                                        t_name = (item.get("params") or {}).get("name", "")
                                        if t_name in TOOL_REGISTRY and not _is_tool_authorized(role, t_name):
                                            allowed_list = sorted(TOOL_ROLES.get(t_name, {"admin"}))
                                            _audit_append(
                                                "RBAC_DENIED",
                                                t_name,
                                                t_name,
                                                f"Role '{role}' denied access to tool '{t_name}' (allowed: {allowed_list})",
                                            )
                                            return JSONResponse(
                                                {
                                                    "jsonrpc": "2.0",
                                                    "id": item.get("id"),
                                                    "error": {
                                                        "code": -32003,
                                                        "message": f"Forbidden: role '{role}' is not authorized to invoke '{t_name}'. Allowed roles: {allowed_list}",
                                                    },
                                                },
                                                status_code=403,
                                            )
                        except Exception:
                            pass
                return await call_next(request)

        asgi_app = mcp.streamable_http_app()
        asgi_app.add_middleware(_SecurityMiddleware)
        asgi_app.add_middleware(
            CORSMiddleware,
            allow_origins=list(ALLOWED_ORIGINS) if "*" not in ALLOWED_ORIGINS else ["*"],
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["*"],
            expose_headers=["Mcp-Session-Id", "MCP-Protocol-Version"],
        )
        uvicorn.run(
            asgi_app,
            host=os.getenv("MCP_HOST", "127.0.0.1"),
            port=int(os.getenv("MCP_PORT", "8000")),
            log_level="info",
        )
    else:
        host = os.getenv("MCP_HOST", "127.0.0.1")
        port = int(os.getenv("MCP_PORT", "8000"))
        logger.info(
            "Starting Spec-Compliant MCP %s Streamable HTTP + UI Server on http://%s:%d (UI at /, MCP at /mcp)",
            MCP_PROTOCOL_VERSION,
            host,
            port,
        )
        server = ThreadingHTTPServer((host, port), SpecCompliantMCP2025Handler)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
