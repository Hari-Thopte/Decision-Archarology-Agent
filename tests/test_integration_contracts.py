"""Integration, HTTP contract, and end-to-end happy-path tests for Decision Archaeology Agent."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import archaeology.auth as auth_mod
from archaeology.crypto import verify_merkle_inclusion_proof_path
from archaeology.http_server import SpecCompliantMCP2025Handler


class TestMCPHttpIntegrationContracts(unittest.TestCase):
    """Spins up a real ThreadingHTTPServer on an ephemeral port and tests HTTP/MCP contracts."""

    @classmethod
    def setUpClass(cls) -> None:
        cls._prev_token = auth_mod.MCP_AUTH_TOKEN
        cls._prev_rbac = dict(auth_mod.RBAC_TOKENS)
        auth_mod.MCP_AUTH_TOKEN = "integration-admin-token"
        auth_mod.RBAC_TOKENS.clear()
        auth_mod.RBAC_TOKENS.update(
            {
                "integration-viewer-token": "viewer",
                "integration-operator-token": "operator",
                "integration-reviewer-token": "reviewer",
                "integration-admin-token": "admin",
            }
        )
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), SpecCompliantMCP2025Handler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        auth_mod.MCP_AUTH_TOKEN = cls._prev_token
        auth_mod.RBAC_TOKENS.clear()
        auth_mod.RBAC_TOKENS.update(cls._prev_rbac)

    def _rpc(self, method: str, params: dict | None = None, token: str = "integration-admin-token") -> tuple[int, dict]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode("utf-8")
        req = urllib.request.Request(f"{self.base_url}/mcp", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode("utf-8"))

    def test_health_and_ui_routes(self) -> None:
        with urllib.request.urlopen(f"{self.base_url}/health", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            health = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            self.assertEqual(health["mcp_protocol_version"], "2025-11-25")

        with urllib.request.urlopen(f"{self.base_url}/graph", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("Counterfactual Visual Diff", html)
            self.assertIn("Export Portable + Merkle", html)

        with urllib.request.urlopen(f"{self.base_url}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            index_html = resp.read().decode("utf-8")
            self.assertIn("/static/css/styles.css", index_html)
            self.assertIn("/static/js/workbench.js", index_html)
            self.assertIn("/static/js/features.js", index_html)

        with urllib.request.urlopen(f"{self.base_url}/static/css/styles.css", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/css", resp.headers.get("Content-Type", ""))

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{self.base_url}/static/../mcp_server.py", timeout=5)
        self.assertEqual(ctx.exception.code, 404)
        ctx.exception.close()

    def test_auth_and_rbac_http_contract(self) -> None:
        status, err = self._rpc("tools/list", token="")
        self.assertEqual(status, 401)
        self.assertEqual(err["error"]["code"], -32001)

        # Viewer denied on admin tamper tool
        status_v, err_v = self._rpc(
            "tools/call",
            {"name": "tamper_evidence_property", "arguments": {"evidence_id": "EV-9910", "new_metric_score": 0.1}},
            token="integration-viewer-token",
        )
        self.assertEqual(status_v, 403)
        self.assertEqual(err_v["error"]["code"], -32003)

    def test_happy_path_import_policy_portable_export_and_diff(self) -> None:
        # 1. Operator imports a Linear decision
        status, res = self._rpc(
            "tools/call",
            {
                "name": "import_linear_decision",
                "arguments": {
                    "raw_payload_json": json.dumps(
                        {
                            "identifier": "ENG-999",
                            "title": "Enable regional rate limiter",
                            "description": "Protect checkout service",
                            "priorityLabel": "High",
                            "state": {"name": "Done"},
                            "creator": {"name": "sre-bot"},
                        }
                    )
                },
            },
            token="integration-operator-token",
        )
        self.assertEqual(status, 200)
        imp = json.loads(res["result"]["content"][0]["text"])
        self.assertEqual(imp["status"], "IMPORTED")
        dec_id = imp["decision_id"]

        # 2. Evaluate policy constraints on the imported decision
        status_p, res_p = self._rpc(
            "tools/call",
            {"name": "evaluate_policy_constraints", "arguments": {"decision_id": dec_id}},
            token="integration-viewer-token",
        )
        self.assertEqual(status_p, 200)
        pol = json.loads(res_p["result"]["content"][0]["text"])
        self.assertEqual(pol["evaluated_decisions"], 1)

        # 3. Export portable JSON + Merkle proofs and verify offline
        status_e, res_e = self._rpc(
            "tools/call",
            {"name": "export_portable_decision_trace", "arguments": {"decision_id": dec_id}},
            token="integration-viewer-token",
        )
        self.assertEqual(status_e, 200)
        portable = json.loads(res_e["result"]["content"][0]["text"])
        self.assertEqual(portable["format"], "PORTABLE_DECISION_TRACE_V1")
        for proof in portable["merkle_proofs"]["inclusion_proofs"]:
            ok, _ = verify_merkle_inclusion_proof_path(
                proof["leaf_hash"], proof["audit_path"], proof["merkle_root"]
            )
            self.assertTrue(ok)

        # 4. Run counterfactual visual diff contract
        status_cf, res_cf = self._rpc(
            "tools/call",
            {
                "name": "compare_counterfactual_decision",
                "arguments": {"decision_id": dec_id, "simulated_threshold": 0.90},
            },
            token="integration-viewer-token",
        )
        self.assertEqual(status_cf, 200)
        diff = json.loads(res_cf["result"]["content"][0]["text"])
        self.assertTrue(diff["side_by_side"]["delta"]["outcome_flipped"])


if __name__ == "__main__":
    unittest.main()
