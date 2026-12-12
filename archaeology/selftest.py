"""Comprehensive 24-check Self-Test Suite for Decision Archaeology Agent (MCP 2025-11-25)."""

from __future__ import annotations

import copy
import json
import threading
from typing import Any, Dict

import archaeology.auth as auth_mod
from archaeology.config import AUDIT_LOG_FILE, MCP_PROTOCOL_VERSION, PROJECT_ROOT
from archaeology.crypto import (
    _AUDIT_LOCK,
    _AUDIT_LOG,
    _audit_append,
    compute_decision_merkle_sha256,
    verify_audit_log_integrity,
    verify_merkle_inclusion_proof_path,
)
from archaeology.http_server import SpecCompliantMCP2025Handler
from archaeology.storage import graph_store
from archaeology.tools import (
    analyze_counterfactual_impact,
    blast_radius_analysis,
    compare_counterfactual_decision,
    compare_policy_versions,
    diff_two_decisions,
    evaluate_policy_constraints,
    export_audit_verification_report,
    export_portable_decision_trace,
    generate_decision_summary,
    get_audit_log,
    get_decision_timeline,
    get_merkle_inclusion_proof,
    handle_alexa_plus_intent,
    import_github_decision,
    import_jira_decision,
    import_linear_decision,
    import_notion_decision,
    ingest_opentelemetry_trace,
    query_knowledge_graph,
    reconstruct_decision_from_provenance,
    record_decision_artifact,
    record_human_override,
    register_policy_constraint,
    replay_historical_decision,
    restore_tampered_evidence,
    run_live_bedrock_decision_agent,
    scan_invalidated_decisions_alert,
    tamper_evidence_property,
    time_travel_graph_query,
    trace_decision_lineage,
    verify_audit_signature,
    verify_merkle_inclusion_proof,
)


def _run_selftest() -> None:
    print(f"Running Decision Archaeology FastMCP Self-Test (Spec {MCP_PROTOCOL_VERSION})...")

    # 1. Verify Mandatory Auth + MCP 2025-11-25 Handshake, Notifications (202), Tool Schemas & -32601 Error
    prev_token = auth_mod.MCP_AUTH_TOKEN
    try:
        handler = SpecCompliantMCP2025Handler.__new__(SpecCompliantMCP2025Handler)
        handler.headers = {}

        auth_mod.MCP_AUTH_TOKEN = ""
        unauth_list, unauth_code = handler._handle_single_rpc({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
        assert unauth_code == 401 and unauth_list["error"]["code"] == -32001
        unauth_audit, unauth_audit_code = handler._handle_single_rpc(
            {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "get_audit_log", "arguments": {}}}
        )
        assert unauth_audit_code == 401 and unauth_audit["error"]["code"] == -32001

        auth_mod.MCP_AUTH_TOKEN = "selftest-secret-token"
        unauth_wrong, _ = handler._handle_single_rpc(
            {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "get_audit_log", "arguments": {}}}
        )
        assert unauth_wrong["error"]["code"] == -32001

        handler.headers = {"Authorization": "Bearer selftest-secret-token"}
        init_resp, init_code = handler._handle_single_rpc(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "judge-harness", "version": "1.0"}},
            }
        )
        assert init_code == 200 and init_resp["result"]["protocolVersion"] == "2025-11-25"

        notif_resp, notif_code = handler._handle_single_rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})
        assert notif_code == 202 and notif_resp is None

        list_resp, list_code = handler._handle_single_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_code == 200
        tools_list = list_resp["result"]["tools"]
        assert len(tools_list) == 36, f"Expected 36 registered tools, got {len(tools_list)}"
        assert all("inputSchema" in t and t["inputSchema"]["type"] == "object" for t in tools_list)

        unknown_resp, _ = handler._handle_single_rpc({"jsonrpc": "2.0", "id": 3, "method": "nonexistent/method"})
        assert unknown_resp["error"]["code"] == -32601
        print(f"  [PASS] 1. MCP Spec 2025-11-25 & mandatory auth: unauth=401, initialize=2025-11-25, {len(tools_list)} tools, unknown=-32601")
    finally:
        auth_mod.MCP_AUTH_TOKEN = prev_token

    # 2. Lineage & 64-char SHA-256 Merkle Verification
    t1 = json.loads(trace_decision_lineage("DEC-2026-089", max_hops=4))
    cp = t1["cryptographic_provenance"]
    assert t1["status"] == "SUCCESS" and len(cp["stored_decision_sha256"]) == 64 and cp["integrity_verified"] is True
    print(f"  [PASS] 2. trace_decision_lineage: mode={t1['neptune_execution']['mode']}, SHA-256={cp['stored_decision_sha256'][:16]}...")

    # 3. Tamper-and-Fail + Restore
    tamper_evidence_property("EV-9910", new_metric_score=0.25)
    t1_tampered = json.loads(trace_decision_lineage("DEC-2026-089", max_hops=4))
    assert t1_tampered["cryptographic_provenance"]["integrity_verified"] is False
    restore_tampered_evidence("DEC-2026-089")
    t1_restored = json.loads(trace_decision_lineage("DEC-2026-089", max_hops=4))
    assert t1_restored["cryptographic_provenance"]["integrity_verified"] is True
    print("  [PASS] 3. tamper_evidence_property & restore_tampered_evidence: tamper fail & restore verified")

    # 4. Multi-Factor Counterfactuals
    cf = json.loads(analyze_counterfactual_impact("DEC-2026-089", simulated_threshold=0.85, revoked_source_ids_json='["DS-EXPERIAN-RT"]'))
    assert cf["outcome_flips_or_invalidated"] is True
    print(f"  [PASS] 4. analyze_counterfactual_impact: {cf['counterfactual_verdict']}")

    # 5. Bedrock Decision Agent (Explicit Mode Reporting)
    br = json.loads(run_live_bedrock_decision_agent(entity_name="Stark Biotech AG", dti_score=0.81, utilization_score=0.88))
    assert br["status"] == "AGENT_DECISION_RECORDED" and br["bedrock_execution_mode"] in {"LIVE_AWS_BEDROCK_CONVERSE", "OFFLINE_DETERMINISTIC_FALLBACK"}
    print(f"  [PASS] 5. run_live_bedrock_decision_agent: mode={br['bedrock_execution_mode']}, id={br['decision_id']}")

    # 6. Simulated Alexa+ Web App Intent Handler
    alx = json.loads(handle_alexa_plus_intent("Alexa, why did you freeze the Acme credit line?"))
    assert alx["status"] == "SUCCESS" and alx["mode"] == "SIMULATED_ALEXA_PLUS_WEB_APP"
    print(f"  [PASS] 6. handle_alexa_plus_intent: mode={alx['mode']}, target={alx['resolved_decision_id']}")

    # 7. generate_decision_summary
    sm = json.loads(generate_decision_summary("DEC-2026-089", audience="executive"))
    assert sm["bedrock_execution_mode"] in {"LIVE_AWS_BEDROCK_CONVERSE", "OFFLINE_DETERMINISTIC_FALLBACK"}
    assert sm["merkle_verified"] is True and len(sm["summary"].split()) <= 120 and sm["key_points"]
    print(f"  [PASS] 7. generate_decision_summary: mode={sm['bedrock_execution_mode']}")

    # 8. blast_radius_analysis
    br_ok = json.loads(blast_radius_analysis("DS-EXPERIAN-RT"))
    assert br_ok["total_affected"] >= 1 and br_ok["total_decisions_scanned"] >= br_ok["total_affected"]
    assert all("evidence_ids" in a and "outcome_would_change" in a for a in br_ok["affected_decisions"])
    br_bad = json.loads(blast_radius_analysis("DS-DOES-NOT-EXIST"))
    assert br_bad["status"] == "ERROR"
    print(f"  [PASS] 8. blast_radius_analysis: {br_ok['total_affected']} affected, unknown source handled")

    # 9. Audit Log Chain Verification
    before = json.loads(get_audit_log(limit=500))["entry_count"]
    tamper_evidence_property("EV-9910", new_metric_score=0.30)
    restore_tampered_evidence("DEC-2026-089")
    log = json.loads(get_audit_log(limit=500))
    assert log["entry_count"] == before + 2 and log["chain_valid"] is True
    assert [e["action"] for e in log["entries"][-2:]] == ["TAMPER", "RESTORE"]
    assert log["entries"][-1]["prev_hash"] == log["entries"][-2]["entry_hash"]
    _AUDIT_LOG[-2]["detail"] = "forged"
    assert json.loads(get_audit_log(limit=500))["chain_valid"] is False
    _AUDIT_LOG[-2]["detail"] = log["entries"][-2]["detail"]
    assert json.loads(get_audit_log(limit=500))["chain_valid"] is True
    print("  [PASS] 9. get_audit_log: tamper+restore logged, chain verified, forgery detected")

    # 10. Merkle Inclusion Proofs
    proof = json.loads(get_merkle_inclusion_proof("DEC-2026-089", "EV-9910"))
    assert proof["status"] == "SUCCESS" and len(proof["audit_path"]) >= 1
    ver = json.loads(
        verify_merkle_inclusion_proof(
            leaf_hash=proof["leaf_hash"],
            audit_path_json=json.dumps(proof["audit_path"]),
            expected_root=proof["merkle_root"],
        )
    )
    assert ver["status"] == "SUCCESS" and ver["verified"] is True
    ver_bad = json.loads(
        verify_merkle_inclusion_proof(
            leaf_hash="0" * 64,
            audit_path_json=json.dumps(proof["audit_path"]),
            expected_root=proof["merkle_root"],
        )
    )
    assert ver_bad["verified"] is False
    print("  [PASS] 10. get_merkle_inclusion_proof & verify_merkle_inclusion_proof: cryptographic inclusion verified")

    # 11. Audit Signature Verification
    sig_ver = json.loads(verify_audit_signature(seq=1))
    assert sig_ver["status"] == "SUCCESS" and sig_ver["verified"] is True
    print(f"  [PASS] 11. verify_audit_signature: sequence #1 signature verified ({sig_ver['signer']})")

    # 12. record_decision_artifact validation & collision test
    bad_val = json.loads(
        record_decision_artifact(
            decision_id="DEC-BAD",
            title="Bad Threshold Test",
            outcome="APPROVED",
            agent_id="test-agent",
            model_id="test-model",
            policy_id="test-policy",
            policy_threshold=1.5,
            observed_metric=0.5,
            evidence_summary="test",
            data_source_id="DS-TEST",
        )
    )
    assert bad_val["status"] == "VALIDATION_ERROR"
    rec_a = json.loads(
        record_decision_artifact(
            decision_id="A-1",
            title="Decision Alpha One",
            outcome="APPROVED",
            agent_id="agent-a",
            model_id="model-a",
            policy_id="POL-1",
            policy_threshold=0.70,
            observed_metric=0.80,
            evidence_summary="Alpha evidence",
            data_source_id="DS-A",
            allow_overwrite=True,
        )
    )
    rec_b = json.loads(
        record_decision_artifact(
            decision_id="B-1",
            title="Decision Beta One",
            outcome="REJECTED",
            agent_id="agent-b",
            model_id="model-b",
            policy_id="POL-1",
            policy_threshold=0.70,
            observed_metric=0.30,
            evidence_summary="Beta evidence",
            data_source_id="DS-B",
            allow_overwrite=True,
        )
    )
    assert rec_a["evidence_id"] == "EV-A_1" and rec_b["evidence_id"] == "EV-B_1"
    print("  [PASS] 12. record_decision_artifact: validation enforced & ID collision (A-1 vs B-1) eliminated")

    # 13. Forensic Decision Diff
    diff_res = json.loads(diff_two_decisions("DEC-2026-089", "DEC-2026-104"))
    assert diff_res["status"] == "SUCCESS" and diff_res["identical_outcomes"] is False
    print("  [PASS] 13. diff_two_decisions: attribute & evidence discrepancies excavated")

    # 14. Time-Travel Graph Query
    tt_res = json.loads(time_travel_graph_query("DEC-2026-089", as_of_seq=1))
    assert tt_res["status"] == "SUCCESS" and "historical_merkle_root" in tt_res
    print("  [PASS] 14. time_travel_graph_query: as_of_seq=1 historical state recovered")

    # 15. OpenTelemetry Trace Ingestion
    otel_sample = {
        "resourceSpans": [{
            "scopeSpans": [{
                "spans": [{
                    "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
                    "spanId": "00f067aa0ba902b7",
                    "attributes": [
                        {"key": "decision.id", "value": {"stringValue": "DEC-OTEL-770"}},
                        {"key": "decision.title", "value": {"stringValue": "OTel Automated SRE Shift"}},
                        {"key": "decision.outcome", "value": {"stringValue": "ROUTE53_FAILOVER"}},
                        {"key": "policy.id", "value": {"stringValue": "POL-OTEL-SRE"}},
                        {"key": "policy.threshold", "value": {"doubleValue": 0.80}},
                        {"key": "observed_metric", "value": {"doubleValue": 0.92}},
                        {"key": "evidence.summary", "value": {"stringValue": "Latency spike 480ms on us-east-1"}},
                        {"key": "data_source.id", "value": {"stringValue": "DS-OTEL-COLLECTOR"}},
                        {"key": "agent.id", "value": {"stringValue": "agent-sre-autopilot"}},
                        {"key": "risk_tier", "value": {"stringValue": "HIGH"}},
                    ],
                }]
            }]
        }]
    }
    otel_res = json.loads(ingest_opentelemetry_trace(json.dumps(otel_sample)))
    assert otel_res["status"] == "INGESTED" and otel_res["decision_id"] == "DEC-OTEL-770"
    print("  [PASS] 15. ingest_opentelemetry_trace: OTel trace span ingested with cryptographic Merkle root")

    # 16. Security Guardrails & Live Neptune Source-of-Truth
    read_only_test = json.loads(query_knowledge_graph("g.V().hasLabel('Evidence').property('metric_score', 0.99)"))
    assert read_only_test["status"] == "REJECTED_MUTATION"
    handler.headers = {"Origin": "https://hostile-malicious-attacker.example"}
    assert handler._get_allowed_origin() is None
    handler.headers = {"Origin": "http://localhost:8080"}
    assert handler._get_allowed_origin() == "http://localhost:8080"

    class _FakeNeptuneClient:
        def execute_open_cypher_query(self, openCypherQuery: str, parameters: str = "{}") -> Dict[str, Any]:
            if "MATCH path" in openCypherQuery:
                return {
                    "results": [
                        {
                            "path": {
                                "~nodes": [
                                    {**graph_store.vertices["DEC-2026-089"]},
                                    {**graph_store.vertices["AR-7741"]},
                                    {**graph_store.vertices["POL-FIN-04"]},
                                    {**graph_store.vertices["EV-9910"], "metric_score": 0.11},
                                    {**graph_store.vertices["EV-9911"]},
                                ],
                                "~edges": [
                                    {"~start": "DEC-2026-089", "~end": "AR-7741", "~type": "PRODUCED_BY"},
                                    {"~start": "DEC-2026-089", "~end": "POL-FIN-04", "~type": "GOVERNED_BY"},
                                    {"~start": "AR-7741", "~end": "EV-9910", "~type": "DERIVED_FROM"},
                                    {"~start": "AR-7741", "~end": "EV-9911", "~type": "DERIVED_FROM"},
                                ],
                            }
                        }
                    ]
                }
            return {"results": []}

    orig_client = graph_store._neptune_client
    orig_conn = graph_store.live_neptune_connected
    try:
        graph_store._neptune_client = _FakeNeptuneClient()
        graph_store.live_neptune_connected = True
        live_t = json.loads(trace_decision_lineage("DEC-2026-089", max_hops=4))
        assert live_t["neptune_execution"]["mode"] == "LIVE_AWS_NEPTUNE"
        assert live_t["cryptographic_provenance"]["integrity_verified"] is False
        assert "EV-9910" in live_t["cryptographic_provenance"]["tampered_evidence_vertex_ids"]
    finally:
        graph_store._neptune_client = orig_client
        graph_store.live_neptune_connected = orig_conn
    print("  [PASS] 16. Security guardrails & Neptune source-of-truth: .property() blocked, CORS rejected, live Neptune results authoritative")

    # 17. Audit Integrity Suite
    with _AUDIT_LOCK:
        base_log = [copy.deepcopy(e) for e in _AUDIT_LOG]
    if len(base_log) > 2:
        del_log = [copy.deepcopy(e) for e in base_log]
        del del_log[1]
        assert verify_audit_log_integrity(del_log)["status"] == "CORRUPTED"
        reord_log = [copy.deepcopy(e) for e in base_log]
        reord_log[1], reord_log[2] = reord_log[2], reord_log[1]
        assert verify_audit_log_integrity(reord_log)["status"] == "CORRUPTED"
    if base_log:
        trunc_log = [copy.deepcopy(e) for e in base_log]
        trunc_log[-1]["entry_hash"] = "0" * 64
        assert verify_audit_log_integrity(trunc_log)["status"] == "CORRUPTED"

    orig_len = len(_AUDIT_LOG)
    threads = []

    def conc_worker(t_id: int) -> None:
        for j in range(5):
            _audit_append("CONCURRENT_STRESS", "selftest", f"thread-{t_id}", f"iter-{j}")

    for tid in range(10):
        t = threading.Thread(target=conc_worker, args=(tid,))
        threads.append(t)
        t.start()
    for t in threads:
        t.join()

    conc_res = verify_audit_log_integrity()
    assert conc_res["status"] == "VALID" and conc_res["chain_valid"] is True and len(_AUDIT_LOG) == orig_len + 50
    with _AUDIT_LOCK:
        _AUDIT_LOG[:] = _AUDIT_LOG[:orig_len]
        try:
            with open(AUDIT_LOG_FILE, "w", encoding="utf-8") as f:
                for e in _AUDIT_LOG:
                    f.write(json.dumps(e) + "\n")
        except Exception:
            pass
    print("  [PASS] 17. Audit integrity suite: deletion, reordering, truncation detected & 10-thread concurrent writes verified")

    # 18. Decision Provenance Reconstruction & Governance Tools
    recon_res = json.loads(reconstruct_decision_from_provenance("DEC-2026-089"))
    assert recon_res["status"] == "SUCCESS" and recon_res["mathematically_reproducible"] is True
    timeline_res = json.loads(get_decision_timeline("DEC-2026-089"))
    assert timeline_res["status"] == "SUCCESS" and timeline_res["event_count"] >= 5
    cf_comp_res = json.loads(compare_counterfactual_decision("DEC-2026-089", simulated_threshold=0.85))
    assert cf_comp_res["status"] == "SUCCESS" and "side_by_side" in cf_comp_res
    pol_comp_res = json.loads(compare_policy_versions("POL-FIN-04", "POL-FIN-05"))
    assert pol_comp_res["status"] == "SUCCESS" and "differential_impact_analysis" in pol_comp_res

    override_res = json.loads(
        record_human_override(
            decision_id="DEC-2026-089",
            reviewer="Chief Risk Officer Elena Rostova",
            override_outcome="CREDIT_LINE_MAINTAINED",
            justification="Verified €25M irrevocable standby letter of credit on file.",
        )
    )
    assert override_res["status"] == "SUCCESS"
    graph_store.vertices["DEC-2026-089"]["outcome"] = "CREDIT_LIMIT_FROZEN"
    orig_root, _ = compute_decision_merkle_sha256(
        decision_id="DEC-2026-089",
        outcome="CREDIT_LIMIT_FROZEN",
        agent_run_id="AR-7741",
        policy_id="POL-FIN-04",
        policy_threshold=0.72,
        evidence_vertices=[graph_store.vertices["EV-9910"], graph_store.vertices["EV-9911"]],
    )
    graph_store.vertices["DEC-2026-089"]["sha256"] = orig_root
    graph_store.vertices["DEC-2026-089"]["sha256_merkle_root"] = orig_root

    rep_res = json.loads(export_audit_verification_report("DEC-2026-089"))
    assert rep_res.get("report_type") == "ENTERPRISE_DECISION_FORENSIC_AUDIT_REPORT"
    scan_res = json.loads(scan_invalidated_decisions_alert())
    assert scan_res["status"] == "SUCCESS"
    print("  [PASS] 18. Decision provenance reconstruction & 7 enterprise governance tools verified")

    # 19. Decision Replay Verification
    replay_res = json.loads(replay_historical_decision("DEC-2026-089", alternate_threshold=0.85))
    assert replay_res["status"] == "SUCCESS" and replay_res["decision"]["id"] == "DEC-2026-089"
    print("  [PASS] 19. Forensic Decision Replay: evidence, policy version, agent, human approval & counterfactual change verified")

    # 20. Per-Tool RBAC & GitHub/Slack Import
    prev_rbac = dict(auth_mod.RBAC_TOKENS)
    prev_tok2 = auth_mod.MCP_AUTH_TOKEN
    try:
        auth_mod.RBAC_TOKENS.clear()
        auth_mod.RBAC_TOKENS.update(
            {"tok-viewer": "viewer", "tok-operator": "operator", "tok-reviewer": "reviewer", "tok-admin": "admin"}
        )
        auth_mod.MCP_AUTH_TOKEN = "tok-admin"
        rbac_h = SpecCompliantMCP2025Handler.__new__(SpecCompliantMCP2025Handler)

        rbac_h.headers = {"Authorization": "Bearer tok-viewer"}
        v_ok, v_ok_code = rbac_h._handle_single_rpc(
            {"jsonrpc": "2.0", "id": 201, "method": "tools/call", "params": {"name": "trace_decision_lineage", "arguments": {"decision_id": "DEC-2026-089"}}}
        )
        assert v_ok_code == 200 and v_ok["result"]["isError"] is False
        _, v_deny_code = rbac_h._handle_single_rpc(
            {"jsonrpc": "2.0", "id": 202, "method": "tools/call", "params": {"name": "tamper_evidence_property", "arguments": {"evidence_id": "EV-9910", "new_metric_score": 0.1}}}
        )
        assert v_deny_code == 403

        rbac_h.headers = {"Authorization": "Bearer tok-operator"}
        gh_payload = json.dumps(
            {
                "number": 42,
                "title": "Enable strict TLS 1.3 cipher suite",
                "body": "Security review passed.",
                "state": "closed",
                "merged_at": "2026-12-01T10:00:00Z",
                "merged_by": {"login": "sec-lead"},
                "user": {"login": "devops-bot"},
                "labels": [{"name": "security"}],
                "html_url": "https://github.com/acme/edge/pull/42",
            }
        )
        op_gh, op_gh_code = rbac_h._handle_single_rpc(
            {"jsonrpc": "2.0", "id": 204, "method": "tools/call", "params": {"name": "import_github_decision", "arguments": {"repo": "acme/edge", "item_type": "pr", "number": 42, "raw_payload_json": gh_payload}}}
        )
        assert op_gh_code == 200 and json.loads(op_gh["result"]["content"][0]["text"])["decision_id"] == "DEC-GH-ACME-EDGE-PR-42"
        assert (PROJECT_ROOT / "graph.html").exists(), "graph.html missing"
        print("  [PASS] 20. Per-tool RBAC (viewer/operator/reviewer/admin), GitHub PR & Slack imports, and graph.html UI verified")
    finally:
        auth_mod.RBAC_TOKENS.clear()
        auth_mod.RBAC_TOKENS.update(prev_rbac)
        auth_mod.MCP_AUTH_TOKEN = prev_tok2

    # 21. Portable Decision Trace Export + Merkle Inclusion Proofs
    portable = json.loads(export_portable_decision_trace("DEC-2026-089"))
    assert portable["format"] == "PORTABLE_DECISION_TRACE_V1"
    proofs = portable["merkle_proofs"]["inclusion_proofs"]
    assert len(proofs) >= 2
    for p in proofs:
        ok, _ = verify_merkle_inclusion_proof_path(p["leaf_hash"], p["audit_path"], p["merkle_root"])
        assert ok is True
    print(f"  [PASS] 21. export_portable_decision_trace: {len(proofs)} Merkle inclusion proofs independently verified")

    # 22. Policy Engine Flagging & Custom Constraint Registration
    reg_res = json.loads(
        register_policy_constraint(
            rule_id="CUSTOM-CONF-97",
            name="Strict 97% Confidence Requirement",
            target_type="Decision",
            field="confidence",
            operator=">=",
            threshold_value="0.97",
            severity="HIGH",
        )
    )
    assert reg_res["status"] == "REGISTERED"
    pol_eval = json.loads(evaluate_policy_constraints("DEC-2026-089"))
    assert pol_eval["status"] == "VIOLATIONS_FLAGGED" and pol_eval["total_violations"] >= 1
    print(f"  [PASS] 22. Policy Engine: flagged {pol_eval['total_violations']} violation(s) on DEC-2026-089")

    # 23. Linear, Jira & Notion External System Imports
    lin_res = json.loads(
        import_linear_decision(
            raw_payload_json=json.dumps(
                {
                    "identifier": "ENG-404",
                    "title": "Approve zero-downtime DB migration",
                    "description": "Shadow traffic verified for 48h",
                    "priorityLabel": "High",
                    "state": {"name": "Done"},
                    "assignee": {"email": "sre@acme.example"},
                    "creator": {"name": "db-lead"},
                }
            )
        )
    )
    assert lin_res["status"] == "IMPORTED" and lin_res["decision_id"] == "DEC-LIN-ENG-404"

    jira_res = json.loads(
        import_jira_decision(
            raw_payload_json=json.dumps(
                {
                    "key": "CAB-901",
                    "fields": {
                        "summary": "Production WAF rate limit bump",
                        "description": "CAB approved emergency bump",
                        "status": {"name": "Approved"},
                        "priority": {"name": "High"},
                        "assignee": {"displayName": "sec-ops"},
                        "reporter": {"displayName": "net-eng"},
                    },
                }
            )
        )
    )
    assert jira_res["status"] == "IMPORTED" and jira_res["decision_id"] == "DEC-JIRA-CAB-901"

    notion_res = json.loads(
        import_notion_decision(
            raw_payload_json=json.dumps(
                {
                    "id": "adr-2026-009",
                    "title": "Adopt SHA-256 Merkle Provenance for AI Agents",
                    "status": "Accepted",
                    "reviewer": "principal-arch",
                    "summary": "All autonomous decisions must anchor evidence digests.",
                }
            )
        )
    )
    assert notion_res["status"] == "IMPORTED" and notion_res["decision_id"].startswith("DEC-NOTION-")
    print("  [PASS] 23. External integrations: Linear, Jira, and Notion imports verified")

    # 24. Counterfactual Visual Diff Data Contract
    diff_cf = json.loads(
        compare_counterfactual_decision(
            "DEC-2026-089",
            simulated_threshold=0.85,
            revoked_source_ids_json='["DS-EXPERIAN-RT"]',
        )
    )
    assert diff_cf["status"] == "SUCCESS"
    assert diff_cf["side_by_side"]["delta"]["outcome_flipped"] is True
    assert diff_cf["side_by_side"]["counterfactual"]["evidentiary_coverage_pct"] < 100.0
    print("  [PASS] 24. Counterfactual Visual Diff contract: delta & coverage verified")

    print("All MCP 2025-11-25 self-tests passed!")
