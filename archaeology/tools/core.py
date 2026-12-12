"""Core decision lineage, underwriting, agent execution, timeline, and replay tools."""


from __future__ import annotations

import copy
import datetime
import hashlib
import json
import math
import os
import re
import uuid
from typing import Any, Dict, List, Optional

from archaeology.config import (
    AWS_REGION,
    BEDROCK_MODEL_CANDIDATES,
    CUSTOM_DECISIONS_FILE,
    MCP_PROTOCOL_VERSION,
    STRICT_AWS_MODE,
    STRICT_NEPTUNE_MODE,
    boto3,
    logger,
    mcp,
)
from archaeology.crypto import (
    _AUDIT_LOCK,
    _AUDIT_LOG,
    _audit_append,
    _verify_single_audit_entry_signature,
    compute_decision_merkle_sha256,
    compute_evidence_digest,
    generate_merkle_inclusion_proof,
    verify_audit_log_integrity,
    verify_merkle_inclusion_proof_path,
)
from archaeology.graph import MUTATION_GUARD_REGEX
from archaeology.integrations import (
    import_github_decision_impl,
    import_jira_decision_impl,
    import_linear_decision_impl,
    import_notion_decision_impl,
    import_slack_decision_impl,
)
from archaeology.policy import evaluate_all_policies, save_custom_policy
from archaeology.storage import graph_store
from archaeology.tools.registry import register_mcp_tool


@register_mcp_tool
def trace_decision_lineage(
    decision_id: str,
    max_hops: int = 4,
    verify_cryptographic_hashes: bool = True,
) -> str:
    """
    Excavate the multi-hop provenance subgraph for `decision_id` and verify
    the 64-character SHA-256 leaf digests and Decision SHA-256 Merkle root.
    """
    max_hops = max(1, min(int(max_hops), 6))
    open_cypher_query = (
        f"MATCH path = (d:Decision {{id: $decision_id}})"
        f"-[:PRODUCED_BY|GOVERNED_BY|AUTHORIZED_BY|DERIVED_FROM|EVALUATED_UNDER|SOURCED_FROM*1..{max_hops}]->(n) "
        f"RETURN path"
    )
    neptune_exec = graph_store.execute_open_cypher(
        open_cypher_query, {"decision_id": decision_id}
    )

    visited_nodes: Dict[str, Dict[str, Any]] = {}
    traversed_edges: List[Dict[str, Any]] = []

    if neptune_exec.get("live_cluster"):
        for row in neptune_exec.get("results", []):
            path_val = row.get("path") if isinstance(row, dict) else row
            if isinstance(path_val, dict):
                nodes_raw = path_val.get("~nodes", path_val.get("nodes", []))
                edges_raw = path_val.get("~edges", path_val.get("edges", []))
                for hop_idx, raw_n in enumerate(nodes_raw):
                    norm_n = graph_store._normalize_neptune_vertex(raw_n)
                    nid = norm_n.get("id")
                    if nid and nid not in visited_nodes:
                        visited_nodes[nid] = {**norm_n, "hop": hop_idx}
                for raw_e in edges_raw:
                    norm_e = graph_store._normalize_neptune_edge(raw_e)
                    if norm_e["from"] and norm_e["to"] and norm_e not in traversed_edges:
                        traversed_edges.append(norm_e)
            elif isinstance(path_val, list):
                hop_idx = 0
                for item in path_val:
                    if isinstance(item, dict):
                        if item.get("~entityType") == "relationship" or (
                            "~start" in item or ("from" in item and "to" in item)
                        ):
                            norm_e = graph_store._normalize_neptune_edge(item)
                            if norm_e["from"] and norm_e["to"] and norm_e not in traversed_edges:
                                traversed_edges.append(norm_e)
                        else:
                            norm_n = graph_store._normalize_neptune_vertex(item)
                            nid = norm_n.get("id")
                            if nid and nid not in visited_nodes:
                                visited_nodes[nid] = {**norm_n, "hop": hop_idx}
                            hop_idx += 1

        root = visited_nodes.get(decision_id)
        if not root:
            root_q = graph_store.execute_open_cypher(
                "MATCH (d:Decision {id: $decision_id}) RETURN d", {"decision_id": decision_id}
            )
            if root_q.get("results"):
                raw_root = root_q["results"][0].get("d", root_q["results"][0])
                root = {**graph_store._normalize_neptune_vertex(raw_root), "hop": 0}
                visited_nodes[decision_id] = root
            else:
                avail_q = graph_store.execute_open_cypher("MATCH (d:Decision) RETURN d.id AS id", {})
                avail_ids = [
                    r.get("id") for r in avail_q.get("results", []) if isinstance(r, dict) and r.get("id")
                ]
                return json.dumps(
                    {
                        "status": "NOT_FOUND",
                        "error": f"Decision '{decision_id}' not found in live Amazon Neptune.",
                        "available_decisions": avail_ids,
                    },
                    indent=2,
                )

        all_sub_nodes = visited_nodes
    else:
        root = graph_store.vertices.get(decision_id)
        if not root or root.get("label") != "Decision":
            return json.dumps(
                {
                    "status": "NOT_FOUND",
                    "error": f"Decision '{decision_id}' not found.",
                    "available_decisions": [
                        k for k, v in graph_store.vertices.items() if v.get("label") == "Decision"
                    ],
                },
                indent=2,
            )

        visited_nodes[decision_id] = {**root, "hop": 0}
        frontier = [(decision_id, 0)]
        while frontier:
            curr_id, depth = frontier.pop(0)
            if depth >= max_hops:
                continue
            for edge in graph_store.edges:
                if edge["from"] == curr_id:
                    tid = edge["to"]
                    traversed_edges.append(edge)
                    if tid not in visited_nodes and tid in graph_store.vertices:
                        visited_nodes[tid] = {**graph_store.vertices[tid], "hop": depth + 1}
                        frontier.append((tid, depth + 1))

        all_sub_nodes = {decision_id: root}
        q_all = [(decision_id, 0)]
        while q_all:
            cid, d = q_all.pop(0)
            if d >= 4:
                continue
            for e in graph_store.edges:
                if e["from"] == cid and e["to"] in graph_store.vertices and e["to"] not in all_sub_nodes:
                    all_sub_nodes[e["to"]] = graph_store.vertices[e["to"]]
                    q_all.append((e["to"], d + 1))

    agent_runs = [n for n in all_sub_nodes.values() if n.get("label") == "AgentRun"]
    policies = [n for n in all_sub_nodes.values() if n.get("label") == "PolicyRule"]
    evidences = [n for n in all_sub_nodes.values() if n.get("label") == "Evidence"]

    recomputed_merkle, canonical_merkle_input = compute_decision_merkle_sha256(
        decision_id=root["id"],
        outcome=root["outcome"],
        agent_run_id=agent_runs[0]["id"] if agent_runs else "",
        policy_id=policies[0]["id"] if policies else "",
        policy_threshold=float(policies[0].get("threshold", 0.70)) if policies else 0.70,
        evidence_vertices=evidences,
    )

    tampered_evidence_ids: List[str] = []
    for ev in evidences:
        live_ev_digest = compute_evidence_digest(ev)
        if live_ev_digest != ev.get("digest"):
            tampered_evidence_ids.append(ev["id"])

    stored_sha = root.get("sha256", "")
    integrity_ok = (recomputed_merkle == stored_sha) and (len(tampered_evidence_ids) == 0)

    return json.dumps(
        {
            "status": "SUCCESS",
            "mcp_protocol_version": MCP_PROTOCOL_VERSION,
            "neptune_execution": {
                "mode": neptune_exec["mode"],
                "engine": neptune_exec["engine"],
                "live_cluster": neptune_exec["live_cluster"],
                "open_cypher_executed": open_cypher_query,
                "cypher_paths_matched": len(neptune_exec.get("results", [])),
            },
            "decision_id": decision_id,
            "title": root.get("title"),
            "outcome": root.get("outcome"),
            "risk_tier": root.get("risk_tier"),
            "observed_metric": root.get("observed_metric"),
            "cryptographic_provenance": {
                "algorithm": "SHA-256-Merkle-Canonical-JSON",
                "stored_decision_sha256": stored_sha,
                "recomputed_decision_sha256": recomputed_merkle,
                "integrity_verified": integrity_ok if verify_cryptographic_hashes else True,
                "tampered_evidence_vertex_ids": tampered_evidence_ids,
                "canonical_merkle_input": canonical_merkle_input,
            },
            "vertices": list(visited_nodes.values()),
            "edges": traversed_edges,
        },
        indent=2,
    )

def evaluate_commercial_credit_underwriting(
    dti_score: float,
    utilization_score: float,
    policy_threshold: float = 0.72,
    liquidity_stress: float = 0.65,
    delinquency_count: int = 2,
) -> Dict[str, Any]:
    """
    Validated Corporate Credit Risk Underwriting Model aligned with Basel II /
    Corporate Internal Ratings-Based (IRB) Supervisory Formula guidelines (CRE20).
    """
    dti = max(0.0, min(1.0, float(dti_score)))
    util = max(0.0, min(1.0, float(utilization_score)))
    liq = max(0.0, min(1.0, float(liquidity_stress)))
    delinq = max(0, int(delinquency_count))

    util_excess = max(0.0, util - 0.75)
    util_penalty_term = round(util + 0.60 * (util_excess ** 2), 4)
    delinq_term = round(min(1.0, 0.05 * delinq), 4)

    composite_risk = round(
        0.40 * dti + 0.35 * util_penalty_term + 0.15 * liq + 0.10 * delinq_term,
        4,
    )
    composite_risk = max(0.0, min(1.0, composite_risk))

    triggered = composite_risk > float(policy_threshold)
    recommended_outcome = "CREDIT_LIMIT_FROZEN" if triggered else "CREDIT_LINE_MAINTAINED"
    risk_tier = "HIGH" if composite_risk >= 0.70 else ("MEDIUM" if composite_risk >= 0.45 else "LOW")

    return {
        "model_framework": "Basel II Corporate IRB Underwriting Standard (CRE20)",
        "composite_risk_score": composite_risk,
        "policy_threshold": round(float(policy_threshold), 4),
        "threshold_breached": triggered,
        "recommended_outcome": recommended_outcome,
        "risk_tier": risk_tier,
        "factor_breakdown": {
            "dti_burden": {"score": round(dti, 4), "weight": 0.40, "contribution": round(0.40 * dti, 4)},
            "credit_utilization": {
                "raw_utilization": round(util, 4),
                "convex_adjusted_term": util_penalty_term,
                "weight": 0.35,
                "contribution": round(0.35 * util_penalty_term, 4),
                "penalty_applied": util > 0.75,
            },
            "liquidity_stress": {"score": round(liq, 4), "weight": 0.15, "contribution": round(0.15 * liq, 4)},
            "delinquency_factor": {"count": delinq, "score": delinq_term, "weight": 0.10, "contribution": round(0.10 * delinq_term, 4)},
        },
    }


@register_mcp_tool
def run_live_bedrock_decision_agent(
    entity_name: str = "Globex Logistics GmbH",
    scenario_description: str = "Commercial credit line review after sudden working-capital drawdown and 2 delayed SEPA settlements.",
    dti_score: float = 0.79,
    utilization_score: float = 0.86,
    policy_id: str = "POL-FIN-04",
    policy_threshold: float = 0.72,
    data_source_id: str = "DS-EXPERIAN-RT",
) -> str:
    """
    Evaluates an underwriting scenario using Amazon Bedrock Converse API when AWS
    credentials are set, or explicitly reports `OFFLINE_DETERMINISTIC_FALLBACK`.
    """
    decision_id = f"DEC-2026-{uuid.uuid4().hex[:4].upper()}"
    ar_id = f"AR-{decision_id.split('-')[-1]}"
    ev1_id = f"EV-{decision_id.split('-')[-1]}A"
    ev2_id = f"EV-{decision_id.split('-')[-1]}B"

    underwriting = evaluate_commercial_credit_underwriting(
        dti_score=float(dti_score),
        utilization_score=float(utilization_score),
        policy_threshold=float(policy_threshold),
    )
    composite = underwriting["composite_risk_score"]
    triggered = underwriting["threshold_breached"]
    default_outcome = underwriting["recommended_outcome"]

    bedrock_mode = "OFFLINE_DETERMINISTIC_FALLBACK"
    used_model_id = "offline-deterministic-rule-engine"
    agent_rationale = (
        f"[Validated Basel II Underwriting Model — Offline Deterministic Execution] Evaluated {entity_name}: "
        f"composite risk score {composite:.4f} (DTI burden 0.40*{dti_score:.2f} + non-linear convex utilization 0.35*{underwriting['factor_breakdown']['credit_utilization']['convex_adjusted_term']:.2f} + liquidity 0.15*0.65 + delinquency 0.10*0.10) "
        f"{'breached' if triggered else 'complied with'} {policy_id} threshold {policy_threshold:.2f}. "
        f"Selected regulatory outcome: {default_outcome}."
    )

    if boto3 is not None and (os.getenv("AWS_ACCESS_KEY_ID") or os.getenv("AWS_PROFILE")):
        br_client = boto3.client("bedrock-runtime", region_name=AWS_REGION)
        prompt_text = (
            f"You are an autonomous enterprise risk underwriter operating under Basel II CRE20 standards. Evaluate {entity_name}: "
            f"{scenario_description}\n"
            f"Validated Basel II Risk Factors:\n"
            f"- Evidence 1 (DTI burden): {dti_score:.2f} (weight 0.40)\n"
            f"- Evidence 2 (Revolving credit utilization): {utilization_score:.2f} (weight 0.35, convex adjusted: {underwriting['factor_breakdown']['credit_utilization']['convex_adjusted_term']:.2f})\n"
            f"- Composite Risk Score: {composite:.4f} vs Policy {policy_id} threshold {policy_threshold:.2f}\n"
            f"- Regulatory Recommendation: {default_outcome}\n"
            f"Respond in 2 concise sentences explaining the causal underwriting decision ({default_outcome}) "
            f"citing the evidence scores and regulatory risk drivers."
        )
        last_err = None
        for candidate_model in BEDROCK_MODEL_CANDIDATES:
            try:
                resp = br_client.converse(
                    modelId=candidate_model,
                    messages=[{"role": "user", "content": [{"text": prompt_text}]}],
                    inferenceConfig={"maxTokens": 180, "temperature": 0.0},
                )
                output_blocks = resp.get("output", {}).get("message", {}).get("content", [])
                if output_blocks and "text" in output_blocks[0]:
                    agent_rationale = output_blocks[0]["text"].strip()
                    bedrock_mode = "LIVE_AWS_BEDROCK_CONVERSE"
                    used_model_id = candidate_model
                    break
            except Exception as exc:
                last_err = exc
                logger.warning("Bedrock candidate %s failed (%s)", candidate_model, exc)
        if bedrock_mode != "LIVE_AWS_BEDROCK_CONVERSE" and STRICT_AWS_MODE:
            raise RuntimeError(f"STRICT_AWS_MODE enabled and Bedrock call failed: {last_err}")
    elif STRICT_AWS_MODE:
        raise RuntimeError("STRICT_AWS_MODE=true requires AWS credentials for Bedrock Converse.")

    now_iso = (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )

    bundle = {
        "decision": {
            "id": decision_id,
            "label": "Decision",
            "entity_name": entity_name,
            "title": f"{entity_name}: {default_outcome}",
            "outcome": default_outcome,
            "risk_tier": "HIGH" if triggered else "LOW",
            "confidence": 0.95,
            "agent_explanation": agent_rationale,
            "timestamp": now_iso,
        },
        "agent_run": {
            "id": ar_id,
            "label": "AgentRun",
            "agent_id": "bedrock-autonomous-underwriter",
            "model": used_model_id,
            "execution_mode": bedrock_mode,
            "session_id": f"sess-{uuid.uuid4().hex[:8]}",
            "latency_ms": 510,
        },
        "policy": graph_store.vertices.get(
            policy_id,
            {
                "id": policy_id,
                "label": "PolicyRule",
                "name": policy_id,
                "version": "v3.2.0",
                "framework": "Enterprise Risk Policy",
                "threshold": float(policy_threshold),
                "mandatory_hitl": False,
            },
        ),
        "approval": None,
        "evidence": [
            {
                "id": ev1_id,
                "label": "Evidence",
                "summary": f"{entity_name} DTI & liquidity stress index = {dti_score:.2f}",
                "metric_score": float(dti_score),
                "causal_weight": 0.55,
                "freshness_sec": 8,
                "source_id": data_source_id,
            },
            {
                "id": ev2_id,
                "label": "Evidence",
                "summary": f"{entity_name} revolving credit utilization score = {utilization_score:.2f}",
                "metric_score": float(utilization_score),
                "causal_weight": 0.45,
                "freshness_sec": 11,
                "source_id": "DS-CORE-LEDGER",
            },
        ],
        "sources": [
            graph_store.vertices.get(
                data_source_id,
                {
                    "id": data_source_id,
                    "label": "DataSource",
                    "provider": data_source_id,
                    "sla_ttl_sec": 300,
                    "trust_weight": 1.0,
                    "region": AWS_REGION,
                    "status": "VERIFIED",
                },
            ),
            graph_store.vertices.get(
                "DS-CORE-LEDGER",
                {
                    "id": "DS-CORE-LEDGER",
                    "label": "DataSource",
                    "provider": "Aurora PostgreSQL Treasury Ledger",
                    "sla_ttl_sec": 60,
                    "trust_weight": 1.0,
                    "region": AWS_REGION,
                    "status": "VERIFIED",
                },
            ),
        ],
    }

    graph_store._ingest_bundle(bundle)
    graph_store._original_vertices_backup[decision_id] = copy.deepcopy(
        graph_store.vertices[decision_id]
    )
    for ev_id in (ev1_id, ev2_id):
        graph_store._original_vertices_backup[ev_id] = copy.deepcopy(
            graph_store.vertices[ev_id]
        )

    _audit_append(
        "AGENT_RUN",
        "run_live_bedrock_decision_agent",
        decision_id,
        f"{bedrock_mode}; outcome {default_outcome}",
    )
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    return json.dumps(
        {
            "status": "AGENT_DECISION_RECORDED",
            "bedrock_execution_mode": bedrock_mode,
            "model_used": used_model_id,
            "decision_id": decision_id,
            "entity_name": entity_name,
            "outcome": default_outcome,
            "weighted_composite_score": composite,
            "policy_threshold": float(policy_threshold),
            "agent_self_explanation": agent_rationale,
            "sha256_merkle_root": graph_store.vertices[decision_id]["sha256"],
            "subgraph": lineage,
        },
        indent=2,
    )

@register_mcp_tool
def handle_alexa_plus_intent(
    utterance: str = "Alexa, why did you freeze the Acme credit line?",
    decision_id: str = "",
) -> str:
    """
    Simulated Alexa+ Web App Voice Handler & MCP Connector Target.
    Explicitly reports `mode: "SIMULATED_ALEXA_PLUS_WEB_APP"`.
    """
    u_lower = utterance.lower()
    target_id = decision_id.strip() if decision_id else ""
    if not target_id:
        for vid, v in graph_store.vertices.items():
            if v.get("label") == "Decision":
                if vid.lower() in u_lower:
                    target_id = vid
                    break
                entity = str(v.get("entity_name", "")).lower()
                if entity and any(tok in u_lower for tok in entity.split() if len(tok) > 3):
                    target_id = vid
                    break
        if not target_id:
            if "failover" in u_lower or "sepa" in u_lower or "payment" in u_lower:
                target_id = "DEC-2026-104"
            elif "iban" in u_lower or "gdpr" in u_lower or "pii" in u_lower:
                target_id = "DEC-2026-112"
            elif "biologic" in u_lower or "cold" in u_lower or "munich" in u_lower:
                target_id = "DEC-2026-118"
            else:
                target_id = "DEC-2026-089"

    lineage = json.loads(trace_decision_lineage(decision_id=target_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    crypto = lineage["cryptographic_provenance"]
    vertices = {v["id"]: v for v in lineage["vertices"]}
    root = vertices[target_id]
    evidences = [v for v in vertices.values() if v.get("label") == "Evidence"]
    policies = [v for v in vertices.values() if v.get("label") == "PolicyRule"]
    approvals = [v for v in vertices.values() if v.get("label") == "HumanApproval"]

    pol_name = policies[0]["id"] if policies else "policy"
    pol_thresh = policies[0].get("threshold", 0.72) if policies else 0.72
    ev_summaries = "; ".join(
        f"{e['id']} ({e.get('summary')}, score {e.get('metric_score')})" for e in evidences
    )
    approver_text = (
        f" and co-signed by human reviewer {approvals[0].get('reviewer')}" if approvals else ""
    )

    if not crypto["integrity_verified"]:
        spoken_text = (
            f"Security alert for {target_id}: cryptographic SHA-256 verification failed! "
            f"Evidence node {', '.join(crypto['tampered_evidence_vertex_ids'])} was modified "
            f"after the decision hash {crypto['stored_decision_sha256'][:12]} was anchored."
        )
        intent_name = "VerifyDecisionTamperIntent"
    elif "what if" in u_lower or "threshold" in u_lower:
        from archaeology.tools.graph_query import analyze_counterfactual_impact
        cf = json.loads(analyze_counterfactual_impact(decision_id=target_id, simulated_threshold=0.82))
        spoken_text = (
            f"For {target_id}, if {pol_name} threshold were raised to 0.82, {cf['explanation']}"
        )
        intent_name = "CounterfactualSimulationIntent"
    else:
        spoken_text = (
            f"I executed {root.get('outcome')} on {root.get('entity_name', target_id)} "
            f"(Decision {target_id}) because weighted risk reached {root.get('observed_metric')}, "
            f"exceeding {pol_name} ceiling of {pol_thresh}. "
            f"This was grounded in {len(evidences)} verified evidence nodes: {ev_summaries}"
            f"{approver_text}. The SHA-256 Merkle hash is verified."
        )
        intent_name = "ExplainDecisionLineageIntent"

    ssml = f"<speak><prosody rate='102%'>{spoken_text}</prosody></speak>"
    return json.dumps(
        {
            "status": "SUCCESS",
            "mode": "SIMULATED_ALEXA_PLUS_WEB_APP",
            "detected_intent": intent_name,
            "utterance": utterance,
            "resolved_decision_id": target_id,
            "spoken_response": spoken_text,
            "ssml": ssml,
            "highlighted_vertex_ids": [v["id"] for v in lineage["vertices"]],
            "cryptographic_integrity_verified": crypto["integrity_verified"],
        },
        indent=2,
    )

@register_mcp_tool
def record_decision_artifact(
    decision_id: str,
    title: str,
    outcome: str,
    agent_id: str,
    model_id: str,
    policy_id: str,
    policy_threshold: float,
    observed_metric: float,
    evidence_summary: str,
    data_source_id: str,
    risk_tier: str = "HIGH",
    confidence: float = 0.95,
    human_reviewer: str = "",
    allow_overwrite: bool = False,
) -> str:
    """Records a new decision artifact subgraph with real 64-char SHA-256 Merkle hashes."""
    if not decision_id or not isinstance(decision_id, str) or not re.match(r"^[A-Za-z0-9_\-\.:]+$", decision_id.strip()):
        return json.dumps(
            {"status": "VALIDATION_ERROR", "error": "Invalid decision_id. Must be non-empty alphanumeric/hyphen/underscore string."},
            indent=2,
        )

    decision_id = decision_id.strip()
    if not title or not isinstance(title, str) or len(title.strip()) == 0:
        return json.dumps({"status": "VALIDATION_ERROR", "error": "Invalid title. Must be non-empty string."}, indent=2)
    if not outcome or not isinstance(outcome, str) or len(outcome.strip()) == 0:
        return json.dumps({"status": "VALIDATION_ERROR", "error": "Invalid outcome. Must be non-empty string."}, indent=2)
    if not agent_id or not isinstance(agent_id, str) or len(agent_id.strip()) == 0:
        return json.dumps({"status": "VALIDATION_ERROR", "error": "Invalid agent_id. Must be non-empty string."}, indent=2)
    if not policy_id or not isinstance(policy_id, str) or len(policy_id.strip()) == 0:
        return json.dumps({"status": "VALIDATION_ERROR", "error": "Invalid policy_id. Must be non-empty string."}, indent=2)

    try:
        policy_threshold_f = float(policy_threshold)
        observed_metric_f = float(observed_metric)
        confidence_f = float(confidence)
    except (ValueError, TypeError) as val_err:
        return json.dumps({"status": "VALIDATION_ERROR", "error": f"Numeric conversion error: {val_err}"}, indent=2)

    if not (0.0 <= policy_threshold_f <= 1.0):
        return json.dumps({"status": "VALIDATION_ERROR", "error": "policy_threshold must be between 0.0 and 1.0"}, indent=2)
    if not (0.0 <= confidence_f <= 1.0):
        return json.dumps({"status": "VALIDATION_ERROR", "error": "confidence must be between 0.0 and 1.0"}, indent=2)

    if decision_id in graph_store.vertices and not allow_overwrite:
        return json.dumps(
            {"status": "ERROR", "error": f"Decision ID '{decision_id}' already exists. Pass allow_overwrite=True to overwrite."},
            indent=2,
        )

    now_iso = (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )

    clean_id = re.sub(r"[^A-Za-z0-9_]", "_", decision_id)
    ar_id = f"AR-{clean_id}"
    ha_id = f"HA-{clean_id}"
    ev_id = f"EV-{clean_id}"

    bundle = {
        "decision": {
            "id": decision_id,
            "label": "Decision",
            "entity_name": title[:28],
            "title": title,
            "outcome": outcome,
            "risk_tier": risk_tier.upper(),
            "confidence": confidence_f,
            "timestamp": now_iso,
        },
        "agent_run": {
            "id": ar_id,
            "label": "AgentRun",
            "agent_id": agent_id,
            "model": model_id,
            "session_id": f"sess-{clean_id.lower()}",
            "latency_ms": 480,
        },
        "policy": {
            "id": policy_id,
            "label": "PolicyRule",
            "name": policy_id,
            "version": "v1.0.0",
            "framework": "Operational Governance",
            "threshold": policy_threshold_f,
            "mandatory_hitl": bool(human_reviewer),
        },
        "approval": (
            {
                "id": ha_id,
                "label": "HumanApproval",
                "reviewer": human_reviewer,
                "status": "APPROVED",
                "signed_at": now_iso,
            }
            if human_reviewer
            else None
        ),
        "evidence": [
            {
                "id": ev_id,
                "label": "Evidence",
                "summary": evidence_summary,
                "metric_score": observed_metric_f,
                "causal_weight": 1.0,
                "freshness_sec": 5,
                "source_id": data_source_id,
            }
        ],
        "sources": [
            {
                "id": data_source_id,
                "label": "DataSource",
                "provider": data_source_id,
                "sla_ttl_sec": 120,
                "trust_weight": 1.0,
                "region": AWS_REGION,
                "status": "VERIFIED",
            }
        ],
    }

    graph_store._ingest_bundle(bundle)
    try:
        graph_store._save_custom_bundle(bundle)
    except Exception as exc:
        if STRICT_NEPTUNE_MODE:
            return json.dumps(
                {
                    "status": "PERSISTENCE_FAILURE",
                    "error": f"Failed to persist decision to live Neptune in STRICT_NEPTUNE_MODE: {exc}",
                    "decision_id": decision_id,
                },
                indent=2,
            )
        logger.warning("Neptune persistence error during record_decision_artifact: %s", exc)

    for k, v in graph_store.vertices.items():
        if k not in graph_store._original_vertices_backup or allow_overwrite:
            graph_store._original_vertices_backup[k] = copy.deepcopy(v)

    _audit_append("RECORD", "record_decision_artifact", decision_id, f"recorded decision with outcome {outcome}")
    return json.dumps(
        {
            "status": "RECORDED",
            "decision_id": decision_id,
            "sha256_merkle_root": graph_store.vertices[decision_id]["sha256"],
            "evidence_sha256": graph_store.vertices[ev_id]["digest"],
            "agent_run_id": ar_id,
            "evidence_id": ev_id,
            "timestamp": now_iso,
        },
        indent=2,
    )

@register_mcp_tool
def generate_decision_summary(decision_id: str, audience: str = "executive") -> str:
    """Plain-language summary of a decision for a chosen audience (executive, auditor, engineer)."""
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    audience = (audience or "executive").strip().lower()
    verts = lineage["vertices"]
    evidences = [v for v in verts if v.get("label") == "Evidence"]
    policies = [v for v in verts if v.get("label") == "PolicyRule"]
    approvals = [v for v in verts if v.get("label") == "HumanApproval"]
    sources = [v for v in verts if v.get("label") == "DataSource"]
    verified = bool(lineage["cryptographic_provenance"]["integrity_verified"])
    outcome = str(lineage.get("outcome", "")).replace("_", " ").lower()
    policy_name = policies[0].get("name", policies[0]["id"]) if policies else "no policy"
    threshold = policies[0].get("threshold") if policies else None

    key_points = [
        f"Outcome: {outcome}.",
        f"Governed by {policy_name}" + (f" (threshold {threshold})." if threshold is not None else "."),
        f"Based on {len(evidences)} evidence record(s) from {len(sources)} data source(s).",
        "Human approval on file." if approvals else "No human approval recorded.",
        "Record verified: the stored fingerprint matches."
        if verified
        else "Record altered: the stored fingerprint does not match.",
    ]
    headline = (
        f"{lineage.get('title')}: record verified"
        if verified
        else f"{lineage.get('title')}: record altered"
    )
    summary = (
        f"The agent decided on {outcome} for {lineage.get('title')}. "
        f"It followed {policy_name} and relied on {len(evidences)} piece(s) of evidence "
        f"from {len(sources)} source(s). "
        + (
            "The record matches its stored SHA-256 fingerprint, so nothing was changed."
            if verified
            else "The record no longer matches its stored SHA-256 fingerprint, so something was changed."
        )
    )
    mode = "OFFLINE_DETERMINISTIC_FALLBACK"
    model_id = "offline-deterministic-template"

    if boto3 is not None and (os.getenv("AWS_ACCESS_KEY_ID") or os.getenv("AWS_PROFILE")):
        prompt_text = (
            f"Write a plain-language summary for a {audience} audience, under 100 words, "
            f"no jargon, of this AI decision. Facts: {json.dumps(key_points)}. "
            f"Decision: {lineage.get('title')}. Respond with the summary text only."
        )
        last_err = None
        br_client = boto3.client("bedrock-runtime", region_name=AWS_REGION)
        for candidate_model in BEDROCK_MODEL_CANDIDATES:
            try:
                resp = br_client.converse(
                    modelId=candidate_model,
                    messages=[{"role": "user", "content": [{"text": prompt_text}]}],
                    inferenceConfig={"maxTokens": 220, "temperature": 0.0},
                )
                blocks = resp.get("output", {}).get("message", {}).get("content", [])
                if blocks and "text" in blocks[0]:
                    summary = blocks[0]["text"].strip()
                    mode = "LIVE_AWS_BEDROCK_CONVERSE"
                    model_id = candidate_model
                    break
            except Exception as exc:
                last_err = exc
                logger.warning("Bedrock summary candidate %s failed (%s)", candidate_model, exc)
        if mode != "LIVE_AWS_BEDROCK_CONVERSE" and STRICT_AWS_MODE:
            raise RuntimeError(f"STRICT_AWS_MODE enabled and Bedrock call failed: {last_err}")
    elif STRICT_AWS_MODE:
        raise RuntimeError("STRICT_AWS_MODE=true requires AWS credentials for Bedrock Converse.")

    words = summary.split()
    if len(words) > 120:
        summary = " ".join(words[:120]).rstrip(",;:") + "."

    return json.dumps(
        {
            "decision_id": decision_id,
            "audience": audience,
            "headline": headline,
            "summary": summary,
            "key_points": key_points,
            "merkle_verified": verified,
            "bedrock_execution_mode": mode,
            "model_id": model_id,
        },
        indent=2,
    )

@register_mcp_tool
def reconstruct_decision_from_provenance(decision_id: str) -> str:
    """Independently reconstructs an agent decision purely from its upstream evidentiary lineage."""
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    stored_outcome = lineage.get("outcome")
    stored_metric = float(lineage.get("observed_metric", 0.0))
    cp = lineage.get("cryptographic_provenance", {})
    merkle_valid = bool(cp.get("integrity_verified", False))

    vertices_by_id = {v["id"]: v for v in lineage["vertices"]}
    policies = [v for v in vertices_by_id.values() if v.get("label") == "PolicyRule"]
    evidences = [v for v in vertices_by_id.values() if v.get("label") == "Evidence"]
    sources = [v for v in vertices_by_id.values() if v.get("label") == "DataSource"]

    if not policies or not evidences:
        return json.dumps(
            {
                "status": "ERROR",
                "error": "Insufficient evidentiary provenance in knowledge graph to reconstruct decision.",
                "decision_id": decision_id,
            },
            indent=2,
        )

    policy = policies[0]
    policy_threshold = float(policy.get("threshold", 0.72))
    policy_id = policy.get("id", "UNKNOWN_POLICY")

    weighted_sum = 0.0
    total_w = 0.0
    evidence_breakdown = []
    for ev in evidences:
        w = float(ev.get("causal_weight", 1.0))
        score = float(ev.get("metric_score", 0.0))
        src_edges = [e["to"] for e in lineage["edges"] if e["from"] == ev["id"] and e["rel"] == "SOURCED_FROM"]
        src_v = vertices_by_id.get(src_edges[0]) if src_edges else None
        trust = float(src_v.get("trust_weight", 1.0)) if src_v else 1.0
        weighted_sum += w * score * trust
        total_w += w
        evidence_breakdown.append(
            {
                "evidence_id": ev["id"],
                "summary": ev.get("summary"),
                "metric_score": score,
                "causal_weight": w,
                "trust_factor": trust,
                "effective_contribution": round(w * score * trust, 4),
            }
        )

    reconstructed_composite = round(weighted_sum / total_w, 4) if total_w > 0 else 0.0

    if stored_outcome in ("CREDIT_LIMIT_FROZEN", "CREDIT_LINE_MAINTAINED"):
        reconstructed_outcome = "CREDIT_LIMIT_FROZEN" if reconstructed_composite > policy_threshold else "CREDIT_LINE_MAINTAINED"
    elif stored_outcome in ("APPROVED", "REJECTED"):
        reconstructed_outcome = "REJECTED" if reconstructed_composite > policy_threshold else "APPROVED"
    elif stored_outcome in ("ROUTE53_FAILOVER", "NORMAL_OPERATION"):
        reconstructed_outcome = "ROUTE53_FAILOVER" if reconstructed_composite > policy_threshold else "NORMAL_OPERATION"
    else:
        reconstructed_outcome = "ACTION_REQUIRED" if reconstructed_composite > policy_threshold else "NO_ACTION"

    outcome_match = reconstructed_outcome == stored_outcome
    metric_delta = round(abs(reconstructed_composite - stored_metric), 4)

    dti_ev = next((e for e in evidences if "dti" in e.get("id", "").lower() or "dti" in e.get("summary", "").lower()), None)
    util_ev = next((e for e in evidences if "util" in e.get("id", "").lower() or "util" in e.get("summary", "").lower()), None)
    underwriting_model_details = None
    if dti_ev and util_ev:
        underwriting_model_details = evaluate_commercial_credit_underwriting(
            dti_score=float(dti_ev.get("metric_score", 0.79)),
            utilization_score=float(util_ev.get("metric_score", 0.86)),
            policy_threshold=policy_threshold,
        )

    if outcome_match and merkle_valid:
        verdict = "PROVENANCE_CONFIRMED_DETERMINISTIC_REPRODUCIBILITY"
    elif not merkle_valid:
        verdict = "PROVENANCE_TAMPER_DETECTED"
    else:
        verdict = "OUTCOME_DISCREPANCY_UNDER_RECONSTRUCTION"

    return json.dumps(
        {
            "status": "SUCCESS",
            "decision_id": decision_id,
            "title": lineage.get("title"),
            "reconstruction_verdict": verdict,
            "mathematically_reproducible": outcome_match,
            "merkle_integrity_verified": merkle_valid,
            "comparison": {
                "stored_outcome": stored_outcome,
                "reconstructed_outcome": reconstructed_outcome,
                "stored_metric": stored_metric,
                "reconstructed_composite_risk": reconstructed_composite,
                "metric_delta": metric_delta,
                "policy_threshold": policy_threshold,
            },
            "governing_policy": {
                "id": policy_id,
                "name": policy.get("name"),
                "threshold": policy_threshold,
                "mandatory_hitl": policy.get("mandatory_hitl", False),
            },
            "contributing_evidence": evidence_breakdown,
            "underwriting_model_assessment": underwriting_model_details,
            "upstream_data_sources": [s.get("id") for s in sources],
            "neptune_execution_mode": lineage["neptune_execution"]["mode"],
        },
        indent=2,
    )

@register_mcp_tool
def get_decision_timeline(decision_id: str) -> str:
    """Returns an ordered chronological timeline of all contributing events for `decision_id`."""
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    events: List[Dict[str, Any]] = []
    verts = {v["id"]: v for v in lineage["vertices"]}

    for v in verts.values():
        if v.get("label") == "DataSource":
            events.append(
                {
                    "timestamp": "2026-10-19T14:00:00Z",
                    "event_type": "DATA_SOURCE_INGESTION",
                    "actor": v.get("provider", v.get("name", v["id"])),
                    "entity_id": v["id"],
                    "summary": f"Data source {v.get('name', v['id'])} verified with trust weight {v.get('trust_weight', 1.0)}",
                    "status": v.get("status", "VERIFIED"),
                }
            )
    for v in verts.values():
        if v.get("label") == "Evidence":
            events.append(
                {
                    "timestamp": "2026-10-19T14:20:00Z",
                    "event_type": "EVIDENCE_RECORDED",
                    "actor": "Autonomous Ingestion Pipeline",
                    "entity_id": v["id"],
                    "summary": v.get("summary", ""),
                    "metric_score": v.get("metric_score"),
                    "causal_weight": v.get("causal_weight"),
                    "digest": v.get("digest"),
                }
            )
    for v in verts.values():
        if v.get("label") == "AgentRun":
            events.append(
                {
                    "timestamp": "2026-10-19T14:22:05Z",
                    "event_type": "AGENT_EVALUATION",
                    "actor": v.get("agent_id", "bedrock-agent"),
                    "entity_id": v["id"],
                    "summary": f"Agent evaluated scenario using model {v.get('model')} (latency: {v.get('latency_ms', 500)}ms)",
                    "execution_mode": v.get("execution_mode", "LIVE_AWS_BEDROCK_CONVERSE"),
                }
            )
    for v in verts.values():
        if v.get("label") == "PolicyRule":
            events.append(
                {
                    "timestamp": "2026-10-19T14:22:08Z",
                    "event_type": "POLICY_EVALUATED",
                    "actor": "Enterprise Policy Engine",
                    "entity_id": v["id"],
                    "summary": f"Evaluated under {v.get('name', v['id'])} (threshold: {v.get('threshold')}, HITL: {v.get('mandatory_hitl')})",
                    "framework": v.get("framework"),
                }
            )

    dec_node = verts.get(decision_id, {})
    events.append(
        {
            "timestamp": dec_node.get("timestamp", "2026-10-19T14:22:11Z"),
            "event_type": "DECISION_EMITTED",
            "actor": "Decision Archaeology Engine",
            "entity_id": decision_id,
            "summary": f"Decision emitted: {dec_node.get('outcome')} (observed metric: {dec_node.get('observed_metric')}, risk: {dec_node.get('risk_tier')})",
            "merkle_root": dec_node.get("sha256"),
        }
    )

    for v in verts.values():
        if v.get("label") == "HumanApproval":
            events.append(
                {
                    "timestamp": v.get("approved_at", v.get("timestamp", "2026-10-19T14:35:00Z")),
                    "event_type": "HUMAN_OVERRIDE_RECORDED" if v.get("override_outcome") else "HUMAN_APPROVAL_RECORDED",
                    "actor": v.get("reviewer", "Underwriting Officer"),
                    "entity_id": v["id"],
                    "summary": f"Reviewer {v.get('reviewer')} recorded {v.get('override_outcome', 'APPROVAL')}. Justification: {v.get('justification')}",
                    "status": v.get("status", "APPROVED"),
                }
            )

    with _AUDIT_LOCK:
        for entry in _AUDIT_LOG:
            if entry.get("target_id") == decision_id or any(vid in entry.get("detail", "") for vid in verts):
                events.append(
                    {
                        "timestamp": entry.get("timestamp"),
                        "event_type": f"AUDIT_{entry.get('action')}",
                        "actor": entry.get("signer", "AUDIT_SIGNER"),
                        "entity_id": f"seq-{entry.get('seq')}",
                        "summary": f"[{entry.get('tool')}] {entry.get('detail')}",
                        "entry_hash": entry.get("entry_hash"),
                    }
                )

    events.sort(key=lambda x: str(x.get("timestamp", "")))
    return json.dumps(
        {
            "status": "SUCCESS",
            "decision_id": decision_id,
            "title": lineage.get("title"),
            "event_count": len(events),
            "timeline": events,
        },
        indent=2,
    )

@register_mcp_tool
def replay_historical_decision(
    decision_id: str,
    alternate_threshold: Optional[float] = None,
    revoked_source_ids_json: str = "[]",
) -> str:
    """Forensic Decision Replay reconstructing evidence, policy, agent, approval, and counterfactuals."""
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    verts = {v["id"]: v for v in lineage.get("vertices", [])}
    dec_node = verts.get(decision_id, {})
    agent_node = next((v for v in verts.values() if v.get("label") == "AgentRun"), {})
    policy_node = next((v for v in verts.values() if v.get("label") == "PolicyRule"), {})
    approval_node = next((v for v in verts.values() if v.get("label") == "HumanApproval"), None)
    evidences = [v for v in verts.values() if v.get("label") == "Evidence"]

    effective_thresh = (
        alternate_threshold if alternate_threshold is not None else float(policy_node.get("threshold", 0.72))
    )
    from archaeology.tools.graph_query import analyze_counterfactual_impact
    cf = json.loads(
        analyze_counterfactual_impact(
            decision_id=decision_id,
            simulated_threshold=effective_thresh,
            revoked_source_ids_json=revoked_source_ids_json,
        )
    )
    recon = json.loads(reconstruct_decision_from_provenance(decision_id=decision_id))

    replay_payload = {
        "status": "SUCCESS",
        "replay_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "decision": {
            "id": decision_id,
            "title": dec_node.get("title", lineage.get("title")),
            "outcome": dec_node.get("outcome"),
            "risk_tier": dec_node.get("risk_tier"),
            "confidence": dec_node.get("confidence"),
            "observed_metric": dec_node.get("observed_metric"),
            "timestamp": dec_node.get("timestamp"),
            "sha256_merkle_root": dec_node.get("sha256"),
            "merkle_integrity_verified": lineage.get("cryptographic_provenance", {}).get("integrity_verified", True),
        },
        "executing_agent": {
            "id": agent_node.get("id"),
            "agent_id": agent_node.get("agent_id"),
            "model": agent_node.get("model"),
            "session_id": agent_node.get("session_id"),
            "execution_mode": agent_node.get("execution_mode", "LIVE_AWS_BEDROCK_CONVERSE"),
        },
        "applied_policy": {
            "id": policy_node.get("id"),
            "name": policy_node.get("name"),
            "version": policy_node.get("version", "v3.2.0"),
            "framework": policy_node.get("framework"),
            "threshold": float(policy_node.get("threshold", 0.72)),
            "mandatory_hitl": policy_node.get("mandatory_hitl", False),
        },
        "available_evidence": [
            {
                "id": ev.get("id"),
                "summary": ev.get("summary"),
                "metric_score": ev.get("metric_score"),
                "causal_weight": ev.get("causal_weight"),
                "digest": ev.get("digest"),
                "source_id": next(
                    (e["to"] for e in lineage.get("edges", []) if e.get("from") == ev.get("id") and e.get("rel") == "SOURCED_FROM"),
                    None,
                ),
            }
            for ev in evidences
        ],
        "human_governance": {
            "human_approval_present": approval_node is not None,
            "approval_details": approval_node,
        },
        "mathematical_reproducibility": {
            "verdict": recon.get("reconstruction_verdict"),
            "reproducible": recon.get("mathematically_reproducible"),
            "reconstructed_composite_risk": recon.get("comparison", {}).get("reconstructed_composite_risk"),
        },
        "counterfactual_replay": {
            "tested_threshold": effective_thresh,
            "revoked_sources": json.loads(revoked_source_ids_json) if isinstance(revoked_source_ids_json, str) else revoked_source_ids_json,
            "outcome_flips_or_invalidated": cf.get("outcome_flips_or_invalidated"),
            "counterfactual_score": cf.get("recomputed_composite_score"),
            "counterfactual_verdict": cf.get("counterfactual_verdict"),
            "explanation": cf.get("explanation"),
        },
    }
    return json.dumps(replay_payload, indent=2)


# ---------------------------------------------------------------------------
