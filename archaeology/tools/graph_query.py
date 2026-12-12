"""Graph query, counterfactuals, blast radius, policy engine, and diff tools."""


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


from archaeology.tools.core import trace_decision_lineage


@register_mcp_tool
def analyze_counterfactual_impact(
    decision_id: str,
    simulated_threshold: float = 0.72,
    revoked_source_ids_json: str = "[]",
    evidence_overrides_json: str = "{}",
) -> str:
    """
    Multi-factor weighted counterfactual simulator over incoming `:Evidence` and
    `:DataSource` vertices.
    """
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    revoked_sources = set(json.loads(revoked_source_ids_json or "[]"))
    ev_overrides = json.loads(evidence_overrides_json or "{}")

    vertices_by_id = {v["id"]: v for v in lineage["vertices"]}
    policies = [v for v in vertices_by_id.values() if v.get("label") == "PolicyRule"]
    evidences = [v for v in vertices_by_id.values() if v.get("label") == "Evidence"]

    baseline_threshold = float(policies[0].get("threshold", 0.72)) if policies else 0.72
    active_threshold = float(simulated_threshold)

    weighted_score_sum = 0.0
    total_possible_weight = 0.0
    active_weight_sum = 0.0
    evidence_breakdown: List[Dict[str, Any]] = []

    for ev in evidences:
        ev_id = ev["id"]
        w = float(ev.get("causal_weight", 1.0))
        total_possible_weight += w
        raw_score = float(ev_overrides.get(ev_id, ev.get("metric_score", 0.0)))

        src_edges = [
            e["to"]
            for e in lineage["edges"]
            if e["from"] == ev_id and e["rel"] == "SOURCED_FROM"
        ]
        src_vertex = vertices_by_id.get(src_edges[0]) if src_edges else None
        src_id = src_vertex["id"] if src_vertex else "UNKNOWN"
        sla_ttl = int(src_vertex.get("sla_ttl_sec", 300)) if src_vertex else 300
        freshness = int(ev.get("freshness_sec", 0))

        is_revoked = (
            src_id in revoked_sources
            or (src_vertex and src_vertex.get("status") != "VERIFIED")
            or (freshness > sla_ttl)
        )
        trust_factor = (
            0.0 if is_revoked else float(src_vertex.get("trust_weight", 1.0) if src_vertex else 1.0)
        )
        freshness_decay = math.exp(-freshness / max(sla_ttl * 4.0, 1.0)) if not is_revoked else 0.0

        effective_contribution = w * raw_score * trust_factor
        if not is_revoked:
            weighted_score_sum += effective_contribution
            active_weight_sum += w

        evidence_breakdown.append(
            {
                "evidence_id": ev_id,
                "source_id": src_id,
                "raw_score": round(raw_score, 4),
                "causal_weight": round(w, 4),
                "source_revoked_or_stale": is_revoked,
                "freshness_decay_factor": round(freshness_decay, 4),
                "weighted_contribution": round(effective_contribution, 4),
            }
        )

    evidentiary_coverage = (
        active_weight_sum / total_possible_weight if total_possible_weight > 0 else 0.0
    )
    recomputed_composite_score = (
        weighted_score_sum / total_possible_weight if total_possible_weight > 0 else 0.0
    )

    insufficient_evidence = evidentiary_coverage < 0.50
    would_trigger_policy = (not insufficient_evidence) and (
        recomputed_composite_score > active_threshold
    )
    outcome_flips = not would_trigger_policy

    if insufficient_evidence:
        verdict = "DECISION_INVALIDATED_INSUFFICIENT_EVIDENCE"
        explanation = (
            f"Evidentiary coverage dropped to {evidentiary_coverage*100:.0f}% because upstream "
            f"data source(s) {list(revoked_sources)} were revoked/stale. Decision must be rolled back."
        )
    elif outcome_flips:
        verdict = "COUNTERFACTUAL_OUTCOME_FLIPS_TO_PASS"
        explanation = (
            f"Weighted composite score ({recomputed_composite_score:.3f}) <= simulated threshold "
            f"({active_threshold:.3f}). The agent would NOT trigger {lineage.get('outcome')}."
        )
    else:
        verdict = "ORIGINAL_DECISION_HOLDS"
        explanation = (
            f"Weighted composite score ({recomputed_composite_score:.3f}) > threshold "
            f"({active_threshold:.3f}) with {evidentiary_coverage*100:.0f}% verified evidence coverage."
        )

    return json.dumps(
        {
            "status": "SUCCESS",
            "decision_id": decision_id,
            "original_outcome": lineage.get("outcome"),
            "baseline_threshold": baseline_threshold,
            "simulated_threshold": active_threshold,
            "recomputed_composite_score": round(recomputed_composite_score, 4),
            "evidentiary_coverage_ratio": round(evidentiary_coverage, 4),
            "outcome_flips_or_invalidated": outcome_flips,
            "counterfactual_verdict": verdict,
            "explanation": explanation,
            "evidence_causal_breakdown": evidence_breakdown,
        },
        indent=2,
    )

@register_mcp_tool
def verify_decision_compliance(
    decision_id: str,
    framework: str = "TECHNICAL_PROVENANCE_CHECKLIST_V1",
) -> str:
    """
    Runs a 4-control technical provenance checklist on the decision's subgraph.
    """
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    vertices = {v["id"]: v for v in lineage["vertices"]}
    root = vertices[decision_id]
    policies = [v for v in vertices.values() if v.get("label") == "PolicyRule"]
    approvals = [v for v in vertices.values() if v.get("label") == "HumanApproval"]
    evidences = [v for v in vertices.values() if v.get("label") == "Evidence"]
    sources = [v for v in vertices.values() if v.get("label") == "DataSource"]

    crypto = lineage["cryptographic_provenance"]
    hash_ok = bool(crypto["integrity_verified"])

    requires_hitl = any(p.get("mandatory_hitl") for p in policies)
    hitl_ok = (not requires_hitl) or (
        len(approvals) > 0 and all(a.get("status") == "APPROVED" for a in approvals)
    )

    min_ttl = min((int(s.get("sla_ttl_sec", 300)) for s in sources), default=300)
    max_age = max((int(e.get("freshness_sec", 0)) for e in evidences), default=0)
    sources_ok = all(s.get("status") == "VERIFIED" for s in sources) and (max_age <= min_ttl)

    confidence = float(root.get("confidence", 0.0))
    conf_ok = confidence >= 0.85

    controls = [
        {
            "control": "SHA256_MERKLE_HASH_INTEGRITY",
            "passed": hash_ok,
            "detail": (
                f"Stored SHA-256 ({crypto['stored_decision_sha256'][:16]}...) matches recomputed Merkle root."
                if hash_ok
                else f"TAMPER DETECTED: Stored ({crypto['stored_decision_sha256'][:16]}...) != Recomputed ({crypto['recomputed_decision_sha256'][:16]}...)"
            ),
        },
        {
            "control": "HUMAN_APPROVAL_VERTEX_CHECK",
            "passed": hitl_ok,
            "detail": (
                f"Signed by {[a.get('reviewer') for a in approvals]}"
                if approvals
                else "Policy permits autonomous execution (mandatory_hitl=False)."
                if not requires_hitl
                else "Missing required :HumanApproval vertex."
            ),
        },
        {
            "control": "DATASOURCE_TTL_FRESHNESS",
            "passed": sources_ok,
            "detail": f"Max evidence age {max_age}s <= source SLA TTL {min_ttl}s.",
        },
        {
            "control": "CONFIDENCE_THRESHOLD_FLOOR",
            "passed": conf_ok,
            "detail": f"Agent confidence {confidence:.2f} (technical floor >= 0.85).",
        },
    ]

    all_passed = all(c["passed"] for c in controls)
    return json.dumps(
        {
            "status": "PASSED_TECHNICAL_CONTROLS" if all_passed else "FAILED_TECHNICAL_CONTROLS",
            "scope_note": "Evaluates 4 technical provenance graph invariants (not a legal compliance certification).",
            "decision_id": decision_id,
            "framework": framework,
            "overall_passed": all_passed,
            "controls_evaluated": controls,
        },
        indent=2,
    )

@register_mcp_tool
def query_knowledge_graph(
    query: str,
    language: str = "openCypher",
    parameters_json: str = "{}",
) -> str:
    """Executes a read-only openCypher or Gremlin query with mutation guardrails."""
    if MUTATION_GUARD_REGEX.search(query):
        return json.dumps(
            {
                "status": "REJECTED_MUTATION",
                "error": "Read-only tool blocks CREATE/MERGE/DELETE/SET/DROP clauses.",
            },
            indent=2,
        )
    params = json.loads(parameters_json or "{}")
    if language.strip().lower() == "gremlin":
        res = graph_store.execute_gremlin(query)
    else:
        res = graph_store.execute_open_cypher(query, params)
    return json.dumps({"status": "SUCCESS", "language": language, "execution": res}, indent=2)

@register_mcp_tool
def diff_two_decisions(decision_id_a: str, decision_id_b: str) -> str:
    """Computes a forensic diff between two decisions."""
    da = graph_store.vertices.get(decision_id_a)
    db = graph_store.vertices.get(decision_id_b)

    def get_decision_sub(did: str) -> Dict[str, Any]:
        edges = [
            e
            for e in graph_store.edges
            if e["from"] == did or any(e2["to"] == e["from"] for e2 in graph_store.edges if e2["from"] == did)
        ]
        target_ids = {did} | {e["to"] for e in edges} | {e["from"] for e in edges}
        verts = {k: v for k, v in graph_store.vertices.items() if k in target_ids}
        return {"vertices": verts, "edges": edges}

    sub_a = get_decision_sub(decision_id_a)
    sub_b = get_decision_sub(decision_id_b)
    ev_a = [v for v in sub_a["vertices"].values() if v.get("label") == "Evidence"]
    ev_b = [v for v in sub_b["vertices"].values() if v.get("label") == "Evidence"]

    if graph_store.live_neptune_connected:
        try:
            lineage_a = json.loads(trace_decision_lineage(decision_id_a))
            lineage_b = json.loads(trace_decision_lineage(decision_id_b))
            if lineage_a.get("status") == "SUCCESS" and lineage_b.get("status") == "SUCCESS":
                for v in lineage_a.get("vertices", []):
                    if v.get("id") == decision_id_a:
                        da = v
                for v in lineage_b.get("vertices", []):
                    if v.get("id") == decision_id_b:
                        db = v
                ev_a = [v for v in lineage_a.get("vertices", []) if v.get("label") == "Evidence"]
                ev_b = [v for v in lineage_b.get("vertices", []) if v.get("label") == "Evidence"]
        except Exception as exc:
            logger.warning("diff_two_decisions live Neptune query error: %s", exc)

    if not da or not db:
        missing = [did for did, v in [(decision_id_a, da), (decision_id_b, db)] if not v]
        return json.dumps(
            {
                "status": "ERROR",
                "error": f"Decisions not found: {missing}",
                "available_decisions": [k for k, v in graph_store.vertices.items() if v.get("label") == "Decision"],
            },
            indent=2,
        )

    prop_diffs: Dict[str, Any] = {}
    for key in ("outcome", "risk_tier", "confidence", "observed_metric", "sha256"):
        val_a = da.get(key)
        val_b = db.get(key)
        if val_a != val_b:
            prop_diffs[key] = {decision_id_a: val_a, decision_id_b: val_b}

    return json.dumps(
        {
            "status": "SUCCESS",
            "decision_a": decision_id_a,
            "decision_b": decision_id_b,
            "identical_outcomes": da.get("outcome") == db.get("outcome"),
            "identical_merkle_roots": da.get("sha256") == db.get("sha256"),
            "attribute_diffs": prop_diffs,
            "evidence_count_diff": {decision_id_a: len(ev_a), decision_id_b: len(ev_b)},
            "evidence_summaries": {
                decision_id_a: [e.get("summary") for e in ev_a],
                decision_id_b: [e.get("summary") for e in ev_b],
            },
            "forensic_verdict": (
                "Decisions diverge in outcomes and cryptographic lineage."
                if da.get("outcome") != db.get("outcome")
                else "Decisions reached identical outcomes with divergent provenance subgraphs."
            ),
        },
        indent=2,
    )

@register_mcp_tool
def time_travel_graph_query(
    decision_id: str,
    as_of_seq: int = -1,
    as_of_timestamp: str = "",
) -> str:
    """Reconstructs historical state and Merkle root of a decision as of an audit seq or timestamp."""
    root = graph_store.vertices.get(decision_id)
    if not root or root.get("label") != "Decision":
        return json.dumps({"status": "NOT_FOUND", "error": f"Decision '{decision_id}' not found."}, indent=2)

    connected_ids = {edge["to"] for edge in graph_store.edges if edge["from"] == decision_id}
    replay_vertices = {
        k: copy.deepcopy(v)
        for k, v in graph_store._original_vertices_backup.items()
        if k == decision_id
        or k in connected_ids
        or any(e["from"] in connected_ids and e["to"] == k for e in graph_store.edges)
    }

    relevant_actions: List[Dict[str, Any]] = []
    for entry in _AUDIT_LOG:
        seq = entry.get("seq", 0)
        ts = entry.get("timestamp", "")
        if as_of_seq >= 0 and seq > as_of_seq:
            continue
        if as_of_timestamp and ts > as_of_timestamp:
            continue
        relevant_actions.append(entry)
        target = entry.get("target_id")
        action = entry.get("action")
        if target in replay_vertices:
            if action == "TAMPER":
                detail = entry.get("detail", "")
                m = re.search(r"score\s*->\s*([0-9\.]+)", detail)
                if m:
                    replay_vertices[target]["metric_score"] = float(m.group(1))
            elif action == "RESTORE" and target in graph_store._original_vertices_backup:
                replay_vertices[target] = copy.deepcopy(graph_store._original_vertices_backup[target])

    ev_list = [v for v in replay_vertices.values() if v.get("label") == "Evidence"]
    recomputed_sha, _ = compute_decision_merkle_sha256(
        decision_id=decision_id,
        outcome=root.get("outcome", ""),
        agent_run_id="",
        policy_id="",
        policy_threshold=0.70,
        evidence_vertices=ev_list,
    )

    return json.dumps(
        {
            "status": "SUCCESS",
            "decision_id": decision_id,
            "as_of_seq": as_of_seq if as_of_seq >= 0 else len(_AUDIT_LOG),
            "as_of_timestamp": as_of_timestamp or "LATEST",
            "actions_applied": len(relevant_actions),
            "historical_merkle_root": recomputed_sha,
            "stored_merkle_root": root.get("sha256"),
            "historical_vertices": list(replay_vertices.values()),
        },
        indent=2,
    )

@register_mcp_tool
def search_decisions_by_context(
    agent_id: str = "",
    policy_id: str = "",
    risk_tier: str = "",
    keyword: str = "",
    limit: int = 10,
) -> str:
    """Searches historical Decision vertices by agent, policy, risk tier, or keyword."""
    if graph_store.live_neptune_connected:
        try:
            cypher = (
                "MATCH (d:Decision) "
                "OPTIONAL MATCH (d)-[:GOVERNED_BY]->(p:PolicyRule) "
                "OPTIONAL MATCH (d)-[:PRODUCED_BY]->(a:AgentRun) "
                "RETURN d, p.id AS policy_id, a.agent_id AS agent_id "
                "LIMIT 50"
            )
            raw = graph_store.execute_open_cypher(cypher)
            results = raw.get("results", [])
            neptune_matches = []
            for row in results:
                d_node = graph_store._normalize_neptune_vertex(row.get("d", {}))
                p_id = row.get("policy_id") or ""
                a_id = row.get("agent_id") or ""
                if risk_tier and str(d_node.get("risk_tier", "")).upper() != risk_tier.upper():
                    continue
                if keyword and keyword.lower() not in f"{d_node.get('title','')} {d_node.get('outcome','')}".lower():
                    continue
                if agent_id and a_id != agent_id and d_node.get("agent_id") != agent_id:
                    continue
                if policy_id and p_id != policy_id and d_node.get("policy_id") != policy_id:
                    continue
                neptune_matches.append(d_node)
                if len(neptune_matches) >= int(limit):
                    break
            if neptune_matches or (not risk_tier and not keyword and not agent_id and not policy_id and results):
                return json.dumps(
                    {
                        "status": "SUCCESS",
                        "source": "LIVE_AMAZON_NEPTUNE",
                        "match_count": len(neptune_matches),
                        "decisions": neptune_matches,
                    },
                    indent=2,
                )
        except Exception as exc:
            logger.warning("search_decisions_by_context failed on live Neptune (%s); falling back to in-memory graph", exc)

    matches: List[Dict[str, Any]] = []
    for vid, v in graph_store.vertices.items():
        if v.get("label") != "Decision":
            continue
        if risk_tier and v.get("risk_tier", "").upper() != risk_tier.upper():
            continue
        if keyword and keyword.lower() not in f"{v.get('title','')} {v.get('outcome','')}".lower():
            continue
        targets = [e["to"] for e in graph_store.edges if e["from"] == vid]
        if agent_id and not any(
            graph_store.vertices.get(t, {}).get("agent_id") == agent_id or t == agent_id for t in targets
        ):
            continue
        if policy_id and policy_id not in targets:
            continue
        matches.append(v)
        if len(matches) >= int(limit):
            break
    return json.dumps(
        {"status": "SUCCESS", "source": "OFFLINE_IN_MEMORY_GRAPH", "match_count": len(matches), "decisions": matches},
        indent=2,
    )

@register_mcp_tool
def evaluate_policy_constraints(
    decision_id: str = "ALL",
    custom_policies_json: str = "",
) -> str:
    """
    Evaluates one or all decisions against built-in and custom stated policy constraints,
    flagging any violations with severity, actual vs expected values, and remediation steps.
    """
    custom_rules: List[Dict[str, Any]] = []
    if custom_policies_json.strip():
        try:
            parsed = json.loads(custom_policies_json)
            if isinstance(parsed, list):
                custom_rules = [r for r in parsed if isinstance(r, dict)]
            elif isinstance(parsed, dict):
                custom_rules = [parsed]
            else:
                raise ValueError("custom_policies_json must be a JSON object or array")
        except Exception as exc:
            return json.dumps({"status": "VALIDATION_ERROR", "error": f"Invalid custom_policies_json: {exc}"}, indent=2)

    result = evaluate_all_policies(
        graph_store.vertices,
        graph_store.edges,
        decision_id=decision_id,
        custom_rules=custom_rules,
    )
    return json.dumps(result, indent=2)


@register_mcp_tool
def register_policy_constraint(
    rule_id: str,
    name: str,
    target_type: str,
    field: str,
    operator: str,
    threshold_value: str,
    severity: str = "HIGH",
    description: str = "",
) -> str:
    """
    Registers a custom stated policy constraint (e.g. Decision.confidence >= 0.90)
    in the Policy Engine and persists it to disk.
    """
    if not rule_id.strip() or not name.strip() or not field.strip():
        return json.dumps(
            {"status": "VALIDATION_ERROR", "error": "rule_id, name, and field are required."},
            indent=2,
        )
    valid_targets = {"Decision", "PolicyRule", "AgentRun", "HumanApproval", "Evidence", "DataSource"}
    if target_type not in valid_targets:
        return json.dumps(
            {"status": "VALIDATION_ERROR", "error": f"target_type must be one of {sorted(valid_targets)}"},
            indent=2,
        )
    rule = {
        "rule_id": rule_id.strip(),
        "name": name.strip(),
        "kind": "custom",
        "target_type": target_type,
        "field": field.strip(),
        "operator": operator.strip(),
        "threshold_value": threshold_value,
        "severity": severity.strip().upper() or "HIGH",
        "description": description.strip() or f"Require {target_type}.{field} {operator} {threshold_value}",
        "remediation": f"Adjust {target_type}.{field} to satisfy {operator} {threshold_value}.",
    }
    all_custom = save_custom_policy(rule)
    _audit_append(
        "POLICY_REGISTER",
        "register_policy_constraint",
        rule["rule_id"],
        f"Registered constraint {rule['target_type']}.{rule['field']} {rule['operator']} {rule['threshold_value']}",
    )
    return json.dumps(
        {
            "status": "REGISTERED",
            "rule": rule,
            "total_custom_policies": len(all_custom),
        },
        indent=2,
    )

@register_mcp_tool
def blast_radius_analysis(source_id: str, assume_status: str = "REVOKED") -> str:
    """Finds every decision whose Evidence is SOURCED_FROM `source_id` and evaluates revocation impact."""
    src = graph_store.vertices.get(source_id)
    if not src or src.get("label") != "DataSource":
        return json.dumps(
            {
                "status": "ERROR",
                "error": f"DataSource '{source_id}' not found. Choose one of the listed sources.",
                "available_sources": [k for k, v in graph_store.vertices.items() if v.get("label") == "DataSource"],
            },
            indent=2,
        )

    neptune_exec = graph_store.execute_open_cypher(
        "MATCH (e:Evidence)-[:SOURCED_FROM]->(s:DataSource {id: $source_id}) RETURN e",
        {"source_id": source_id},
    )
    if graph_store.live_neptune_connected and neptune_exec.get("live_cluster"):
        dec_q = graph_store.execute_open_cypher("MATCH (d:Decision) RETURN d.id AS id", {})
        decisions = [r.get("id") for r in dec_q.get("results", []) if isinstance(r, dict) and r.get("id")]
    else:
        decisions = [k for k, v in graph_store.vertices.items() if v.get("label") == "Decision"]
    affected: List[Dict[str, Any]] = []
    for did in decisions:
        lineage = json.loads(trace_decision_lineage(decision_id=did, max_hops=4))
        if lineage.get("status") != "SUCCESS":
            continue
        ids = {v["id"] for v in lineage["vertices"] if v.get("label") == "Evidence"}
        ev_ids = sorted(
            e["from"]
            for e in lineage["edges"]
            if e["rel"] == "SOURCED_FROM" and e["to"] == source_id and e["from"] in ids
        )
        if not ev_ids:
            continue
        policy = next((v for v in lineage["vertices"] if v.get("label") == "PolicyRule"), None)
        threshold = float(policy.get("threshold", 0.72)) if policy else 0.72
        cf = json.loads(
            analyze_counterfactual_impact(
                decision_id=did,
                simulated_threshold=threshold,
                revoked_source_ids_json=json.dumps([source_id]),
            )
        )
        changes = bool(cf.get("outcome_flips_or_invalidated"))
        affected.append(
            {
                "decision_id": did,
                "title": lineage.get("title"),
                "evidence_ids": ev_ids,
                "outcome_would_change": changes,
                "reason": cf.get("explanation", ""),
            }
        )

    return json.dumps(
        {
            "source_id": source_id,
            "assume_status": str(assume_status).upper(),
            "affected_decisions": affected,
            "total_decisions_scanned": len(decisions),
            "total_affected": len(affected),
            "neptune_execution": {"mode": neptune_exec["mode"]},
        },
        indent=2,
    )

@register_mcp_tool
def compare_counterfactual_decision(
    decision_id: str,
    simulated_threshold: float = 0.72,
    revoked_source_ids_json: str = "[]",
    evidence_overrides_json: str = "{}",
) -> str:
    """Side-by-side comparative analysis of original recorded decision vs counterfactual."""
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    cf = json.loads(
        analyze_counterfactual_impact(
            decision_id=decision_id,
            simulated_threshold=simulated_threshold,
            revoked_source_ids_json=revoked_source_ids_json,
            evidence_overrides_json=evidence_overrides_json,
        )
    )

    verts = {v["id"]: v for v in lineage["vertices"]}
    policy = next((v for v in verts.values() if v.get("label") == "PolicyRule"), {})
    original_threshold = float(policy.get("threshold", 0.72))
    original_score = float(lineage.get("observed_metric", 0.78))
    counterfactual_score = float(cf.get("recomputed_composite_score", original_score))
    outcome_flipped = bool(cf.get("outcome_flips_or_invalidated", False))
    cov_pct = round(float(cf.get("evidentiary_coverage_ratio", 1.0)) * 100.0, 1)

    comparison = {
        "status": "SUCCESS",
        "decision_id": decision_id,
        "title": lineage.get("title"),
        "side_by_side": {
            "original": {
                "outcome": lineage.get("outcome"),
                "composite_score": original_score,
                "policy_threshold": original_threshold,
                "evidentiary_coverage_pct": 100.0,
                "evidence_count": len([v for v in verts.values() if v.get("label") == "Evidence"]),
            },
            "counterfactual": {
                "outcome": (
                    "COUNTERFACTUAL_PASS"
                    if (outcome_flipped and cf.get("counterfactual_verdict") == "COUNTERFACTUAL_OUTCOME_FLIPS_TO_PASS")
                    else ("INVALIDATED" if "INVALIDATED" in cf.get("counterfactual_verdict", "") else lineage.get("outcome"))
                ),
                "composite_score": counterfactual_score,
                "simulated_threshold": float(simulated_threshold),
                "evidentiary_coverage_pct": cov_pct,
                "verdict": cf.get("counterfactual_verdict"),
            },
            "delta": {
                "outcome_flipped": outcome_flipped,
                "score_delta": round(counterfactual_score - original_score, 4),
                "threshold_delta": round(float(simulated_threshold) - original_threshold, 4),
            },
        },
        "causal_drivers": cf.get("evidence_causal_breakdown", []),
        "executive_explanation": cf.get("explanation"),
    }
    return json.dumps(comparison, indent=2)


@register_mcp_tool
def compare_policy_versions(
    policy_id_a: str = "POL-FIN-04",
    policy_id_b: str = "POL-FIN-05",
) -> str:
    """Compares two policy rules or versions and evaluates differential impact across decisions."""
    pa = graph_store.vertices.get(policy_id_a)
    pb = graph_store.vertices.get(policy_id_b)

    if not pa and policy_id_a == "POL-FIN-04":
        pa = {
            "id": "POL-FIN-04",
            "label": "PolicyRule",
            "name": "Commercial Revolving DTI & Liquidity Ceiling",
            "version": "v3.2.0",
            "framework": "Internal Credit Risk Policy",
            "threshold": 0.72,
            "mandatory_hitl": True,
        }
    if not pb:
        base_thresh = float(pa.get("threshold", 0.72)) if pa else 0.72
        pb = {
            "id": policy_id_b,
            "label": "PolicyRule",
            "name": f"{pa.get('name', 'Policy')} (Updated v3.3.0)",
            "version": "v3.3.0",
            "framework": pa.get("framework", "Enterprise Risk Framework") if pa else "Enterprise Risk Framework",
            "threshold": round(base_thresh + 0.06, 2) if base_thresh < 0.75 else 0.68,
            "mandatory_hitl": True,
        }

    thresh_a = float(pa.get("threshold", 0.72))
    thresh_b = float(pb.get("threshold", 0.72))

    decisions = [v for v in graph_store.vertices.values() if v.get("label") == "Decision"]
    impacted: List[Dict[str, Any]] = []

    for d in decisions:
        metric = float(d.get("observed_metric", 0.78))
        trig_a = metric > thresh_a
        trig_b = metric > thresh_b
        flips = trig_a != trig_b
        if flips or pa.get("id") == d.get("policy_id"):
            impacted.append(
                {
                    "decision_id": d["id"],
                    "title": d.get("title"),
                    "observed_metric": metric,
                    "outcome_under_policy_a": "TRIGGERED" if trig_a else "PASSED",
                    "outcome_under_policy_b": "TRIGGERED" if trig_b else "PASSED",
                    "outcome_flips": flips,
                }
            )

    return json.dumps(
        {
            "status": "SUCCESS",
            "policy_a": pa,
            "policy_b": pb,
            "threshold_delta": round(thresh_b - thresh_a, 4),
            "total_decisions_scanned": len(decisions),
            "impacted_decisions_count": len([i for i in impacted if i["outcome_flips"]]),
            "differential_impact_analysis": impacted,
        },
        indent=2,
    )

@mcp.resource("neptune://schema/decision-archaeology")
def get_graph_ontology_schema() -> str:
    """Returns the property-graph ontology for Decision Archaeology."""
    return json.dumps(
        {
            "vertex_labels": ["Decision", "AgentRun", "PolicyRule", "HumanApproval", "Evidence", "DataSource"],
            "edge_labels": ["PRODUCED_BY", "GOVERNED_BY", "AUTHORIZED_BY", "DERIVED_FROM", "EVALUATED_UNDER", "SOURCED_FROM"],
        },
        indent=2,
    )


@mcp.prompt()
def decision_audit_investigation_prompt(decision_id: str) -> str:
    """Forensic audit prompt template for Decision Archaeology."""
    return (
        f"Investigate Decision '{decision_id}' using trace_decision_lineage, "
        f"verify_decision_compliance, and analyze_counterfactual_impact."
    )
