"""Declarative Policy Engine for flagging decisions that violate stated constraints."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from archaeology.config import DATA_DIR, POLICIES_FILE, logger
from archaeology.crypto import compute_decision_merkle_sha256
from archaeology.graph import extract_decision_subgraph

DEFAULT_CONSTRAINTS: List[Dict[str, Any]] = [
    {
        "rule_id": "CONSTRAINT-MERKLE-01",
        "name": "Cryptographic Merkle Root Integrity",
        "kind": "builtin",
        "severity": "CRITICAL",
        "description": "Decision stored SHA-256 Merkle root must match recomputed evidence leaf digests.",
        "remediation": "Inspect tampered evidence via trace_decision_lineage and restore or re-ingest.",
    },
    {
        "rule_id": "CONSTRAINT-HITL-02",
        "name": "Mandatory Human-in-the-Loop Sign-off",
        "kind": "builtin",
        "severity": "HIGH",
        "description": "Decisions governed by mandatory_hitl=True must have an APPROVED HumanApproval vertex.",
        "remediation": "Submit a reviewer sign-off using record_human_override.",
    },
    {
        "rule_id": "CONSTRAINT-CONF-03",
        "name": "Minimum Decision Confidence Floor (>= 0.70)",
        "kind": "builtin",
        "severity": "MEDIUM",
        "description": "Autonomous decisions must meet a minimum confidence score of 0.70.",
        "remediation": "Escalate low-confidence decisions for human review.",
    },
    {
        "rule_id": "CONSTRAINT-TTL-04",
        "name": "DataSource Freshness SLA Compliance",
        "kind": "builtin",
        "severity": "HIGH",
        "description": "Every Evidence freshness_sec must not exceed its upstream DataSource sla_ttl_sec.",
        "remediation": "Refresh stale upstream telemetry feeds before relying on the decision.",
    },
    {
        "rule_id": "CONSTRAINT-SRC-05",
        "name": "Verified DataSource Status",
        "kind": "builtin",
        "severity": "CRITICAL",
        "description": "All upstream DataSource vertices must have status VERIFIED or ACTIVE (not REVOKED/STALE).",
        "remediation": "Run blast_radius_analysis and re-evaluate decisions with revoked sources.",
    },
]


def load_custom_policies() -> List[Dict[str, Any]]:
    """Loads user-registered custom policy constraints from disk."""
    if not POLICIES_FILE.exists():
        return []
    try:
        data = json.loads(POLICIES_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception as exc:
        logger.warning("Failed to load policies from %s: %s", POLICIES_FILE, exc)
        return []


def save_custom_policy(rule: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Persists a custom policy constraint to disk."""
    rules = [r for r in load_custom_policies() if r.get("rule_id") != rule.get("rule_id")]
    rules.append(rule)
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        POLICIES_FILE.write_text(json.dumps(rules, indent=2), encoding="utf-8")
    except Exception as exc:
        logger.warning("Failed to save policies to %s: %s", POLICIES_FILE, exc)
    return rules


def _compare_value(actual: Any, operator: str, expected_raw: Any) -> bool:
    """Evaluates `actual <operator> expected_raw` safely across numeric, bool, and string types."""
    op = operator.strip().lower()
    try:
        if isinstance(actual, bool):
            exp_bool = str(expected_raw).strip().lower() in ("true", "1", "yes")
            if op in ("==", "="):
                return actual == exp_bool
            if op == "!=":
                return actual != exp_bool
            return False
        if isinstance(actual, (int, float)):
            exp_num = float(expected_raw)
            act_num = float(actual)
            if op == ">=":
                return act_num >= exp_num
            if op == "<=":
                return act_num <= exp_num
            if op == ">":
                return act_num > exp_num
            if op == "<":
                return act_num < exp_num
            if op in ("==", "="):
                return act_num == exp_num
            if op == "!=":
                return act_num != exp_num
    except (TypeError, ValueError):
        pass

    act_str = str(actual)
    exp_str = str(expected_raw)
    if op in ("==", "="):
        return act_str == exp_str
    if op == "!=":
        return act_str != exp_str
    if op == "in":
        items = [x.strip() for x in exp_str.split(",")]
        return act_str in items
    if op == "not_in":
        items = [x.strip() for x in exp_str.split(",")]
        return act_str not in items
    return False


def evaluate_subgraph_against_policies(
    subgraph: Dict[str, Any],
    custom_rules: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Evaluates a single decision subgraph against built-in and custom policy constraints."""
    dec = subgraph["decision"]
    pol = subgraph.get("policy") or {}
    ar = subgraph.get("agent_run") or {}
    app = subgraph.get("approval")
    ev_list = subgraph.get("evidence", [])
    sources_by_id = {s["id"]: s for s in subgraph.get("sources", [])}
    edges = subgraph.get("edges", [])

    violations: List[Dict[str, Any]] = []

    # 1. Merkle integrity check
    stored_sha = dec.get("sha256", "")
    recomputed_sha, _ = compute_decision_merkle_sha256(
        decision_id=dec["id"],
        outcome=dec.get("outcome", ""),
        agent_run_id=ar.get("id", ""),
        policy_id=pol.get("id", ""),
        policy_threshold=float(pol.get("threshold", 0.0)),
        evidence_vertices=ev_list,
    )
    if stored_sha and stored_sha != recomputed_sha:
        violations.append(
            {
                "rule_id": "CONSTRAINT-MERKLE-01",
                "name": "Cryptographic Merkle Root Integrity",
                "severity": "CRITICAL",
                "target_id": dec["id"],
                "expected": recomputed_sha,
                "actual": stored_sha,
                "message": "Stored Merkle root does not match recomputed evidence digests.",
                "remediation": DEFAULT_CONSTRAINTS[0]["remediation"],
            }
        )

    # 2. Mandatory HITL check
    if bool(pol.get("mandatory_hitl", False)):
        if not app or str(app.get("status", "")).upper() != "APPROVED":
            violations.append(
                {
                    "rule_id": "CONSTRAINT-HITL-02",
                    "name": "Mandatory Human-in-the-Loop Sign-off",
                    "severity": "HIGH",
                    "target_id": dec["id"],
                    "expected": "APPROVED HumanApproval vertex",
                    "actual": app.get("status") if app else "MISSING",
                    "message": f"Policy {pol.get('id', '')} requires mandatory HITL approval.",
                    "remediation": DEFAULT_CONSTRAINTS[1]["remediation"],
                }
            )

    # 3. Minimum confidence floor
    conf = float(dec.get("confidence", 0.0))
    if conf < 0.70:
        violations.append(
            {
                "rule_id": "CONSTRAINT-CONF-03",
                "name": "Minimum Decision Confidence Floor (>= 0.70)",
                "severity": "MEDIUM",
                "target_id": dec["id"],
                "expected": ">= 0.70",
                "actual": conf,
                "message": f"Decision confidence {conf} is below minimum floor 0.70.",
                "remediation": DEFAULT_CONSTRAINTS[2]["remediation"],
            }
        )

    # 4 & 5. Evidence TTL freshness & DataSource status
    ev_to_src = {
        e["from"]: e["to"] for e in edges if e.get("rel") == "SOURCED_FROM"
    }
    for ev in ev_list:
        src_id = ev_to_src.get(ev["id"])
        src = sources_by_id.get(src_id or "")
        if not src:
            continue
        ttl = int(src.get("sla_ttl_sec", 300))
        fresh = int(ev.get("freshness_sec", 0))
        if fresh > ttl:
            violations.append(
                {
                    "rule_id": "CONSTRAINT-TTL-04",
                    "name": "DataSource Freshness SLA Compliance",
                    "severity": "HIGH",
                    "target_id": ev["id"],
                    "expected": f"freshness_sec <= {ttl}",
                    "actual": fresh,
                    "message": f"Evidence {ev['id']} freshness ({fresh}s) exceeds {src['id']} SLA TTL ({ttl}s).",
                    "remediation": DEFAULT_CONSTRAINTS[3]["remediation"],
                }
            )
        src_status = str(src.get("status", "VERIFIED")).upper()
        if src_status not in ("VERIFIED", "ACTIVE"):
            violations.append(
                {
                    "rule_id": "CONSTRAINT-SRC-05",
                    "name": "Verified DataSource Status",
                    "severity": "CRITICAL",
                    "target_id": src["id"],
                    "expected": "VERIFIED or ACTIVE",
                    "actual": src_status,
                    "message": f"Upstream DataSource {src['id']} has non-compliant status '{src_status}'.",
                    "remediation": DEFAULT_CONSTRAINTS[4]["remediation"],
                }
            )

    # 6. Custom declarative constraints
    all_custom = list(load_custom_policies())
    if custom_rules:
        all_custom.extend(custom_rules)

    nodes_by_label: Dict[str, List[Dict[str, Any]]] = {
        "Decision": [dec],
        "PolicyRule": [pol] if pol else [],
        "AgentRun": [ar] if ar else [],
        "HumanApproval": [app] if app else [],
        "Evidence": ev_list,
        "DataSource": list(sources_by_id.values()),
    }

    for rule in all_custom:
        t_type = rule.get("target_type", "Decision")
        field = rule.get("field", "")
        op = rule.get("operator", ">=")
        thresh = rule.get("threshold_value", "")
        targets = nodes_by_label.get(t_type, [])
        for node in targets:
            if field not in node:
                continue
            actual = node[field]
            if not _compare_value(actual, op, thresh):
                violations.append(
                    {
                        "rule_id": rule.get("rule_id", "CUSTOM-RULE"),
                        "name": rule.get("name", "Custom Policy Constraint"),
                        "severity": rule.get("severity", "HIGH"),
                        "target_id": node.get("id", dec["id"]),
                        "expected": f"{t_type}.{field} {op} {thresh}",
                        "actual": actual,
                        "message": rule.get("description")
                        or f"Constraint failed: {t_type}.{field} ({actual}) did not satisfy {op} {thresh}.",
                        "remediation": rule.get("remediation", "Review and remediate constraint violation."),
                    }
                )

    return {
        "decision_id": dec["id"],
        "title": dec.get("title", ""),
        "risk_tier": dec.get("risk_tier", "UNKNOWN"),
        "compliant": len(violations) == 0,
        "violation_count": len(violations),
        "violations": violations,
    }


def evaluate_all_policies(
    vertices: Dict[str, Dict[str, Any]],
    edges: List[Dict[str, Any]],
    decision_id: str = "ALL",
    custom_rules: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Evaluates one or all Decision subgraphs against the policy engine."""
    target_ids = (
        [decision_id]
        if decision_id and decision_id.upper() != "ALL"
        else sorted(v["id"] for v in vertices.values() if v.get("label") == "Decision")
    )

    results: List[Dict[str, Any]] = []
    flagged: List[Dict[str, Any]] = []
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for did in target_ids:
        sub = extract_decision_subgraph(vertices, edges, did)
        if not sub.get("found"):
            continue
        res = evaluate_subgraph_against_policies(sub, custom_rules=custom_rules)
        results.append(res)
        if not res["compliant"]:
            flagged.append(res)
            for v in res["violations"]:
                sev = str(v.get("severity", "HIGH")).upper()
                counts[sev] = counts.get(sev, 0) + 1

    total_violations = sum(counts.values())
    return {
        "policy_engine": "DECISION_ARCHAEOLOGY_POLICY_ENGINE_V1",
        "status": "COMPLIANT" if total_violations == 0 else "VIOLATIONS_FLAGGED",
        "evaluated_decisions": len(results),
        "flagged_decision_count": len(flagged),
        "total_violations": total_violations,
        "severity_breakdown": counts,
        "active_constraints_count": len(DEFAULT_CONSTRAINTS) + len(load_custom_policies()) + len(custom_rules or []),
        "flagged_decisions": flagged,
        "all_results": results,
    }
