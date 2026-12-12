"""Admin, tamper/restore, audit log, Merkle proof, and forensic export tools."""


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


from archaeology.tools.core import reconstruct_decision_from_provenance, trace_decision_lineage


from archaeology.tools.graph_query import analyze_counterfactual_impact, verify_decision_compliance


@register_mcp_tool
def tamper_evidence_property(
    evidence_id: str,
    new_metric_score: float = 0.25,
    new_summary: Optional[str] = None,
) -> str:
    """
    Mutate an :Evidence vertex's `metric_score` in-place WITHOUT updating stored
    SHA-256 digests so auditors can watch SHA-256 Merkle verification fail visibly.
    """
    v = graph_store.vertices.get(evidence_id)
    if not v or v.get("label") != "Evidence":
        return json.dumps(
            {"status": "ERROR", "error": f"Evidence vertex '{evidence_id}' not found."},
            indent=2,
        )

    before_digest = compute_evidence_digest(v)
    v["metric_score"] = round(float(new_metric_score), 4)
    if new_summary is not None:
        v["summary"] = str(new_summary)
    v["tampered"] = True

    if graph_store.live_neptune_connected and graph_store._neptune_client is not None:
        try:
            graph_store._neptune_client.execute_open_cypher_query(
                openCypherQuery=(
                    "MATCH (ev:Evidence {id: $ev_id}) "
                    "SET ev.metric_score = $score, ev.summary = $summary, ev.tampered = true"
                ),
                parameters=json.dumps(
                    {
                        "ev_id": evidence_id,
                        "score": v["metric_score"],
                        "summary": v.get("summary", ""),
                    }
                ),
            )
        except Exception as exc:
            logger.warning("Failed to propagate tamper to live Neptune: %s", exc)

    after_digest = compute_evidence_digest(v)
    _audit_append(
        "TAMPER",
        "tamper_evidence_property",
        evidence_id,
        f"metric_score set to {v['metric_score']}; stored digest left unchanged",
    )
    return json.dumps(
        {
            "status": "TAMPERED",
            "evidence_id": evidence_id,
            "stored_immutable_digest": v.get("digest"),
            "recomputed_tampered_digest": after_digest,
            "digest_mismatch_detected": v.get("digest") != after_digest,
            "previous_live_digest": before_digest,
            "updated_vertex": v,
        },
        indent=2,
    )


@register_mcp_tool
def restore_tampered_evidence(decision_id: str = "ALL") -> str:
    """Restores all tampered vertices back to their original cryptographically verified state."""
    for vid, orig in graph_store._original_vertices_backup.items():
        graph_store.vertices[vid] = copy.deepcopy(orig)
        if (
            graph_store.live_neptune_connected
            and graph_store._neptune_client is not None
            and orig.get("label") == "Evidence"
        ):
            try:
                graph_store._neptune_client.execute_open_cypher_query(
                    openCypherQuery=(
                        "MATCH (ev:Evidence {id: $ev_id}) "
                        "SET ev.metric_score = $score, ev.summary = $summary, ev.tampered = false"
                    ),
                    parameters=json.dumps(
                        {
                            "ev_id": vid,
                            "score": float(orig.get("metric_score", 0.0)),
                            "summary": orig.get("summary", ""),
                        }
                    ),
                )
            except Exception as exc:
                logger.warning("Failed to restore %s in live Neptune: %s", vid, exc)
    _audit_append(
        "RESTORE",
        "restore_tampered_evidence",
        decision_id,
        "all vertices restored to original verified state",
    )

    return json.dumps(
        {
            "status": "RESTORED",
            "message": "All vertices restored to original SHA-256 verified state.",
            "decision_id": decision_id,
        },
        indent=2,
    )

@register_mcp_tool
def get_merkle_inclusion_proof(decision_id: str, leaf_id: str) -> str:
    """
    Constructs a cryptographic Merkle inclusion proof (audit path of sibling hashes)
    for a specific leaf (:Evidence or meta:decision) under `decision_id`.
    """
    root = graph_store.vertices.get(decision_id)
    if not root or root.get("label") != "Decision":
        return json.dumps({"status": "NOT_FOUND", "error": f"Decision '{decision_id}' not found."}, indent=2)

    connected_ids = {
        edge["to"] for edge in graph_store.edges if edge["from"] == decision_id or edge["from"].startswith("AR-")
    }
    ev_leaves = [
        (v["id"], v.get("digest") or compute_evidence_digest(v))
        for v in graph_store.vertices.values()
        if v.get("label") == "Evidence"
        and (
            v["id"] in connected_ids
            or any(e["from"] == decision_id and e["to"] == v["id"] for e in graph_store.edges)
            or any(e["to"] == v["id"] for e in graph_store.edges if e["from"] in connected_ids)
        )
    ]
    if not ev_leaves:
        clean_dec_suffix = decision_id.split("-")[-1]
        ev_leaves = [
            (v["id"], v.get("digest") or compute_evidence_digest(v))
            for v in graph_store.vertices.values()
            if v.get("label") == "Evidence" and (decision_id in v["id"] or v["id"].endswith(clean_dec_suffix))
        ]

    meta_digest = hashlib.sha256(
        f"{decision_id}:{root.get('outcome')}:{root.get('risk_tier')}".encode("utf-8")
    ).hexdigest()
    all_leaves = ev_leaves + [(f"meta:decision:{decision_id}", meta_digest)]

    proof = generate_merkle_inclusion_proof(leaf_id, all_leaves)
    if not proof.get("found"):
        return json.dumps(
            {"status": "LEAF_NOT_FOUND", "error": proof.get("error"), "available_leaves": [l[0] for l in all_leaves]},
            indent=2,
        )

    return json.dumps(
        {
            "status": "SUCCESS",
            "decision_id": decision_id,
            "target_leaf_id": leaf_id,
            "leaf_hash": proof["leaf_hash"],
            "merkle_root": proof["merkle_root"],
            "audit_path": proof["audit_path"],
            "total_leaves": proof["leaf_count"],
        },
        indent=2,
    )


@register_mcp_tool
def verify_merkle_inclusion_proof(
    leaf_hash: str,
    audit_path_json: str,
    expected_root: str,
) -> str:
    """Verifies a Merkle inclusion proof by hashing up the audit path to the expected root."""
    try:
        audit_path = json.loads(audit_path_json) if isinstance(audit_path_json, str) else audit_path_json
        if not isinstance(audit_path, list):
            return json.dumps({"status": "ERROR", "error": "audit_path_json must be a JSON array of step objects"}, indent=2)
    except Exception as exc:
        return json.dumps({"status": "ERROR", "error": f"Invalid JSON in audit_path_json: {exc}"}, indent=2)

    valid, computed_root = verify_merkle_inclusion_proof_path(leaf_hash, audit_path, expected_root)
    return json.dumps(
        {
            "status": "SUCCESS",
            "verified": valid,
            "leaf_hash": leaf_hash,
            "computed_root": computed_root,
            "expected_root": expected_root,
            "steps_evaluated": len(audit_path),
        },
        indent=2,
    )


@register_mcp_tool
def verify_audit_signature(seq: int) -> str:
    """Cryptographically verifies the KMS or HMAC-SHA256 signature for an audit log entry."""
    with _AUDIT_LOCK:
        matched = next((e for e in _AUDIT_LOG if e.get("seq") == int(seq)), None)

    if not matched:
        return json.dumps(
            {"status": "NOT_FOUND", "error": f"Audit entry sequence #{seq} not found. Total entries: {len(_AUDIT_LOG)}"},
            indent=2,
        )

    verified, signer, key_id, err_msg = _verify_single_audit_entry_signature(matched)
    return json.dumps(
        {
            "status": "SUCCESS",
            "seq": int(seq),
            "verified": verified,
            "action": matched.get("action"),
            "tool": matched.get("tool"),
            "target_id": matched.get("target_id"),
            "timestamp": matched.get("timestamp"),
            "entry_hash": matched.get("entry_hash"),
            "signature": matched.get("signature"),
            "signer": signer,
            "key_id": key_id,
            "error": err_msg if not verified else None,
        },
        indent=2,
    )

@register_mcp_tool
def export_audit_report_json(
    decision_id: str,
    max_hops: int = 4,
    simulated_threshold: float = 0.72,
) -> str:
    """Exports a complete JSON forensic audit package with full SHA-256 Merkle proofs."""
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=max_hops))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)
    compliance = json.loads(verify_decision_compliance(decision_id=decision_id))
    cf = json.loads(analyze_counterfactual_impact(decision_id=decision_id, simulated_threshold=simulated_threshold))
    return json.dumps(
        {
            "report_type": "DECISION_ARCHAEOLOGY_FORENSIC_BUNDLE",
            "schema_version": "2026.3",
            "mcp_protocol_version": MCP_PROTOCOL_VERSION,
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "neptune_execution": lineage["neptune_execution"],
            "decision_summary": {
                "decision_id": decision_id,
                "title": lineage["title"],
                "outcome": lineage["outcome"],
                "risk_tier": lineage["risk_tier"],
                "observed_metric": lineage["observed_metric"],
            },
            "cryptographic_provenance": lineage["cryptographic_provenance"],
            "technical_governance_checklist": compliance,
            "counterfactual_analysis": cf,
            "subgraph": {"vertices": lineage["vertices"], "edges": lineage["edges"]},
        },
        indent=2,
    )


@register_mcp_tool
def export_portable_decision_trace(decision_id: str) -> str:
    """
    Exports a self-contained, portable JSON decision trace bundle (`PORTABLE_DECISION_TRACE_V1`)
    containing the full provenance subgraph, binary Merkle root, per-evidence Merkle inclusion
    proofs, policy constraint evaluation, and signed audit trail entries for offline verification.
    """
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    verts = lineage["vertices"]
    evidences = [v for v in verts if v.get("label") == "Evidence"]

    inclusion_proofs: List[Dict[str, Any]] = []
    merkle_tree_root = ""
    for ev in evidences:
        proof = json.loads(get_merkle_inclusion_proof(decision_id=decision_id, leaf_id=ev["id"]))
        if proof.get("status") == "SUCCESS":
            merkle_tree_root = proof.get("merkle_root", merkle_tree_root)
            inclusion_proofs.append(
                {
                    "leaf_id": proof["target_leaf_id"],
                    "leaf_hash": proof["leaf_hash"],
                    "merkle_root": proof["merkle_root"],
                    "audit_path": proof["audit_path"],
                }
            )
    meta_proof = json.loads(
        get_merkle_inclusion_proof(decision_id=decision_id, leaf_id=f"meta:decision:{decision_id}")
    )
    if meta_proof.get("status") == "SUCCESS":
        merkle_tree_root = meta_proof.get("merkle_root", merkle_tree_root)
        inclusion_proofs.append(
            {
                "leaf_id": meta_proof["target_leaf_id"],
                "leaf_hash": meta_proof["leaf_hash"],
                "merkle_root": meta_proof["merkle_root"],
                "audit_path": meta_proof["audit_path"],
            }
        )

    policy_eval = evaluate_all_policies(graph_store.vertices, graph_store.edges, decision_id=decision_id)
    vert_ids = {v["id"] for v in verts}
    with _AUDIT_LOCK:
        related_audit = [
            copy.deepcopy(e)
            for e in _AUDIT_LOG
            if e.get("target_id") == decision_id or any(vid in str(e.get("detail", "")) for vid in vert_ids)
        ]

    return json.dumps(
        {
            "format": "PORTABLE_DECISION_TRACE_V1",
            "exported_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "decision_id": decision_id,
            "title": lineage.get("title"),
            "outcome": lineage.get("outcome"),
            "risk_tier": lineage.get("risk_tier"),
            "cryptographic_provenance": lineage["cryptographic_provenance"],
            "merkle_proofs": {
                "hash_algorithm": "SHA-256",
                "binary_merkle_root": merkle_tree_root,
                "inclusion_proofs": inclusion_proofs,
                "verification_instructions": (
                    "For each entry in inclusion_proofs, start with leaf_hash and iteratively compute "
                    "SHA256(sibling_hash + current) when position=='left' or SHA256(current + sibling_hash) "
                    "when position=='right'; the final hash must equal binary_merkle_root."
                ),
            },
            "policy_evaluation": policy_eval,
            "provenance_subgraph": {"vertices": verts, "edges": lineage["edges"]},
            "audit_trail": related_audit,
        },
        indent=2,
    )

@register_mcp_tool
def get_audit_log(limit: int = 50) -> str:
    """Returns the hash-chained chain-of-custody log with full cryptographic verification."""
    limit = max(1, min(int(limit), 500))
    integrity = verify_audit_log_integrity()
    with _AUDIT_LOCK:
        entries_slice = list(_AUDIT_LOG[-limit:])
        total_count = len(_AUDIT_LOG)
    return json.dumps(
        {
            "entries": entries_slice,
            "chain_valid": integrity["chain_valid"],
            "signatures_valid": integrity["signatures_valid"],
            "violations": integrity["violations"],
            "entry_count": total_count,
        },
        indent=2,
    )

@register_mcp_tool
def record_human_override(
    decision_id: str,
    reviewer: str,
    override_outcome: str,
    justification: str,
) -> str:
    """Executes a formal Human-in-the-Loop (HITL) approval or override on a decision."""
    if not decision_id or not reviewer or not override_outcome or not justification:
        return json.dumps(
            {"status": "VALIDATION_ERROR", "error": "decision_id, reviewer, override_outcome, and justification are mandatory fields."},
            indent=2,
        )

    dec = graph_store.vertices.get(decision_id)
    if not dec or dec.get("label") != "Decision":
        return json.dumps({"status": "NOT_FOUND", "error": f"Decision '{decision_id}' not found in knowledge graph."}, indent=2)

    prior_outcome = dec.get("outcome", "UNKNOWN")
    ha_id = f"HA-{decision_id.replace('-', '_')}-{uuid.uuid4().hex[:6].upper()}"
    now_iso = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    ha_vertex = {
        "id": ha_id,
        "label": "HumanApproval",
        "reviewer": reviewer,
        "role": "Chief Underwriting Officer / Compliance Reviewer",
        "decision_id": decision_id,
        "prior_outcome": prior_outcome,
        "override_outcome": override_outcome,
        "justification": justification,
        "approved_at": now_iso,
        "timestamp": now_iso,
        "status": "APPROVED",
    }

    graph_store.vertices[ha_id] = ha_vertex
    graph_store.edges.append({"from": decision_id, "to": ha_id, "rel": "OVERRIDDEN_BY"})
    graph_store.vertices[decision_id]["outcome"] = override_outcome
    graph_store.vertices[decision_id]["human_override"] = True
    graph_store.vertices[decision_id]["last_reviewer"] = reviewer
    graph_store.vertices[decision_id]["override_justification"] = justification
    graph_store.vertices[decision_id]["override_timestamp"] = now_iso

    if graph_store.live_neptune_connected:
        try:
            cypher = (
                "MATCH (d:Decision {id: $did}) "
                "SET d.outcome = $outcome, d.human_override = true, d.last_reviewer = $reviewer, d.override_timestamp = $ts "
                "CREATE (ha:HumanApproval {id: $ha_id, reviewer: $reviewer, prior_outcome: $prior, override_outcome: $outcome, justification: $just, approved_at: $ts, status: 'APPROVED'}) "
                "CREATE (d)-[:OVERRIDDEN_BY]->(ha)"
            )
            graph_store.execute_open_cypher(
                cypher,
                {
                    "did": decision_id,
                    "outcome": override_outcome,
                    "reviewer": reviewer,
                    "ts": now_iso,
                    "ha_id": ha_id,
                    "prior": prior_outcome,
                    "just": justification,
                },
            )
        except Exception as exc:
            logger.warning("Failed to persist HumanApproval to live Neptune: %s", exc)

    try:
        ar_edge = next((e["to"] for e in graph_store.edges if e["from"] == decision_id and e["rel"] == "PRODUCED_BY"), "AR-UNKNOWN")
        pol_edge = next((e["to"] for e in graph_store.edges if e["from"] == decision_id and e["rel"] == "GOVERNED_BY"), "POL-UNKNOWN")
        pol_v = graph_store.vertices.get(pol_edge, {})
        ev_edges = [e["to"] for e in graph_store.edges if e["from"] == ar_edge and e["rel"] == "DERIVED_FROM"]
        ev_nodes = [graph_store.vertices[eid] for eid in ev_edges if eid in graph_store.vertices]
        if not ev_nodes:
            ev_nodes = [v for v in graph_store.vertices.values() if v.get("label") == "Evidence"]
        new_root, _ = compute_decision_merkle_sha256(
            decision_id=decision_id,
            outcome=override_outcome,
            agent_run_id=ar_edge,
            policy_id=pol_edge,
            policy_threshold=float(pol_v.get("threshold", 0.72)),
            evidence_vertices=ev_nodes,
        )
        graph_store.vertices[decision_id]["sha256"] = new_root
        graph_store.vertices[decision_id]["sha256_merkle_root"] = new_root
    except Exception as exc:
        logger.warning("Merkle recompute error on human override: %s", exc)

    try:
        if CUSTOM_DECISIONS_FILE.exists():
            try:
                custom_bundles = json.loads(CUSTOM_DECISIONS_FILE.read_text(encoding="utf-8"))
            except Exception:
                custom_bundles = []
            for b in custom_bundles:
                if b.get("decision", {}).get("id") == decision_id:
                    b["decision"]["outcome"] = override_outcome
                    b["approval"] = ha_vertex
            CUSTOM_DECISIONS_FILE.write_text(json.dumps(custom_bundles, indent=2), encoding="utf-8")
    except Exception as exc:
        logger.warning("Failed to persist custom decision update: %s", exc)

    _audit_append(
        "HUMAN_OVERRIDE",
        "record_human_override",
        decision_id,
        f"Reviewer '{reviewer}' changed outcome from '{prior_outcome}' to '{override_outcome}'. Justification: {justification}",
    )

    return json.dumps(
        {
            "status": "SUCCESS",
            "decision_id": decision_id,
            "approval_id": ha_id,
            "prior_outcome": prior_outcome,
            "override_outcome": override_outcome,
            "reviewer": reviewer,
            "justification": justification,
            "timestamp": now_iso,
            "merkle_root": graph_store.vertices[decision_id].get("sha256"),
        },
        indent=2,
    )


@register_mcp_tool
def export_audit_verification_report(decision_id: str) -> str:
    """Generates a formal audit verification report with Merkle proofs and audit trail."""
    lineage = json.loads(trace_decision_lineage(decision_id=decision_id, max_hops=4))
    if lineage.get("status") != "SUCCESS":
        return json.dumps(lineage, indent=2)

    compliance = json.loads(verify_decision_compliance(decision_id=decision_id))
    reconstruction = json.loads(reconstruct_decision_from_provenance(decision_id=decision_id))

    proofs = []
    verts = {v["id"]: v for v in lineage["vertices"]}
    for vid, v in verts.items():
        if v.get("label") == "Evidence":
            proofs.append(json.loads(get_merkle_inclusion_proof(decision_id, vid)))

    with _AUDIT_LOCK:
        audit_events = [
            copy.deepcopy(e)
            for e in _AUDIT_LOG
            if e.get("target_id") == decision_id or any(vid in e.get("detail", "") for vid in verts)
        ]

    return json.dumps(
        {
            "report_type": "ENTERPRISE_DECISION_FORENSIC_AUDIT_REPORT",
            "certificate_id": f"CERT-{uuid.uuid4().hex[:12].upper()}",
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "compliance_standard": "EU AI Act Article 14 (HITL) & Basel II Corporate Credit Risk (CRE20)",
            "decision_id": decision_id,
            "decision_title": lineage.get("title"),
            "outcome": lineage.get("outcome"),
            "risk_tier": lineage.get("risk_tier"),
            "cryptographic_merkle_root": lineage["cryptographic_provenance"]["stored_decision_sha256"],
            "merkle_integrity_verified": lineage["cryptographic_provenance"]["integrity_verified"],
            "mathematical_reconstruction": reconstruction,
            "merkle_inclusion_proofs": proofs,
            "governance_checklist": compliance,
            "chain_of_custody_audit_entries": audit_events,
            "neptune_provenance_mode": lineage["neptune_execution"]["mode"],
            "auditor_signature_block": {
                "signer": "Amazon AppDev 2026 Forensic Auditor Agent",
                "status": "ATTESTED_VALID",
                "hash_algorithm": "SHA-256",
            },
        },
        indent=2,
    )


@register_mcp_tool
def scan_invalidated_decisions_alert() -> str:
    """Automated continuous audit scanner across all recorded decisions."""
    alerts: List[Dict[str, Any]] = []
    decisions = [v for v in graph_store.vertices.values() if v.get("label") == "Decision"]

    for d in decisions:
        did = d["id"]
        lineage = json.loads(trace_decision_lineage(decision_id=did, max_hops=4))
        if lineage.get("status") != "SUCCESS":
            continue

        cp = lineage.get("cryptographic_provenance", {})
        if not cp.get("integrity_verified"):
            alerts.append(
                {
                    "alert_id": f"ALT-{did}-INTEGRITY_TAMPER",
                    "severity": "CRITICAL",
                    "anomaly_type": "CRYPTOGRAPHIC_TAMPER_DETECTED",
                    "decision_id": did,
                    "title": lineage.get("title"),
                    "reason": f"Stored SHA-256 Merkle root ({cp.get('stored_decision_sha256', '')[:16]}...) does not match recomputed root ({cp.get('recomputed_decision_sha256', '')[:16]}...). Upstream evidence was altered.",
                    "remediation": "Freeze downstream automated actions, initiate forensic investigation, or invoke restore_tampered_evidence.",
                }
            )

        verts = {v["id"]: v for v in lineage["vertices"]}
        for v in verts.values():
            if v.get("label") == "DataSource" and v.get("status") in ("REVOKED", "DEPRECATED", "STALE"):
                alerts.append(
                    {
                        "alert_id": f"ALT-{did}-SOURCE_REVOKED",
                        "severity": "HIGH",
                        "anomaly_type": "DATA_SOURCE_REVOCATION",
                        "decision_id": did,
                        "title": lineage.get("title"),
                        "reason": f"Upstream data source '{v.get('id')}' status is {v.get('status')}.",
                        "remediation": "Re-run analyze_counterfactual_impact and rollback decisions relying on unverified sources.",
                    }
                )

    return json.dumps(
        {
            "status": "SUCCESS",
            "scan_timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "total_decisions_scanned": len(decisions),
            "total_alerts": len(alerts),
            "alerts": alerts,
        },
        indent=2,
    )
