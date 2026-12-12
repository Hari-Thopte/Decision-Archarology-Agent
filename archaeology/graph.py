"""Graph traversal, openCypher evaluation, read-only guardrails, and counterfactual propagation."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

MUTATION_GUARD_REGEX = re.compile(
    r"(\b(CREATE|DELETE|DETACH|MERGE|SET|REMOVE|DROP|CALL\s+dbms|addV|addE|property|addProperty)\b|\.(drop|property|addProperty)\s*\(|\bSET\s+\w+\.|\bCREATE\s+\()",
    re.IGNORECASE,
)


def validate_read_only_query(query: str) -> Optional[str]:
    """Returns an error reason if `query` contains a mutating clause, else None."""
    if MUTATION_GUARD_REGEX.search(query):
        return "Read-only guardrail: mutating clauses (CREATE/MERGE/DELETE/SET/DROP/.property()) are blocked."
    return None


def evaluate_local_opencypher(
    vertices: Dict[str, Dict[str, Any]],
    edges: List[Dict[str, Any]],
    query: str,
    parameters: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """Evaluates openCypher path & pattern queries against the offline in-memory graph."""
    q_sub = query
    for k, v in parameters.items():
        replacement = f"'{v}'" if isinstance(v, str) else str(v)
        q_sub = q_sub.replace(f"${k}", replacement)

    path_match = re.search(
        r"\(\s*\w+\s*:\s*(\w+)\s*\{\s*id\s*:\s*['\"]([^'\"]+)['\"]\s*\}\s*\)"
        r"\s*-\s*\[\s*:[A-Z_|]+\*1\.\.(\d+)\s*\]\s*->\s*\(\s*(\w+)(?::(\w+))?\s*\)",
        q_sub,
        re.IGNORECASE,
    )
    if path_match:
        root_label, root_id, max_hops_str, _, target_label = path_match.groups()
        max_hops = int(max_hops_str)
        where_label_match = re.search(
            r"['\"](\w+)['\"]\s+IN\s+labels\(\w+\)", q_sub, re.IGNORECASE
        )
        filter_label = where_label_match.group(1) if where_label_match else target_label

        root = vertices.get(root_id)
        if not root or root.get("label") != root_label:
            return []

        results: List[Dict[str, Any]] = []
        queue: List[Tuple[str, List[Dict[str, Any]], List[str]]] = [(root_id, [root], [])]
        while queue:
            curr_id, node_chain, edge_chain = queue.pop(0)
            depth = len(edge_chain)
            if depth >= max_hops:
                continue
            for edge in edges:
                if edge["from"] == curr_id and edge["to"] in vertices:
                    nxt = vertices[edge["to"]]
                    new_nodes = node_chain + [nxt]
                    new_edges = edge_chain + [edge["rel"]]
                    if not filter_label or nxt.get("label") == filter_label:
                        results.append(
                            {
                                "decision_id": root_id,
                                "hop_depth": len(new_edges),
                                "terminal_vertex": nxt["id"],
                                "terminal_label": nxt.get("label"),
                                "provenance_chain": [
                                    {"id": n["id"], "label": n.get("label")} for n in new_nodes
                                ],
                                "causal_edges": new_edges,
                            }
                        )
                    queue.append((nxt["id"], new_nodes, new_edges))
        return results

    node_match = re.search(
        r"MATCH\s+\(\s*(\w+)(?::(\w+))?(?:\s*\{\s*(\w+)\s*:\s*['\"]?([^'\"}]+)['\"]?\s*\})?\s*\)",
        q_sub,
        re.IGNORECASE,
    )
    matched_rows: List[Dict[str, Any]] = []
    if node_match:
        var_name, label_filter, prop_key, prop_val = node_match.groups()
        for v in vertices.values():
            if label_filter and v.get("label") != label_filter:
                continue
            if prop_key and str(v.get(prop_key)) != str(prop_val):
                continue
            where_eq = re.search(
                rf"{var_name}\.(\w+)\s*=\s*['\"]([^'\"]+)['\"]",
                q_sub,
                re.IGNORECASE,
            )
            if where_eq:
                wk, wv = where_eq.groups()
                if str(v.get(wk)) != wv:
                    continue
            matched_rows.append({var_name: v})

        limit_match = re.search(r"LIMIT\s+(\d+)", q_sub, re.IGNORECASE)
        if limit_match:
            matched_rows = matched_rows[: int(limit_match.group(1))]
        return matched_rows

    return [{"vertices": list(vertices.values())}]


def extract_decision_subgraph(
    vertices: Dict[str, Dict[str, Any]],
    edges: List[Dict[str, Any]],
    decision_id: str,
    max_hops: int = 4,
) -> Dict[str, Any]:
    """BFS-extracts the full provenance subgraph rooted at `decision_id`."""
    root = vertices.get(decision_id)
    if not root or root.get("label") != "Decision":
        return {"found": False, "decision_id": decision_id}

    visited_ids: Set[str] = {decision_id}
    sub_edges: List[Dict[str, Any]] = []
    queue: List[Tuple[str, int]] = [(decision_id, 0)]

    while queue:
        curr_id, depth = queue.pop(0)
        if depth >= max_hops:
            continue
        for edge in edges:
            if edge["from"] == curr_id and edge["to"] in vertices:
                sub_edges.append(edge)
                if edge["to"] not in visited_ids:
                    visited_ids.add(edge["to"])
                    queue.append((edge["to"], depth + 1))

    sub_nodes = [vertices[nid] for nid in visited_ids]
    evidence_nodes = [n for n in sub_nodes if n.get("label") == "Evidence"]
    policy_nodes = [n for n in sub_nodes if n.get("label") == "PolicyRule"]
    agent_nodes = [n for n in sub_nodes if n.get("label") == "AgentRun"]
    approval_nodes = [n for n in sub_nodes if n.get("label") == "HumanApproval"]
    source_nodes = [n for n in sub_nodes if n.get("label") == "DataSource"]

    return {
        "found": True,
        "decision": root,
        "nodes": sub_nodes,
        "edges": sub_edges,
        "evidence": evidence_nodes,
        "policy": policy_nodes[0] if policy_nodes else None,
        "agent_run": agent_nodes[0] if agent_nodes else None,
        "approval": approval_nodes[0] if approval_nodes else None,
        "sources": source_nodes,
    }
