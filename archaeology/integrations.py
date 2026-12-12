"""External system decision connectors: GitHub, Slack, Linear, Jira, and Notion."""

from __future__ import annotations

import base64
import copy
import datetime
import json
import os
import re
import urllib.request
import uuid
from typing import Any, Dict, List, Optional

from archaeology.config import AWS_REGION, STRICT_NEPTUNE_MODE, logger
from archaeology.crypto import _audit_append
from archaeology.storage import graph_store


def ingest_external_decision_bundle(
    decision_id: str,
    title: str,
    outcome: str,
    agent_id: str,
    policy_id: str,
    evidence_summary: str,
    data_source_id: str,
    data_source_provider: str,
    audit_action: str,
    audit_tool: str,
    reviewer: str = "",
    risk_tier: str = "MEDIUM",
    confidence: float = 0.90,
    observed_metric: float = 0.78,
    policy_threshold: float = 0.70,
    source_url: str = "",
    timestamp_iso: str = "",
    extra_decision_props: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Shared helper to build, ingest, Merkle-sign, persist, and audit an imported external decision."""
    now_iso = timestamp_iso or (
        datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )
    safe_suffix = re.sub(r"[^A-Za-z0-9_]", "_", decision_id)
    ar_id = f"AR-{safe_suffix}"
    ev_id = f"EV-{safe_suffix}"
    ha_id = f"HA-{safe_suffix}"

    dec_obj: Dict[str, Any] = {
        "id": decision_id,
        "label": "Decision",
        "title": title,
        "outcome": outcome,
        "risk_tier": risk_tier,
        "confidence": round(confidence, 4),
        "observed_metric": round(observed_metric, 4),
        "timestamp": now_iso,
    }
    if source_url:
        dec_obj["source_url"] = source_url
    if extra_decision_props:
        dec_obj.update(extra_decision_props)

    bundle: Dict[str, Any] = {
        "decision": dec_obj,
        "agent_run": {
            "id": ar_id,
            "label": "AgentRun",
            "agent_id": agent_id,
            "model": "external-connector-import",
            "session_id": f"sess-import-{uuid.uuid4().hex[:6]}",
            "latency_ms": 120,
        },
        "policy": {
            "id": policy_id,
            "label": "PolicyRule",
            "name": f"Imported Governance Policy ({policy_id})",
            "version": "v1.0.0",
            "framework": "Change & Collaboration Governance",
            "threshold": round(policy_threshold, 4),
            "mandatory_hitl": bool(reviewer),
        },
        "approval": (
            {
                "id": ha_id,
                "label": "HumanApproval",
                "reviewer": reviewer,
                "status": "APPROVED",
                "signed_at": now_iso,
            }
            if reviewer
            else None
        ),
        "evidence": [
            {
                "id": ev_id,
                "label": "Evidence",
                "summary": evidence_summary,
                "metric_score": round(observed_metric, 4),
                "causal_weight": 1.0,
                "freshness_sec": 15,
                "source_id": data_source_id,
            }
        ],
        "sources": [
            {
                "id": data_source_id,
                "label": "DataSource",
                "provider": data_source_provider,
                "sla_ttl_sec": 300,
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
            return {
                "status": "PERSISTENCE_FAILURE",
                "error": f"Failed to persist imported decision to live Neptune in STRICT_NEPTUNE_MODE: {exc}",
                "decision_id": decision_id,
            }
        logger.warning("Neptune persistence error during %s: %s", audit_tool, exc)

    for k, v in graph_store.vertices.items():
        graph_store._original_vertices_backup[k] = copy.deepcopy(v)

    _audit_append(
        audit_action,
        audit_tool,
        decision_id,
        f"Imported external decision '{title}' (outcome={outcome}, source={data_source_id})",
    )
    return {
        "status": "IMPORTED",
        "decision_id": decision_id,
        "sha256_merkle_root": graph_store.vertices[decision_id]["sha256"],
        "evidence_id": ev_id,
        "agent_run_id": ar_id,
        "data_source_id": data_source_id,
        "timestamp": now_iso,
    }


def _parse_json_payload(raw_payload_json: str) -> Dict[str, Any]:
    parsed = json.loads(raw_payload_json)
    if not isinstance(parsed, dict):
        raise ValueError("JSON payload must be an object")
    return parsed


def import_github_decision_impl(
    repo: str,
    item_type: str = "issue",
    number: int = 1,
    raw_payload_json: str = "",
    github_token: str = "",
    policy_id: str = "POL-GH-CHANGE-01",
) -> str:
    repo_clean = (repo or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_clean) or any(
        seg in (".", "..") or ".." in seg for seg in repo_clean.split("/")
    ):
        return json.dumps(
            {
                "status": "VALIDATION_ERROR",
                "error": "repo must match 'owner/name' using only [A-Za-z0-9_.-] without path traversal.",
            },
            indent=2,
        )
    try:
        if int(number) < 1:
            raise ValueError("number must be >= 1")
    except (TypeError, ValueError):
        return json.dumps({"status": "VALIDATION_ERROR", "error": "number must be a positive integer."}, indent=2)
    repo = repo_clean
    kind = item_type.strip().lower()
    if kind not in ("issue", "pr", "pull_request", "pull"):
        return json.dumps({"status": "VALIDATION_ERROR", "error": "item_type must be 'issue' or 'pr'."}, indent=2)
    is_pr = kind in ("pr", "pull_request", "pull")

    execution_mode = "OFFLINE_PAYLOAD_IMPORT"
    if raw_payload_json.strip():
        try:
            payload = _parse_json_payload(raw_payload_json)
        except Exception as exc:
            return json.dumps({"status": "VALIDATION_ERROR", "error": f"Invalid raw_payload_json: {exc}"}, indent=2)
    else:
        api_segment = "pulls" if is_pr else "issues"
        url = f"https://api.github.com/repos/{repo}/{api_segment}/{int(number)}"
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "DecisionArchaeologyAgent/2.1"}
        tok = github_token.strip() or os.getenv("GITHUB_TOKEN", "").strip()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            execution_mode = "LIVE_GITHUB_API"
        except Exception as exc:
            return json.dumps(
                {
                    "status": "ERROR",
                    "error": f"Failed to fetch GitHub {api_segment} #{number} from {repo}: {exc}. Provide raw_payload_json for offline import.",
                },
                indent=2,
            )

    item_num = int(payload.get("number") or number)
    title_raw = str(payload.get("title") or f"GitHub {'PR' if is_pr else 'Issue'} #{item_num}").strip()
    body_raw = str(payload.get("body") or "No description provided.").strip()
    state = str(payload.get("state") or "open").upper()
    merged_at = payload.get("merged_at")
    merged_by = ((payload.get("merged_by") or {}).get("login") if isinstance(payload.get("merged_by"), dict) else "") or ""
    author = ((payload.get("user") or {}).get("login") if isinstance(payload.get("user"), dict) else "") or "github-user"
    html_url = str(payload.get("html_url") or f"https://github.com/{repo}/{'pull' if is_pr else 'issues'}/{item_num}")
    labels = [str(lb.get("name", lb)) for lb in (payload.get("labels") or []) if isinstance(lb, (dict, str))]

    if is_pr and merged_at:
        outcome = "PR_MERGED_APPROVED"
    elif is_pr:
        outcome = f"PR_{state}"
    else:
        outcome = f"ISSUE_{state}"

    slug = re.sub(r"[^A-Za-z0-9]+", "-", repo).strip("-").upper()[:16]
    decision_id = f"DEC-GH-{slug}-{'PR' if is_pr else 'ISS'}-{item_num}"
    risk_tier = "HIGH" if any(k in " ".join(labels).lower() for k in ("security", "critical", "sev", "breaking")) else "MEDIUM"
    evidence_summary = f"[{repo}#{item_num} by @{author}] {title_raw}: {body_raw[:240]}"

    result = ingest_external_decision_bundle(
        decision_id=decision_id,
        title=f"GitHub {'PR' if is_pr else 'Issue'} #{item_num}: {title_raw[:90]}",
        outcome=outcome,
        agent_id=f"github-@{author}",
        policy_id=policy_id,
        evidence_summary=evidence_summary,
        data_source_id="DS-GITHUB-PRS" if is_pr else "DS-GITHUB-ISSUES",
        data_source_provider=f"GitHub REST API ({repo})",
        audit_action="IMPORT_GITHUB",
        audit_tool="import_github_decision",
        reviewer=merged_by or (author if is_pr and state == "CLOSED" else ""),
        risk_tier=risk_tier,
        confidence=0.95 if merged_at else 0.86,
        observed_metric=0.84 if is_pr else 0.76,
        source_url=html_url,
        timestamp_iso=str(payload.get("created_at") or ""),
        extra_decision_props={"github_repo": repo, "github_number": item_num, "github_labels": labels},
    )
    result["import_mode"] = execution_mode
    result["source_url"] = html_url
    return json.dumps(result, indent=2)


def import_slack_decision_impl(
    channel_id: str = "",
    thread_ts: str = "",
    raw_payload_json: str = "",
    slack_bot_token: str = "",
    policy_id: str = "POL-SLACK-OPS-01",
) -> str:
    import urllib.parse

    execution_mode = "OFFLINE_PAYLOAD_IMPORT"
    messages: List[Dict[str, Any]] = []

    if raw_payload_json.strip():
        try:
            parsed = json.loads(raw_payload_json)
            if isinstance(parsed, dict) and isinstance(parsed.get("messages"), list):
                messages = [m for m in parsed["messages"] if isinstance(m, dict)]
                channel_id = channel_id or str(parsed.get("channel") or "C-SLACK-OPS")
            elif isinstance(parsed, dict):
                messages = [parsed]
                channel_id = channel_id or str(parsed.get("channel") or "C-SLACK-OPS")
            elif isinstance(parsed, list):
                messages = [m for m in parsed if isinstance(m, dict)]
            else:
                raise ValueError("Slack payload must be a JSON object or list of message objects")
        except Exception as exc:
            return json.dumps({"status": "VALIDATION_ERROR", "error": f"Invalid raw_payload_json: {exc}"}, indent=2)
    else:
        if not channel_id or not thread_ts:
            return json.dumps(
                {
                    "status": "VALIDATION_ERROR",
                    "error": "Provide channel_id and thread_ts for live Slack API, or provide raw_payload_json.",
                },
                indent=2,
            )
        tok = slack_bot_token.strip() or os.getenv("SLACK_BOT_TOKEN", "").strip()
        if not tok:
            return json.dumps(
                {
                    "status": "ERROR",
                    "error": "SLACK_BOT_TOKEN not configured. Pass slack_bot_token, set SLACK_BOT_TOKEN env var, or provide raw_payload_json.",
                },
                indent=2,
            )
        qs = urllib.parse.urlencode({"channel": channel_id.strip(), "ts": thread_ts.strip()})
        url = f"https://slack.com/api/conversations.replies?{qs}"
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {tok}"}, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                api_resp = json.loads(resp.read().decode("utf-8"))
            if not api_resp.get("ok"):
                return json.dumps(
                    {"status": "ERROR", "error": f"Slack API error: {api_resp.get('error', 'unknown')}"},
                    indent=2,
                )
            messages = [m for m in api_resp.get("messages", []) if isinstance(m, dict)]
            execution_mode = "LIVE_SLACK_API"
        except Exception as exc:
            return json.dumps({"status": "ERROR", "error": f"Failed to fetch Slack thread: {exc}"}, indent=2)

    if not messages:
        return json.dumps({"status": "VALIDATION_ERROR", "error": "No Slack messages found in payload."}, indent=2)

    root_msg = messages[0]
    ts_val = str(thread_ts or root_msg.get("ts") or f"{int(datetime.datetime.now(datetime.timezone.utc).timestamp())}.000000")
    ch_val = str(channel_id or root_msg.get("channel") or "C-GENERAL").strip()
    user_val = str(root_msg.get("user") or root_msg.get("username") or "slack-user")
    text_val = str(root_msg.get("text") or "Slack thread decision").strip()
    outcome = str(root_msg.get("outcome") or "").strip()
    if not outcome:
        lowered = text_val.lower()
        if any(w in lowered for w in ("approved", "lgtm", "ship", "confirmed")):
            outcome = "SLACK_THREAD_APPROVED"
        elif any(w in lowered for w in ("rejected", "blocked", "rollback", "freeze")):
            outcome = "SLACK_THREAD_BLOCKED"
        else:
            outcome = "SLACK_DECISION_RECORDED"

    approver = ""
    for r in root_msg.get("reactions", []) or []:
        if isinstance(r, dict) and r.get("name") in ("white_check_mark", "+1", "heavy_check_mark") and r.get("users"):
            approver = str(r["users"][0])
            break
    if not approver and len(messages) > 1:
        for reply in messages[1:]:
            if any(w in str(reply.get("text", "")).lower() for w in ("approved", "lgtm", "confirm")):
                approver = str(reply.get("user") or "thread-reviewer")
                break

    ts_clean = re.sub(r"[^0-9]", "", ts_val)[:12] or uuid.uuid4().hex[:8]
    ch_clean = re.sub(r"[^A-Za-z0-9]", "", ch_val).upper()[:10]
    decision_id = f"DEC-SLK-{ch_clean}-{ts_clean}"

    thread_snippets = " | ".join(f"@{m.get('user', 'user')}: {str(m.get('text', ''))[:100]}" for m in messages[:4])
    result = ingest_external_decision_bundle(
        decision_id=decision_id,
        title=f"Slack #{ch_val}: {text_val[:85]}",
        outcome=outcome,
        agent_id=f"slack-@{user_val}",
        policy_id=policy_id,
        evidence_summary=thread_snippets,
        data_source_id="DS-SLACK-THREADS",
        data_source_provider=f"Slack Channel #{ch_val}",
        audit_action="IMPORT_SLACK",
        audit_tool="import_slack_decision",
        reviewer=approver,
        risk_tier="MEDIUM",
        confidence=0.91 if approver else 0.82,
        observed_metric=0.80,
        extra_decision_props={"slack_channel": ch_val, "slack_thread_ts": ts_val, "message_count": len(messages)},
    )
    result["import_mode"] = execution_mode
    result["channel_id"] = ch_val
    result["thread_ts"] = ts_val
    return json.dumps(result, indent=2)


def import_linear_decision_impl(
    issue_id: str = "",
    raw_payload_json: str = "",
    linear_api_key: str = "",
    policy_id: str = "POL-LINEAR-ENG-01",
) -> str:
    """Imports a Linear issue as a verifiable :Decision provenance subgraph (live GraphQL API or offline JSON)."""
    execution_mode = "OFFLINE_PAYLOAD_IMPORT"
    if raw_payload_json.strip():
        try:
            payload = _parse_json_payload(raw_payload_json)
        except Exception as exc:
            return json.dumps({"status": "VALIDATION_ERROR", "error": f"Invalid raw_payload_json: {exc}"}, indent=2)
    else:
        ident = issue_id.strip()
        if not ident:
            return json.dumps(
                {"status": "VALIDATION_ERROR", "error": "Provide issue_id (e.g. ENG-142) or raw_payload_json."},
                indent=2,
            )
        api_key = linear_api_key.strip() or os.getenv("LINEAR_API_KEY", "").strip()
        if not api_key:
            return json.dumps(
                {
                    "status": "ERROR",
                    "error": "LINEAR_API_KEY not configured. Pass linear_api_key, set LINEAR_API_KEY, or provide raw_payload_json.",
                },
                indent=2,
            )
        query = (
            "query($id: String!) { issue(id: $id) { id identifier title description priorityLabel url createdAt "
            "state { name type } assignee { name email } creator { name } labels { nodes { name } } } }"
        )
        req = urllib.request.Request(
            "https://api.linear.app/graphql",
            data=json.dumps({"query": query, "variables": {"id": ident}}).encode("utf-8"),
            headers={"Authorization": api_key, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                gql = json.loads(resp.read().decode("utf-8"))
            payload = (gql.get("data") or {}).get("issue") or {}
            if not payload:
                return json.dumps({"status": "ERROR", "error": f"Linear issue '{ident}' not found."}, indent=2)
            execution_mode = "LIVE_LINEAR_GRAPHQL_API"
        except Exception as exc:
            return json.dumps({"status": "ERROR", "error": f"Failed to fetch Linear issue '{ident}': {exc}"}, indent=2)

    ident = str(payload.get("identifier") or payload.get("id") or issue_id or "LIN-1").strip()
    title = str(payload.get("title") or f"Linear Issue {ident}").strip()
    desc = str(payload.get("description") or "No description provided.").strip()
    state_obj = payload.get("state") or {}
    state_name = str(state_obj.get("name") if isinstance(state_obj, dict) else state_obj or "Triage").upper()
    priority_label = str(payload.get("priorityLabel") or payload.get("priority") or "Medium")
    assignee = payload.get("assignee") or {}
    reviewer = str(assignee.get("email") or assignee.get("name") or "") if isinstance(assignee, dict) else str(assignee)
    creator = payload.get("creator") or {}
    creator_name = str(creator.get("name") or "linear-user") if isinstance(creator, dict) else str(creator)
    url = str(payload.get("url") or f"https://linear.app/issue/{ident}")

    clean_id = re.sub(r"[^A-Za-z0-9_-]", "-", ident).upper()
    decision_id = f"DEC-LIN-{clean_id}"
    risk_tier = "CRITICAL" if "urgent" in priority_label.lower() else ("HIGH" if "high" in priority_label.lower() else "MEDIUM")
    outcome = f"LINEAR_{re.sub(r'[^A-Z0-9]+', '_', state_name).strip('_')}"

    result = ingest_external_decision_bundle(
        decision_id=decision_id,
        title=f"Linear {ident}: {title[:90]}",
        outcome=outcome,
        agent_id=f"linear-{creator_name}",
        policy_id=policy_id,
        evidence_summary=f"[{ident} | {priority_label}] {title}: {desc[:220]}",
        data_source_id="DS-LINEAR-ISSUES",
        data_source_provider="Linear GraphQL API",
        audit_action="IMPORT_LINEAR",
        audit_tool="import_linear_decision",
        reviewer=reviewer,
        risk_tier=risk_tier,
        confidence=0.92 if reviewer else 0.85,
        observed_metric=0.85 if risk_tier in ("HIGH", "CRITICAL") else 0.74,
        source_url=url,
        timestamp_iso=str(payload.get("createdAt") or ""),
        extra_decision_props={"linear_identifier": ident, "linear_priority": priority_label, "linear_state": state_name},
    )
    result["import_mode"] = execution_mode
    result["source_url"] = url
    return json.dumps(result, indent=2)


def import_jira_decision_impl(
    issue_key: str = "",
    jira_base_url: str = "",
    raw_payload_json: str = "",
    jira_email: str = "",
    jira_api_token: str = "",
    policy_id: str = "POL-JIRA-CAB-01",
) -> str:
    """Imports a Jira issue/change-request as a verifiable :Decision provenance subgraph."""
    execution_mode = "OFFLINE_PAYLOAD_IMPORT"
    if raw_payload_json.strip():
        try:
            payload = _parse_json_payload(raw_payload_json)
        except Exception as exc:
            return json.dumps({"status": "VALIDATION_ERROR", "error": f"Invalid raw_payload_json: {exc}"}, indent=2)
    else:
        key = issue_key.strip()
        base = (jira_base_url.strip() or os.getenv("JIRA_BASE_URL", "").strip()).rstrip("/")
        email = jira_email.strip() or os.getenv("JIRA_EMAIL", "").strip()
        tok = jira_api_token.strip() or os.getenv("JIRA_API_TOKEN", "").strip()
        if not key or not base or not email or not tok:
            return json.dumps(
                {
                    "status": "VALIDATION_ERROR",
                    "error": "Provide issue_key, JIRA_BASE_URL, JIRA_EMAIL, and JIRA_API_TOKEN, or provide raw_payload_json.",
                },
                indent=2,
            )
        if not re.fullmatch(r"[A-Za-z0-9_-]+", key):
            return json.dumps({"status": "VALIDATION_ERROR", "error": "Invalid Jira issue_key format."}, indent=2)
        auth_b64 = base64.b64encode(f"{email}:{tok}".encode("utf-8")).decode("ascii")
        url = f"{base}/rest/api/3/issue/{key}"
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Basic {auth_b64}", "Accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            execution_mode = "LIVE_JIRA_REST_API"
        except Exception as exc:
            return json.dumps({"status": "ERROR", "error": f"Failed to fetch Jira issue {key}: {exc}"}, indent=2)

    fields = payload.get("fields") if isinstance(payload.get("fields"), dict) else payload
    key = str(payload.get("key") or issue_key or "JIRA-1").strip()
    summary = str(fields.get("summary") or f"Jira Issue {key}").strip()
    desc_raw = fields.get("description") or "No Jira description provided."
    desc = json.dumps(desc_raw)[:220] if isinstance(desc_raw, dict) else str(desc_raw)[:220]
    status_obj = fields.get("status") or {}
    status_name = str(status_obj.get("name") if isinstance(status_obj, dict) else status_obj or "Open").upper()
    priority_obj = fields.get("priority") or {}
    priority_name = str(priority_obj.get("name") if isinstance(priority_obj, dict) else priority_obj or "Medium")
    assignee_obj = fields.get("assignee") or {}
    reviewer = str(assignee_obj.get("emailAddress") or assignee_obj.get("displayName") or "") if isinstance(assignee_obj, dict) else str(assignee_obj)
    reporter_obj = fields.get("reporter") or {}
    reporter = str(reporter_obj.get("displayName") or "jira-user") if isinstance(reporter_obj, dict) else str(reporter_obj)

    clean_key = re.sub(r"[^A-Za-z0-9_-]", "-", key).upper()
    decision_id = f"DEC-JIRA-{clean_key}"
    risk_tier = "CRITICAL" if priority_name.lower() in ("highest", "blocker", "critical") else ("HIGH" if priority_name.lower() == "high" else "MEDIUM")
    outcome = f"JIRA_{re.sub(r'[^A-Z0-9]+', '_', status_name).strip('_')}"
    browse_url = str(payload.get("self") or f"{jira_base_url.rstrip('/')}/browse/{key}" if jira_base_url else f"https://jira.example/browse/{key}")

    result = ingest_external_decision_bundle(
        decision_id=decision_id,
        title=f"Jira {key}: {summary[:90]}",
        outcome=outcome,
        agent_id=f"jira-{reporter}",
        policy_id=policy_id,
        evidence_summary=f"[{key} | {priority_name}] {summary}: {desc}",
        data_source_id="DS-JIRA-ISSUES",
        data_source_provider="Atlassian Jira REST API",
        audit_action="IMPORT_JIRA",
        audit_tool="import_jira_decision",
        reviewer=reviewer,
        risk_tier=risk_tier,
        confidence=0.93 if reviewer else 0.84,
        observed_metric=0.83 if risk_tier in ("HIGH", "CRITICAL") else 0.75,
        source_url=browse_url,
        timestamp_iso=str(fields.get("created") or ""),
        extra_decision_props={"jira_key": key, "jira_priority": priority_name, "jira_status": status_name},
    )
    result["import_mode"] = execution_mode
    result["source_url"] = browse_url
    return json.dumps(result, indent=2)


def import_notion_decision_impl(
    page_id: str = "",
    raw_payload_json: str = "",
    notion_api_key: str = "",
    policy_id: str = "POL-NOTION-ADR-01",
) -> str:
    """Imports a Notion ADR/decision page as a verifiable :Decision provenance subgraph."""
    execution_mode = "OFFLINE_PAYLOAD_IMPORT"
    if raw_payload_json.strip():
        try:
            payload = _parse_json_payload(raw_payload_json)
        except Exception as exc:
            return json.dumps({"status": "VALIDATION_ERROR", "error": f"Invalid raw_payload_json: {exc}"}, indent=2)
    else:
        pid = page_id.strip()
        if not pid:
            return json.dumps(
                {"status": "VALIDATION_ERROR", "error": "Provide page_id or raw_payload_json."},
                indent=2,
            )
        tok = notion_api_key.strip() or os.getenv("NOTION_API_KEY", "").strip()
        if not tok:
            return json.dumps(
                {
                    "status": "ERROR",
                    "error": "NOTION_API_KEY not configured. Pass notion_api_key, set NOTION_API_KEY, or provide raw_payload_json.",
                },
                indent=2,
            )
        if not re.fullmatch(r"[A-Za-z0-9-]+", pid):
            return json.dumps({"status": "VALIDATION_ERROR", "error": "Invalid Notion page_id format."}, indent=2)
        url = f"https://api.notion.com/v1/pages/{pid}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {tok}",
                "Notion-Version": "2022-06-28",
                "Accept": "application/json",
            },
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            execution_mode = "LIVE_NOTION_API"
        except Exception as exc:
            return json.dumps({"status": "ERROR", "error": f"Failed to fetch Notion page {pid}: {exc}"}, indent=2)

    pid = str(payload.get("id") or page_id or uuid.uuid4().hex[:8]).strip()
    props = payload.get("properties") if isinstance(payload.get("properties"), dict) else {}

    title = str(payload.get("title") or "").strip()
    if not title and "Name" in props and isinstance(props["Name"], dict):
        title_arr = props["Name"].get("title") or []
        if title_arr and isinstance(title_arr, list):
            title = "".join(t.get("plain_text", "") for t in title_arr if isinstance(t, dict))
    if not title and "Title" in props and isinstance(props["Title"], dict):
        title_arr = props["Title"].get("title") or []
        if title_arr and isinstance(title_arr, list):
            title = "".join(t.get("plain_text", "") for t in title_arr if isinstance(t, dict))
    title = title or f"Notion Decision {pid[:12]}"

    status_val = str(payload.get("status") or "ACCEPTED").upper()
    if "Status" in props and isinstance(props["Status"], dict):
        st = props["Status"].get("status") or props["Status"].get("select") or {}
        if isinstance(st, dict) and st.get("name"):
            status_val = str(st["name"]).upper()

    reviewer = str(payload.get("reviewer") or payload.get("owner") or "")
    rationale = str(payload.get("summary") or payload.get("rationale") or f"Imported Notion decision record '{title}'").strip()
    url = str(payload.get("url") or f"https://www.notion.so/{pid.replace('-', '')}")

    clean_pid = re.sub(r"[^A-Za-z0-9]", "", pid).upper()[:12]
    decision_id = f"DEC-NOTION-{clean_pid}"
    outcome = f"NOTION_{re.sub(r'[^A-Z0-9]+', '_', status_val).strip('_')}"

    result = ingest_external_decision_bundle(
        decision_id=decision_id,
        title=f"Notion ADR: {title[:90]}",
        outcome=outcome,
        agent_id="notion-adr-connector",
        policy_id=policy_id,
        evidence_summary=rationale[:240],
        data_source_id="DS-NOTION-PAGES",
        data_source_provider="Notion Pages API",
        audit_action="IMPORT_NOTION",
        audit_tool="import_notion_decision",
        reviewer=reviewer,
        risk_tier=str(payload.get("risk_tier") or "MEDIUM").upper(),
        confidence=0.90 if reviewer else 0.84,
        observed_metric=0.79,
        source_url=url,
        timestamp_iso=str(payload.get("created_time") or ""),
        extra_decision_props={"notion_page_id": pid, "notion_status": status_val},
    )
    result["import_mode"] = execution_mode
    result["source_url"] = url
    return json.dumps(result, indent=2)
