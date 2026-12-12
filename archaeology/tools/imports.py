"""External system and distributed trace ingestion tools."""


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


from archaeology.tools.core import record_decision_artifact


@register_mcp_tool
def ingest_opentelemetry_trace(trace_json: str) -> str:
    """Ingests an OpenTelemetry distributed trace and records a provenance subgraph."""
    try:
        data = json.loads(trace_json) if isinstance(trace_json, str) else trace_json
    except Exception as exc:
        return json.dumps({"status": "ERROR", "error": f"Invalid OpenTelemetry JSON: {exc}"}, indent=2)

    spans: List[Dict[str, Any]] = []
    trace_id = ""
    if isinstance(data, dict):
        trace_id = data.get("traceId", "")
        if "resourceSpans" in data:
            for rs in data["resourceSpans"]:
                for ss in rs.get("scopeSpans", []):
                    spans.extend(ss.get("spans", []))
        elif "spans" in data:
            spans = data["spans"]
        else:
            spans = [data]
    elif isinstance(data, list):
        spans = data

    if not spans:
        return json.dumps({"status": "ERROR", "error": "No spans found in OpenTelemetry trace payload."}, indent=2)

    def extract_attrs(span: Dict[str, Any]) -> Dict[str, Any]:
        attrs: Dict[str, Any] = {}
        raw = span.get("attributes", [])
        if isinstance(raw, list):
            for item in raw:
                k = item.get("key")
                v_obj = item.get("value", {})
                if isinstance(v_obj, dict):
                    v = v_obj.get("stringValue") or v_obj.get("doubleValue") or v_obj.get("intValue") or v_obj.get("boolValue")
                else:
                    v = v_obj
                attrs[k] = v
        elif isinstance(raw, dict):
            attrs = raw
        return attrs

    primary_span = spans[0]
    attrs = extract_attrs(primary_span)
    if not trace_id:
        trace_id = primary_span.get("traceId", f"trace-{uuid.uuid4().hex[:12]}")
    span_id = primary_span.get("spanId", f"span-{uuid.uuid4().hex[:8]}")

    decision_id = attrs.get("decision.id") or attrs.get("decision_id") or f"DEC-OTEL-{trace_id[:8]}"
    title = attrs.get("decision.title") or attrs.get("title") or f"OTel Ingested Trace {trace_id[:8]}"
    outcome = attrs.get("decision.outcome") or attrs.get("outcome") or "PROCEED"
    agent_id = attrs.get("agent.id") or attrs.get("agent_id") or "otel-collector-agent"
    model_id = attrs.get("agent.model") or attrs.get("model_id") or "anthropic.claude-3-7-sonnet-20250219-v1:0"
    policy_id = attrs.get("policy.id") or attrs.get("policy_id") or "POL-OTEL-AUTO"
    policy_threshold = float(attrs.get("policy.threshold") or attrs.get("threshold") or 0.75)
    observed_metric = float(attrs.get("observed_metric") or attrs.get("metric") or 0.82)
    evidence_summary = attrs.get("evidence.summary") or attrs.get("summary") or f"OTel trace span {span_id} execution telemetry"
    data_source_id = attrs.get("data_source.id") or attrs.get("source_id") or "DS-OTEL-COLLECTOR"
    risk_tier = attrs.get("risk_tier", "MEDIUM")

    rec_res = json.loads(
        record_decision_artifact(
            decision_id=decision_id,
            title=title,
            outcome=outcome,
            agent_id=agent_id,
            model_id=model_id,
            policy_id=policy_id,
            policy_threshold=policy_threshold,
            observed_metric=observed_metric,
            evidence_summary=evidence_summary,
            data_source_id=data_source_id,
            risk_tier=risk_tier,
            confidence=0.95,
            allow_overwrite=True,
        )
    )

    _audit_append(
        "OTEL_INGEST",
        "ingest_opentelemetry_trace",
        decision_id,
        f"Ingested from OTel trace {trace_id} span {span_id}",
    )

    return json.dumps(
        {
            "status": "INGESTED",
            "trace_id": trace_id,
            "span_id": span_id,
            "decision_id": decision_id,
            "sha256_merkle_root": rec_res.get("sha256_merkle_root"),
            "evidence_sha256": rec_res.get("evidence_sha256"),
            "spans_processed": len(spans),
        },
        indent=2,
    )

@register_mcp_tool
def import_github_decision(
    repo: str,
    item_type: str = "issue",
    number: int = 1,
    raw_payload_json: str = "",
    github_token: str = "",
    policy_id: str = "POL-GH-CHANGE-01",
) -> str:
    """Imports a GitHub Issue or Pull Request as a verifiable :Decision provenance subgraph."""
    return import_github_decision_impl(
        repo=repo,
        item_type=item_type,
        number=number,
        raw_payload_json=raw_payload_json,
        github_token=github_token,
        policy_id=policy_id,
    )


@register_mcp_tool
def import_slack_decision(
    channel_id: str = "",
    thread_ts: str = "",
    raw_payload_json: str = "",
    slack_bot_token: str = "",
    policy_id: str = "POL-SLACK-OPS-01",
) -> str:
    """Imports a Slack decision message or thread as a verifiable :Decision provenance subgraph."""
    return import_slack_decision_impl(
        channel_id=channel_id,
        thread_ts=thread_ts,
        raw_payload_json=raw_payload_json,
        slack_bot_token=slack_bot_token,
        policy_id=policy_id,
    )


@register_mcp_tool
def import_linear_decision(
    issue_id: str = "",
    raw_payload_json: str = "",
    linear_api_key: str = "",
    policy_id: str = "POL-LINEAR-ENG-01",
) -> str:
    """Imports a Linear issue as a verifiable :Decision provenance subgraph (live GraphQL API or offline JSON)."""
    return import_linear_decision_impl(
        issue_id=issue_id,
        raw_payload_json=raw_payload_json,
        linear_api_key=linear_api_key,
        policy_id=policy_id,
    )


@register_mcp_tool
def import_jira_decision(
    issue_key: str = "",
    jira_base_url: str = "",
    raw_payload_json: str = "",
    jira_email: str = "",
    jira_api_token: str = "",
    policy_id: str = "POL-JIRA-CAB-01",
) -> str:
    """Imports a Jira issue or change request as a verifiable :Decision provenance subgraph (live REST API or offline JSON)."""
    return import_jira_decision_impl(
        issue_key=issue_key,
        jira_base_url=jira_base_url,
        raw_payload_json=raw_payload_json,
        jira_email=jira_email,
        jira_api_token=jira_api_token,
        policy_id=policy_id,
    )


@register_mcp_tool
def import_notion_decision(
    page_id: str = "",
    raw_payload_json: str = "",
    notion_api_key: str = "",
    policy_id: str = "POL-NOTION-ADR-01",
) -> str:
    """Imports a Notion ADR or decision page as a verifiable :Decision provenance subgraph (live Notion API or offline JSON)."""
    return import_notion_decision_impl(
        page_id=page_id,
        raw_payload_json=raw_payload_json,
        notion_api_key=notion_api_key,
        policy_id=policy_id,
    )
