"""Graph storage layer: Live Amazon Neptune Serverless + Offline In-Memory Graph + Disk Persistence."""

from __future__ import annotations

import copy
import json
import re
from typing import Any, Dict, List, Optional

from archaeology.config import (
    AWS_REGION,
    BotoCoreError,
    ClientError,
    CUSTOM_DECISIONS_FILE,
    Config,
    DATA_DIR,
    NEPTUNE_ENDPOINT,
    NEPTUNE_PORT,
    STRICT_AWS_MODE,
    STRICT_NEPTUNE_MODE,
    boto3,
    logger,
)
from archaeology.crypto import compute_decision_merkle_sha256, compute_evidence_digest
from archaeology.graph import evaluate_local_opencypher as _eval_local_opencypher


class NeptuneArchaeologyStore:
    """
    Explicitly distinguishes between:
      - `LIVE_AWS_NEPTUNE`: Connected to `NEPTUNE_ENDPOINT` via `boto3.client('neptunedata')`
      - `OFFLINE_IN_MEMORY_GRAPH`: Uses an in-memory property graph with the same tools
        and an openCypher pattern evaluator when `NEPTUNE_ENDPOINT` is not set.
    """

    def __init__(self) -> None:
        self._neptune_client = None
        self.live_neptune_connected = False
        if NEPTUNE_ENDPOINT and boto3 is not None:
            endpoint_url = f"https://{NEPTUNE_ENDPOINT}:{NEPTUNE_PORT}"
            boto_cfg = Config(
                region_name=AWS_REGION,
                connect_timeout=5,
                read_timeout=25,
                retries={"max_attempts": 2, "mode": "standard"},
            )
            self._neptune_client = boto3.client(
                "neptunedata",
                region_name=AWS_REGION,
                endpoint_url=endpoint_url,
                config=boto_cfg,
            )
            self.live_neptune_connected = True
            logger.info("Configured live Amazon Neptune endpoint: %s", endpoint_url)
        else:
            logger.info("Running in OFFLINE_IN_MEMORY_GRAPH mode (NEPTUNE_ENDPOINT not set)")

        self.vertices: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []
        self._original_vertices_backup: Dict[str, Dict[str, Any]] = {}
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self._seed_default_subgraphs()
        self._load_custom_decisions()
        self._original_vertices_backup = copy.deepcopy(self.vertices)

    def _seed_default_subgraphs(self) -> None:
        self.vertices.clear()
        self.edges.clear()

        seed_bundles = [
            {
                "decision": {
                    "id": "DEC-2026-089",
                    "label": "Decision",
                    "entity_name": "Acme Industrial Corp",
                    "title": "Acme Corp Credit Tier Downgrade & Limit Freeze",
                    "outcome": "CREDIT_LIMIT_FROZEN",
                    "risk_tier": "HIGH",
                    "confidence": 0.96,
                    "timestamp": "2026-10-19T14:22:11Z",
                },
                "agent_run": {
                    "id": "AR-7741",
                    "label": "AgentRun",
                    "agent_id": "agent-credit-risk-v3",
                    "model": "anthropic.claude-3-7-sonnet-20250219-v1:0",
                    "session_id": "sess-98a4f2c1",
                    "latency_ms": 640,
                },
                "policy": {
                    "id": "POL-FIN-04",
                    "label": "PolicyRule",
                    "name": "Commercial Revolving DTI & Liquidity Ceiling",
                    "version": "v3.2.0",
                    "framework": "Internal Credit Risk Policy",
                    "threshold": 0.72,
                    "mandatory_hitl": True,
                },
                "approval": {
                    "id": "HA-204",
                    "label": "HumanApproval",
                    "reviewer": "m.chen@enterprise.example",
                    "status": "APPROVED",
                    "signed_at": "2026-10-19T14:21:50Z",
                },
                "evidence": [
                    {
                        "id": "EV-9910",
                        "label": "Evidence",
                        "summary": "Acme revolving utilization jumped 41% -> 89% in 48h",
                        "metric_score": 0.82,
                        "causal_weight": 0.60,
                        "freshness_sec": 12,
                        "source_id": "DS-EXPERIAN-RT",
                    },
                    {
                        "id": "EV-9911",
                        "label": "Evidence",
                        "summary": "2 delayed ACH treasury settlement batches ($148,500)",
                        "metric_score": 0.72,
                        "causal_weight": 0.40,
                        "freshness_sec": 45,
                        "source_id": "DS-CORE-LEDGER",
                    },
                ],
                "sources": [
                    {
                        "id": "DS-EXPERIAN-RT",
                        "label": "DataSource",
                        "provider": "Experian Commercial Bureau Stream",
                        "sla_ttl_sec": 300,
                        "trust_weight": 1.0,
                        "region": "us-east-1",
                        "status": "VERIFIED",
                    },
                    {
                        "id": "DS-CORE-LEDGER",
                        "label": "DataSource",
                        "provider": "Aurora PostgreSQL Treasury Ledger",
                        "sla_ttl_sec": 60,
                        "trust_weight": 1.0,
                        "region": "us-west-2",
                        "status": "VERIFIED",
                    },
                ],
            },
            {
                "decision": {
                    "id": "DEC-2026-104",
                    "label": "Decision",
                    "entity_name": "SEPA Instant Gateway",
                    "title": "Multi-Region Payment Failover to eu-central-1",
                    "outcome": "ROUTE53_SHIFT_EUC1",
                    "risk_tier": "CRITICAL",
                    "confidence": 0.98,
                    "timestamp": "2026-10-19T16:05:44Z",
                },
                "agent_run": {
                    "id": "AR-8812",
                    "label": "AgentRun",
                    "agent_id": "sre-healer-agent",
                    "model": "amazon.nova-pro-v1:0",
                    "session_id": "sess-4410ab9e",
                    "latency_ms": 410,
                },
                "policy": {
                    "id": "POL-SRE-11",
                    "label": "PolicyRule",
                    "name": "Autonomous Regional Failover SLA",
                    "version": "v2.4.1",
                    "framework": "SRE Operational Resilience Standard",
                    "threshold": 0.68,
                    "mandatory_hitl": False,
                },
                "approval": None,
                "evidence": [
                    {
                        "id": "EV-3021",
                        "label": "Evidence",
                        "summary": "eu-west-1 P99 latency hit 1,450ms with 11.4% HTTP 504s",
                        "metric_score": 0.88,
                        "causal_weight": 0.65,
                        "freshness_sec": 5,
                        "source_id": "DS-PROMETHEUS-EU",
                    },
                    {
                        "id": "EV-3022",
                        "label": "Evidence",
                        "summary": "eu-central-1 Aurora Global DB replica lag verified at 4ms",
                        "metric_score": 0.76,
                        "causal_weight": 0.35,
                        "freshness_sec": 8,
                        "source_id": "DS-AURORA-GLOBAL",
                    },
                ],
                "sources": [
                    {
                        "id": "DS-PROMETHEUS-EU",
                        "label": "DataSource",
                        "provider": "Amazon Managed Prometheus",
                        "sla_ttl_sec": 30,
                        "trust_weight": 1.0,
                        "region": "eu-west-1",
                        "status": "VERIFIED",
                    },
                    {
                        "id": "DS-AURORA-GLOBAL",
                        "label": "DataSource",
                        "provider": "Amazon Aurora Global DB Telemetry",
                        "sla_ttl_sec": 30,
                        "trust_weight": 1.0,
                        "region": "eu-central-1",
                        "status": "VERIFIED",
                    },
                ],
            },
            {
                "decision": {
                    "id": "DEC-2026-112",
                    "label": "Decision",
                    "entity_name": "SageMaker Job sm-job-8821",
                    "title": "Sovereign PII Guardrail Quarantine on Finetuning Job",
                    "outcome": "TRAINING_JOB_QUARANTINED",
                    "risk_tier": "HIGH",
                    "confidence": 0.99,
                    "timestamp": "2026-10-19T17:40:02Z",
                },
                "agent_run": {
                    "id": "AR-9040",
                    "label": "AgentRun",
                    "agent_id": "privacy-sentinel-v2",
                    "model": "anthropic.claude-3-7-sonnet-20250219-v1:0",
                    "session_id": "sess-7120cc8a",
                    "latency_ms": 520,
                },
                "policy": {
                    "id": "POL-GDPR-02",
                    "label": "PolicyRule",
                    "name": "Cross-Border EU PII Training Prohibition",
                    "version": "v4.0.0",
                    "framework": "Data Residency Governance",
                    "threshold": 0.60,
                    "mandatory_hitl": False,
                },
                "approval": None,
                "evidence": [
                    {
                        "id": "EV-7104",
                        "label": "Evidence",
                        "summary": "Detected 412 unredacted DE-IBAN records in US S3 manifest",
                        "metric_score": 0.91,
                        "causal_weight": 1.0,
                        "freshness_sec": 19,
                        "source_id": "DS-MACIE-SCANNER",
                    }
                ],
                "sources": [
                    {
                        "id": "DS-MACIE-SCANNER",
                        "label": "DataSource",
                        "provider": "Amazon Macie Sensitive Data Discovery",
                        "sla_ttl_sec": 120,
                        "trust_weight": 1.0,
                        "region": "us-east-1",
                        "status": "VERIFIED",
                    }
                ],
            },
            {
                "decision": {
                    "id": "DEC-2026-118",
                    "label": "Decision",
                    "entity_name": "Biologic Lot BIO-2026-44A",
                    "title": "Cold-Chain Biologics Air-Freight Reroute (Zurich -> Munich)",
                    "outcome": "DIVERT_TO_MUC_CRYO",
                    "risk_tier": "MEDIUM",
                    "confidence": 0.95,
                    "timestamp": "2026-10-19T18:15:30Z",
                },
                "agent_run": {
                    "id": "AR-6120",
                    "label": "AgentRun",
                    "agent_id": "supply-chain-agent",
                    "model": "anthropic.claude-3-7-sonnet-20250219-v1:0",
                    "session_id": "sess-3391fa0d",
                    "latency_ms": 490,
                },
                "policy": {
                    "id": "POL-GXP-09",
                    "label": "PolicyRule",
                    "name": "Cold-Chain Thermal Excursion Rule",
                    "version": "v1.9.0",
                    "framework": "GxP Cold-Chain SOP",
                    "threshold": 0.70,
                    "mandatory_hitl": False,
                },
                "approval": None,
                "evidence": [
                    {
                        "id": "EV-5501",
                        "label": "Evidence",
                        "summary": "Thermal breach projected in 4.2h vs 9.0h customs tarmac hold",
                        "metric_score": 0.82,
                        "causal_weight": 1.0,
                        "freshness_sec": 9,
                        "source_id": "DS-AWS-IOT-CORE",
                    }
                ],
                "sources": [
                    {
                        "id": "DS-AWS-IOT-CORE",
                        "label": "DataSource",
                        "provider": "AWS IoT Core MQTT Cryo Fleet",
                        "sla_ttl_sec": 60,
                        "trust_weight": 1.0,
                        "region": "eu-central-1",
                        "status": "VERIFIED",
                    }
                ],
            },
        ]

        for bundle in seed_bundles:
            self._ingest_bundle(bundle)

        self._original_vertices_backup = copy.deepcopy(self.vertices)

    def _ingest_bundle(self, bundle: Dict[str, Any]) -> None:
        dec = dict(bundle["decision"])
        ar = dict(bundle["agent_run"])
        pol = dict(bundle["policy"])
        app = copy.deepcopy(bundle.get("approval"))

        for src in bundle["sources"]:
            self.vertices[src["id"]] = dict(src)

        ev_list: List[Dict[str, Any]] = []
        weighted_sum = 0.0
        weight_total = 0.0
        for ev in bundle["evidence"]:
            ev_copy = dict(ev)
            src_id = ev_copy.pop("source_id")
            ev_copy["digest"] = compute_evidence_digest(ev_copy)
            self.vertices[ev_copy["id"]] = ev_copy
            ev_list.append(ev_copy)
            w = float(ev_copy.get("causal_weight", 1.0))
            weighted_sum += w * float(ev_copy.get("metric_score", 0.0))
            weight_total += w

            self.edges.append({"from": ar["id"], "to": ev_copy["id"], "rel": "DERIVED_FROM"})
            self.edges.append({"from": ev_copy["id"], "to": pol["id"], "rel": "EVALUATED_UNDER"})
            self.edges.append({"from": ev_copy["id"], "to": src_id, "rel": "SOURCED_FROM"})

        dec["observed_metric"] = round(
            weighted_sum / weight_total if weight_total > 0 else 0.0, 4
        )
        merkle_sha, _ = compute_decision_merkle_sha256(
            decision_id=dec["id"],
            outcome=dec["outcome"],
            agent_run_id=ar["id"],
            policy_id=pol["id"],
            policy_threshold=float(pol["threshold"]),
            evidence_vertices=ev_list,
        )
        dec["sha256"] = merkle_sha

        self.vertices[dec["id"]] = dec
        self.vertices[ar["id"]] = ar
        self.vertices[pol["id"]] = pol

        self.edges.append({"from": dec["id"], "to": ar["id"], "rel": "PRODUCED_BY"})
        self.edges.append({"from": dec["id"], "to": pol["id"], "rel": "GOVERNED_BY"})
        if app:
            self.vertices[app["id"]] = app
            self.edges.append({"from": dec["id"], "to": app["id"], "rel": "AUTHORIZED_BY"})

    def _save_custom_bundle(self, bundle: Dict[str, Any]) -> None:
        """Persists a custom decision bundle to disk and to live Neptune if connected."""
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            custom_bundles: List[Dict[str, Any]] = []
            if CUSTOM_DECISIONS_FILE.exists():
                try:
                    custom_bundles = json.loads(CUSTOM_DECISIONS_FILE.read_text(encoding="utf-8"))
                except Exception:
                    custom_bundles = []
            new_id = bundle["decision"]["id"]
            custom_bundles = [b for b in custom_bundles if b.get("decision", {}).get("id") != new_id]
            custom_bundles.append(bundle)
            CUSTOM_DECISIONS_FILE.write_text(json.dumps(custom_bundles, indent=2), encoding="utf-8")
        except Exception as exc:
            logger.warning("Failed to save custom decision to disk: %s", exc)

        if self.live_neptune_connected and self._neptune_client is not None:
            self._persist_bundle_to_live_neptune(bundle)

    @staticmethod
    def _normalize_neptune_vertex(node: Dict[str, Any]) -> Dict[str, Any]:
        """Normalizes a Neptune openCypher vertex (~properties, ~labels, ~id) or flat dict."""
        props = node.get("~properties", {})
        merged = {**{k: v for k, v in node.items() if not k.startswith("~")}, **props}
        labels = node.get("~labels", [])
        if labels and "label" not in merged:
            merged["label"] = labels[0]
        if "id" not in merged and "~id" in node:
            merged["id"] = node["~id"]
        return merged

    @staticmethod
    def _normalize_neptune_edge(edge: Dict[str, Any]) -> Dict[str, Any]:
        """Normalizes a Neptune openCypher edge (~start, ~end, ~type) or flat dict."""
        return {
            "from": edge.get("from") or edge.get("~start"),
            "to": edge.get("to") or edge.get("~end"),
            "rel": edge.get("rel") or edge.get("~type", "CONNECTED_TO"),
        }

    def _persist_bundle_to_live_neptune(self, bundle: Dict[str, Any]) -> None:
        """Executes openCypher MERGE statements to write full ontology bundle to Amazon Neptune Serverless."""
        try:
            dec = bundle["decision"]
            ar = bundle["agent_run"]
            pol = bundle["policy"]
            app = bundle.get("approval")
            cypher = (
                "MERGE (d:Decision {id: $d_id}) "
                "SET d.title = $title, d.outcome = $outcome, d.risk_tier = $risk, "
                "    d.confidence = $conf, d.observed_metric = $obs_metric, d.sha256 = $sha, d.timestamp = $ts "
                "MERGE (ar:AgentRun {id: $ar_id}) "
                "SET ar.agent_id = $agent_id, ar.model = $model, ar.session_id = $sess_id "
                "MERGE (pol:PolicyRule {id: $pol_id}) "
                "SET pol.threshold = $thresh, pol.framework = $framework, pol.mandatory_hitl = $hitl "
                "MERGE (d)-[:PRODUCED_BY]->(ar) "
                "MERGE (d)-[:GOVERNED_BY]->(pol) "
            )
            params: Dict[str, Any] = {
                "d_id": dec["id"],
                "title": dec.get("title", ""),
                "outcome": dec.get("outcome", ""),
                "risk": dec.get("risk_tier", "HIGH"),
                "conf": float(dec.get("confidence", 0.95)),
                "obs_metric": float(dec.get("observed_metric", 0.0)),
                "sha": dec.get("sha256", ""),
                "ts": dec.get("timestamp", ""),
                "ar_id": ar["id"],
                "agent_id": ar.get("agent_id", ""),
                "model": ar.get("model", ""),
                "sess_id": ar.get("session_id", ""),
                "pol_id": pol["id"],
                "thresh": float(pol.get("threshold", 0.70)),
                "framework": pol.get("framework", "Operational Governance"),
                "hitl": bool(pol.get("mandatory_hitl", False)),
            }
            self._neptune_client.execute_open_cypher_query(  # type: ignore[union-attr]
                openCypherQuery=cypher,
                parameters=json.dumps(params),
            )
            if app:
                self._neptune_client.execute_open_cypher_query(  # type: ignore[union-attr]
                    openCypherQuery=(
                        "MERGE (ha:HumanApproval {id: $ha_id}) "
                        "SET ha.reviewer = $rev, ha.status = $status, ha.signed_at = $signed "
                        "WITH ha MATCH (d:Decision {id: $d_id}) "
                        "MERGE (d)-[:AUTHORIZED_BY]->(ha)"
                    ),
                    parameters=json.dumps(
                        {
                            "ha_id": app["id"],
                            "rev": app.get("reviewer", ""),
                            "status": app.get("status", "APPROVED"),
                            "signed": app.get("signed_at", ""),
                            "d_id": dec["id"],
                        }
                    ),
                )
            for src in bundle.get("sources", []):
                self._neptune_client.execute_open_cypher_query(  # type: ignore[union-attr]
                    openCypherQuery=(
                        "MERGE (ds:DataSource {id: $ds_id}) "
                        "SET ds.provider = $prov, ds.sla_ttl_sec = $ttl, ds.trust_weight = $tw, ds.status = $status"
                    ),
                    parameters=json.dumps(
                        {
                            "ds_id": src["id"],
                            "prov": src.get("provider", src["id"]),
                            "ttl": int(src.get("sla_ttl_sec", 120)),
                            "tw": float(src.get("trust_weight", 1.0)),
                            "status": src.get("status", "VERIFIED"),
                        }
                    ),
                )
            for ev in bundle.get("evidence", []):
                ev_cypher = (
                    "MERGE (ev:Evidence {id: $ev_id}) "
                    "SET ev.summary = $summary, ev.metric_score = $score, ev.causal_weight = $cw, "
                    "    ev.freshness_sec = $fresh, ev.digest = $digest "
                    "WITH ev "
                    "MATCH (ar:AgentRun {id: $ar_id}), (pol:PolicyRule {id: $pol_id}), (ds:DataSource {id: $ds_id}) "
                    "MERGE (ar)-[:DERIVED_FROM]->(ev) "
                    "MERGE (ev)-[:EVALUATED_UNDER]->(pol) "
                    "MERGE (ev)-[:SOURCED_FROM]->(ds)"
                )
                self._neptune_client.execute_open_cypher_query(  # type: ignore[union-attr]
                    openCypherQuery=ev_cypher,
                    parameters=json.dumps(
                        {
                            "ev_id": ev["id"],
                            "summary": ev.get("summary", ""),
                            "score": float(ev.get("metric_score", 0.0)),
                            "cw": float(ev.get("causal_weight", 1.0)),
                            "fresh": int(ev.get("freshness_sec", 0)),
                            "digest": ev.get("digest") or compute_evidence_digest(ev),
                            "ar_id": ar["id"],
                            "pol_id": pol["id"],
                            "ds_id": ev.get("source_id", ""),
                        }
                    ),
                )
        except Exception as exc:
            logger.warning("Failed to persist bundle to live Neptune: %s", exc)
            if STRICT_NEPTUNE_MODE:
                raise RuntimeError(f"Neptune persistence failed in STRICT_NEPTUNE_MODE: {exc}") from exc

    def _load_custom_decisions(self) -> None:
        """Loads previously persisted custom decisions from disk."""
        if not CUSTOM_DECISIONS_FILE.exists():
            return
        try:
            custom_bundles = json.loads(CUSTOM_DECISIONS_FILE.read_text(encoding="utf-8"))
            for bundle in custom_bundles:
                self._ingest_bundle(bundle)
            logger.info("Loaded %d persisted custom decisions from %s", len(custom_bundles), CUSTOM_DECISIONS_FILE)
        except Exception as exc:
            logger.warning("Failed to load custom decisions from %s: %s", CUSTOM_DECISIONS_FILE, exc)

    def evaluate_local_opencypher(self, query: str, parameters: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Delegates local openCypher evaluation to the graph module."""
        return _eval_local_opencypher(self.vertices, self.edges, query, parameters)

    def execute_open_cypher(
        self, query: str, parameters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        params = parameters or {}
        if self._neptune_client is not None:
            try:
                response = self._neptune_client.execute_open_cypher_query(
                    openCypherQuery=query,
                    parameters=json.dumps(params),
                )
                return {
                    "mode": "LIVE_AWS_NEPTUNE",
                    "engine": f"amazon-neptune-serverless ({NEPTUNE_ENDPOINT})",
                    "live_cluster": True,
                    "query": query,
                    "parameters": params,
                    "results": response.get("results", []),
                }
            except (BotoCoreError, ClientError) as exc:
                if STRICT_AWS_MODE:
                    raise RuntimeError(
                        f"STRICT_AWS_MODE enabled and Amazon Neptune query failed: {exc}"
                    ) from exc
                logger.warning("Neptune query failed (%s); using offline in-memory graph.", exc)

        if STRICT_AWS_MODE and not self._neptune_client:
            raise RuntimeError(
                "STRICT_AWS_MODE=true requires NEPTUNE_ENDPOINT to be set and reachable."
            )

        evaluated_rows = self.evaluate_local_opencypher(query, params)
        return {
            "mode": "OFFLINE_IN_MEMORY_GRAPH",
            "engine": "offline-in-memory-opencypher-evaluator (no NEPTUNE_ENDPOINT configured)",
            "live_cluster": False,
            "query": query,
            "parameters": params,
            "row_count": len(evaluated_rows),
            "results": evaluated_rows,
        }

    def execute_gremlin(self, traversal: str) -> Dict[str, Any]:
        if self._neptune_client is not None:
            try:
                response = self._neptune_client.execute_gremlin_query(gremlinQuery=traversal)
                return {
                    "mode": "LIVE_AWS_NEPTUNE",
                    "engine": f"amazon-neptune-gremlin ({NEPTUNE_ENDPOINT})",
                    "live_cluster": True,
                    "result": response.get("result", {}),
                }
            except (BotoCoreError, ClientError) as exc:
                if STRICT_AWS_MODE:
                    raise

        id_match = re.search(
            r"has\(['\"]Decision['\"],\s*['\"]id['\"],\s*['\"]([^'\"]+)['\"]\)", traversal
        )
        target_id = id_match.group(1) if id_match else "DEC-2026-089"
        sub = self.evaluate_local_opencypher(
            f"MATCH path = (d:Decision {{id: '{target_id}'}})-[:PRODUCED_BY|GOVERNED_BY|AUTHORIZED_BY|DERIVED_FROM|EVALUATED_UNDER|SOURCED_FROM*1..4]->(n) RETURN path",
            {},
        )
        return {
            "mode": "OFFLINE_IN_MEMORY_GRAPH",
            "engine": "offline-in-memory-gremlin-evaluator",
            "live_cluster": False,
            "traversal": traversal,
            "path_count": len(sub),
            "paths": sub,
        }


graph_store = NeptuneArchaeologyStore()
