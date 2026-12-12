"""Cryptographic SHA-256, binary Merkle tree, and hash-chained audit log utilities."""

from __future__ import annotations

import copy
import datetime
import hashlib
import hmac
import json
import threading
from typing import Any, Dict, List, Optional, Tuple

from archaeology.auth import AUDIT_HMAC_SECRET
from archaeology.config import AUDIT_LOG_FILE, AWS_REGION, DATA_DIR, KMS_KEY_ID, boto3, logger


def sha256_hex(data: Dict[str, Any]) -> str:
    """Computes a full 64-character deterministic SHA-256 hex digest over canonical JSON."""
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_evidence_digest(ev_vertex: Dict[str, Any]) -> str:
    """Computes the 64-char SHA-256 digest of an :Evidence vertex."""
    payload = {
        "id": str(ev_vertex.get("id", "")),
        "summary": str(ev_vertex.get("summary", "")),
        "metric_score": round(float(ev_vertex.get("metric_score", 0.0)), 4),
        "causal_weight": round(float(ev_vertex.get("causal_weight", 1.0)), 4),
        "freshness_sec": int(ev_vertex.get("freshness_sec", 0)),
    }
    return sha256_hex(payload)


def compute_decision_merkle_sha256(
    decision_id: str,
    outcome: str,
    agent_run_id: str,
    policy_id: str,
    policy_threshold: float,
    evidence_vertices: List[Dict[str, Any]],
) -> Tuple[str, Dict[str, Any]]:
    """Computes the 64-char SHA-256 Merkle root hash of a :Decision vertex."""
    evidence_digests = {
        ev["id"]: compute_evidence_digest(ev)
        for ev in sorted(evidence_vertices, key=lambda x: x["id"])
    }
    canonical_input = {
        "decision_id": decision_id,
        "outcome": outcome,
        "agent_run_id": agent_run_id,
        "policy_id": policy_id,
        "policy_threshold": round(float(policy_threshold), 4),
        "evidence_digests": evidence_digests,
    }
    return sha256_hex(canonical_input), canonical_input


def hash_pair(left: str, right: str) -> str:
    """Computes SHA-256(left || right) for binary Merkle tree node combination."""
    return hashlib.sha256((left + right).encode("utf-8")).hexdigest()


def build_binary_merkle_tree(leaf_items: List[Tuple[str, str]]) -> Tuple[str, List[List[Tuple[str, str]]]]:
    """
    Builds a deterministic binary Merkle tree from sorted list of (leaf_id, leaf_hash).
    Returns (root_hash, tree_levels) where tree_levels[0] is the leaf level.
    """
    if not leaf_items:
        genesis = hashlib.sha256(b"").hexdigest()
        return genesis, [[("empty", genesis)]]

    sorted_leaves = sorted(leaf_items, key=lambda x: x[0])
    levels: List[List[Tuple[str, str]]] = [sorted_leaves]
    current_level = sorted_leaves

    while len(current_level) > 1:
        next_level: List[Tuple[str, str]] = []
        for i in range(0, len(current_level), 2):
            left_id, left_hash = current_level[i]
            if i + 1 < len(current_level):
                right_id, right_hash = current_level[i + 1]
            else:
                right_id, right_hash = left_id, left_hash
            combined_hash = hash_pair(left_hash, right_hash)
            combined_id = f"({left_id}+{right_id})"
            next_level.append((combined_id, combined_hash))
        levels.append(next_level)
        current_level = next_level

    root_hash = current_level[0][1]
    return root_hash, levels


def generate_merkle_inclusion_proof(target_id: str, leaf_items: List[Tuple[str, str]]) -> Dict[str, Any]:
    """Generates an inclusion proof audit path for target_id."""
    root_hash, levels = build_binary_merkle_tree(leaf_items)

    leaf_idx = -1
    leaf_hash = ""
    for idx, (lid, lhash) in enumerate(levels[0]):
        if lid == target_id:
            leaf_idx = idx
            leaf_hash = lhash
            break

    if leaf_idx == -1:
        return {"found": False, "error": f"Leaf ID '{target_id}' not found in Merkle tree."}

    audit_path: List[Dict[str, str]] = []
    idx = leaf_idx
    for level in levels[:-1]:
        is_right = idx % 2 == 1
        sibling_idx = idx - 1 if is_right else idx + 1
        if sibling_idx >= len(level):
            sibling_idx = idx
        sibling_id, sibling_hash = level[sibling_idx]
        audit_path.append(
            {
                "sibling_id": sibling_id,
                "sibling_hash": sibling_hash,
                "position": "left" if is_right else "right",
            }
        )
        idx = idx // 2

    return {
        "found": True,
        "leaf_id": target_id,
        "leaf_hash": leaf_hash,
        "audit_path": audit_path,
        "merkle_root": root_hash,
        "leaf_count": len(levels[0]),
    }


def verify_merkle_inclusion_proof_path(
    leaf_hash: str, audit_path: List[Dict[str, str]], expected_root: str
) -> Tuple[bool, str]:
    """Recomputes root from leaf_hash and audit path, verifying against expected_root."""
    current_hash = leaf_hash
    for step in audit_path:
        sibling = step.get("sibling_hash", "")
        pos = step.get("position", "right")
        if pos == "left":
            current_hash = hash_pair(sibling, current_hash)
        else:
            current_hash = hash_pair(current_hash, sibling)
    return current_hash.lower() == expected_root.lower(), current_hash


# ---------------------------------------------------------------------------
# Hash-Chained Chain-of-Custody Audit Log
# ---------------------------------------------------------------------------
_AUDIT_LOG: List[Dict[str, Any]] = []
_AUDIT_GENESIS_HASH = "0" * 64
_AUDIT_LOCK = threading.Lock()


def _audit_entry_hash(entry_without_hash: Dict[str, Any], prev_hash: str) -> str:
    """entry_hash = sha256(canonical JSON of the entry without entry_hash/signatures + prev_hash)."""
    canonical = json.dumps(entry_without_hash, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((canonical + prev_hash).encode("utf-8")).hexdigest()


def _sign_audit_hash(entry_hash: str) -> Tuple[str, str, str]:
    """Signs an audit entry hash using AWS KMS if available or cryptographic HMAC-SHA256."""
    if boto3 is not None and KMS_KEY_ID:
        try:
            kms_client = boto3.client("kms", region_name=AWS_REGION)
            resp = kms_client.sign(
                KeyId=KMS_KEY_ID,
                Message=entry_hash.encode("utf-8"),
                MessageType="RAW",
                SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256",
            )
            sig_hex = resp["Signature"].hex()
            return sig_hex, "AWS_KMS_SIGNER", KMS_KEY_ID
        except Exception as exc:
            logger.warning("AWS KMS signing failed (%s); using cryptographic HMAC-SHA256 fallback", exc)

    sig_hex = hmac.new(
        AUDIT_HMAC_SECRET.encode("utf-8"),
        entry_hash.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return sig_hex, "CRYPTO_HMAC_SHA256", "arn:aws:kms:us-west-2:123456789012:key/decision-archaeology-audit"


def _verify_single_audit_entry_signature(matched: Dict[str, Any]) -> Tuple[bool, str, str, str]:
    """Cryptographically verifies KMS or HMAC signature for a single audit entry."""
    entry_hash = matched.get("entry_hash", "")
    sig = matched.get("signature", "")
    signer = matched.get("signer", "CRYPTO_HMAC_SHA256")
    key_id = matched.get("key_id", "")

    if signer == "AWS_KMS_SIGNER" and boto3 is not None and KMS_KEY_ID:
        try:
            kms_client = boto3.client("kms", region_name=AWS_REGION)
            kms_resp = kms_client.verify(
                KeyId=KMS_KEY_ID,
                Message=entry_hash.encode("utf-8"),
                MessageType="RAW",
                Signature=bytes.fromhex(sig),
                SigningAlgorithm="RSASSA_PKCS1_V1_5_SHA_256",
            )
            verified = bool(kms_resp.get("SignatureValid", False))
            return verified, signer, key_id, "" if verified else "KMS signature validation returned false"
        except Exception as exc:
            return False, signer, key_id, f"AWS KMS signature check failed: {exc}"

    expected_sig = hmac.new(
        AUDIT_HMAC_SECRET.encode("utf-8"),
        entry_hash.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    verified = hmac.compare_digest(sig, expected_sig)
    return verified, signer, key_id, "" if verified else "Cryptographic HMAC-SHA256 signature mismatch"


def verify_audit_log_integrity(entries: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """
    Rigorously tests audit log integrity across the full cryptographic chain:
    Detects deletion, reordering, truncation, payload forgery, and invalid signatures.
    """
    with _AUDIT_LOCK:
        target_log = [copy.deepcopy(e) for e in (entries if entries is not None else _AUDIT_LOG)]

    if not target_log:
        return {
            "status": "VALID",
            "total_entries": 0,
            "chain_valid": True,
            "signatures_valid": True,
            "violations": [],
        }

    violations: List[str] = []
    expected_prev_hash = _AUDIT_GENESIS_HASH

    for idx, entry in enumerate(target_log):
        seq = entry.get("seq")
        expected_seq = idx + 1
        if seq != expected_seq:
            violations.append(
                f"Sequence anomaly at index {idx}: expected seq #{expected_seq}, found #{seq} (deletion or reordering detected)"
            )

        prev_hash = entry.get("prev_hash")
        if prev_hash != expected_prev_hash:
            violations.append(
                f"Broken hash chain at seq #{seq}: prev_hash '{prev_hash}' does not match expected '{expected_prev_hash}'"
            )

        canonical_payload = {
            k: v
            for k, v in entry.items()
            if k not in ("entry_hash", "signature", "signer", "key_id")
        }
        recomputed_entry_hash = _audit_entry_hash(canonical_payload, prev_hash or _AUDIT_GENESIS_HASH)
        if recomputed_entry_hash != entry.get("entry_hash"):
            violations.append(
                f"Entry hash mismatch at seq #{seq}: entry_hash '{entry.get('entry_hash')}' != recomputed '{recomputed_entry_hash}' (payload tampered or forged)"
            )

        sig_valid, signer, _, err_msg = _verify_single_audit_entry_signature(entry)
        if not sig_valid:
            violations.append(f"Signature verification failure at seq #{seq} ({signer}): {err_msg}")

        expected_prev_hash = entry.get("entry_hash", "")

    is_valid = len(violations) == 0
    return {
        "status": "VALID" if is_valid else "CORRUPTED",
        "total_entries": len(target_log),
        "chain_valid": is_valid,
        "signatures_valid": is_valid,
        "violations": violations,
    }


def _audit_append(action: str, tool: str, target_id: str, detail: str = "") -> Dict[str, Any]:
    """Appends one hash-chained and KMS/HMAC signed entry with thread-safe lock. Persists to disk immediately."""
    with _AUDIT_LOCK:
        try:
            prev_hash = _AUDIT_LOG[-1]["entry_hash"] if _AUDIT_LOG else _AUDIT_GENESIS_HASH
            entry: Dict[str, Any] = {
                "seq": len(_AUDIT_LOG) + 1,
                "timestamp": datetime.datetime.now(datetime.timezone.utc)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z"),
                "action": str(action),
                "tool": str(tool),
                "target_id": str(target_id),
                "detail": str(detail),
                "prev_hash": prev_hash,
            }
            entry_hash = _audit_entry_hash(
                {k: v for k, v in entry.items() if k not in ("entry_hash", "signature", "signer", "key_id")},
                prev_hash,
            )
            entry["entry_hash"] = entry_hash
            sig, signer, key_id = _sign_audit_hash(entry_hash)
            entry["signature"] = sig
            entry["signer"] = signer
            entry["key_id"] = key_id

            _AUDIT_LOG.append(entry)

            try:
                DATA_DIR.mkdir(parents=True, exist_ok=True)
                with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry) + "\n")
            except Exception as exc:
                logger.warning("Failed to append audit entry to disk (%s)", exc)

            return entry
        except Exception as exc:  # pragma: no cover
            logger.warning("audit append failed: %s", exc)
            return {}


def _load_audit_log_from_disk() -> None:
    """Loads existing audit log entries from disk on startup."""
    if not AUDIT_LOG_FILE.exists():
        return
    try:
        loaded = []
        with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    loaded.append(json.loads(line))
        if loaded:
            _AUDIT_LOG.clear()
            _AUDIT_LOG.extend(loaded)
            logger.info("Loaded %d audit log entries from %s", len(_AUDIT_LOG), AUDIT_LOG_FILE)
    except Exception as exc:
        logger.warning("Failed to load audit log from %s: %s", AUDIT_LOG_FILE, exc)


_load_audit_log_from_disk()
