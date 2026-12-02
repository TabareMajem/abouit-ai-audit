"""Strict HTTPS-only receipt publisher for abouit.online/fair/ai/audit/ingest.

Security invariant:
- Workers NEVER receive direct PostgreSQL credentials.
- Every published payload includes `bundle_canonical_b64` (the exact canonical JSON bytes
  hashed and anchored by the RFC 3161 TSA) so the server can mathematically verify that
  the stored receipt matches the timestamped bytes before inserting into the append-only ledger.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Any, Dict, Optional

import requests


def canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    """Deterministic UTF-8 canonical JSON representation used for hashing & stamping."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hash_egress_ip(ip_addr: str) -> str:
    return hashlib.sha256(ip_addr.strip().encode("utf-8")).hexdigest()


def detect_egress_ip_hash(timeout_sec: int = 5) -> str:
    """Fetch public egress IP and return ONLY its SHA-256 hash (no raw IP stored)."""
    try:
        r = requests.get("https://api.ipify.org", timeout=timeout_sec)
        if r.ok and r.text.strip():
            return hash_egress_ip(r.text.strip())
    except Exception:
        pass
    return "0" * 64


def build_ingest_payload(
    final_receipt: Dict[str, Any],
    egress_ip_hash: str,
    canonical_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Build strict ingest payload matching POST /fair/ai/audit/ingest on abouit.online."""
    r = final_receipt["receipt"]
    p = final_receipt["proof"]
    l1 = r["layer1_c2pa"]
    l2 = r["layer2_transform"]

    raw_canonical = canonical_bytes if canonical_bytes is not None else canonical_json_bytes(r)
    recomputed_sha = hashlib.sha256(raw_canonical).hexdigest()
    if recomputed_sha != p["bundle_sha256"]:
        raise ValueError(
            f"Canonical bundle SHA-256 mismatch before publish: computed {recomputed_sha} != recorded {p['bundle_sha256']}"
        )

    return {
        "bundle_canonical_b64": base64.b64encode(raw_canonical).decode("ascii"),
        "run": {
            "executed_at_utc": r["executed_at_utc"],
            "egress_country": r["egress_country"],
            "egress_ip_hash": egress_ip_hash,
            "c2patool_version": r["c2patool_version"],
            "trust_list_sha256": r["trust_list_sha256"],
            "runner_git_commit": r["runner_git_commit"],
        },
        "receipt": {
            "provider_slug": r["provider_slug"],
            "surface": r["surface"],
            "model_id": r["model_id"],
            "modality": r["modality"],
            "prompt_hash": r["prompt_hash"],
            "artifact_sha256": r["artifact_sha256"],
            "artifact_storage_key": r["artifact_filename"],
            "c2pa_present": l1["c2pa_present"],
            "c2pa_state": l1["c2pa_state"],
            "has_ai_assertion": l1["has_ai_assertion"],
            "ai_assertion_detail": l1.get("ai_assertion_detail", {}),
            "cert_issuer": l1.get("cert_issuer"),
            "claim_generator": l1.get("claim_generator"),
            "validation_errors": l1.get("validation_errors", []),
            "c2pa_raw_json": l1.get("c2pa_raw_json", {}),
            "transformed_sha256": l2.get("transformed_sha256"),
            "transform_spec": l2.get("transform_spec"),
            "layer2_detector": l2.get("layer2_detector"),
            "layer2_detected": l2.get("layer2_detected"),
            "bundle_sha256": p["bundle_sha256"],
            "tsa_provider": p["tsa_provider"],
            "rfc3161_tsr_b64": p["rfc3161_tsr_b64"],
            "repro_command": r["repro_command"],
        },
    }


def publish_http(
    final_receipt: Dict[str, Any],
    egress_ip_hash: str,
    canonical_bytes: Optional[bytes] = None,
    ingest_url: Optional[str] = None,
    ingest_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Push a cryptographically verifiable receipt to POST /fair/ai/audit/ingest."""
    r = final_receipt["receipt"]
    p = final_receipt["proof"]

    if not isinstance(egress_ip_hash, str) or len(egress_ip_hash) != 64 or egress_ip_hash == "0" * 64:
        raise RuntimeError("Refusing to publish: the egress IP hash is missing (api.ipify.org could not be read).")
    if r.get("trust_list_sha256") == "0" * 64:
        raise RuntimeError(
            "Refusing to publish: trust_list_sha256 is all zeros. Run `c2patool init trust` first."
        )
    if not p.get("rfc3161_tsr_b64"):
        raise RuntimeError(
            "Refusing to publish without an RFC 3161 timestamp (.tsr). Re-run without --no-tsa."
        )

    url = (ingest_url or os.environ.get("ABOUIT_AUDIT_INGEST_URL", "")).strip()
    token = (ingest_token or os.environ.get("ABOUIT_AUDIT_INGEST_TOKEN", "")).strip()
    if not url or not token:
        raise RuntimeError("Missing ABOUIT_AUDIT_INGEST_URL or ABOUIT_AUDIT_INGEST_TOKEN")

    payload = build_ingest_payload(final_receipt, egress_ip_hash, canonical_bytes=canonical_bytes)
    resp = requests.post(
        url,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        json=payload,
        timeout=30,
    )
    if resp.status_code not in (200, 201):
        # 401 bad token · 413 too large · 422 refused, with the server's reasons · 503 ingest disabled
        raise RuntimeError(f"Ingest refused ({resp.status_code}): {resp.text[:2000]}")
    return resp.json() if resp.content else {"status": "ok"}
