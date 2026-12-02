"""Strictly factual 72-Hour Provider Right-of-Reply Notice & EU AI Office Technical Annex.

Abouit Evidence Law:
- States ONLY observed binary outputs, SHA-256 hashes, RFC 3161 timestamps, and local repro steps.
- NEVER makes legal conclusions ("illegal", "violated", "broke the law").
"""

from __future__ import annotations

from typing import Any, Dict


def render_72h_dossier(final_receipt: Dict[str, Any]) -> str:
    r = final_receipt["receipt"]
    p = final_receipt["proof"]
    l1 = r["layer1_c2pa"]
    l2 = r["layer2_transform"]

    errors = ", ".join(l1.get("validation_errors") or []) or "none"
    issuer = l1.get("cert_issuer") or "none"
    gen = l1.get("claim_generator") or "none"

    return f"""# Technical Provenance Observation & 72-Hour Right-of-Reply Notice

**Audit Project:** Abouit (`abouit.online/fair/ai/audit`) — Independent Open-Source Provenance Ledger (MIT)
**Observed Timestamp (UTC):** `{r['executed_at_utc']}`
**EU Egress Country:** `{r['egress_country']}`

---

## 1. Strictly Observed Binary Signals (No Legal Verdict)

| Field | Observed Value |
|---|---|
| Provider | `{r['provider_slug']}` |
| Surface | `{r['surface']}` |
| Model / Endpoint | `{r['model_id']}` |
| Modality | `{r['modality']}` |
| Raw Artifact SHA-256 | `{r['artifact_sha256']}` |
| Layer 1 — C2PA Manifest Present | `{l1['c2pa_present']}` |
| Layer 1 — C2PA Trust State | `{l1['c2pa_state']}` |
| Layer 1 — Explicit AI Assertion | `{l1['has_ai_assertion']}` |
| Signing Certificate Issuer | `{issuer}` |
| Claim Generator | `{gen}` |
| `c2patool` Validation Status Codes | `{errors}` |
| Layer 2 — Transform Spec | `{l2.get('transform_spec')}` |
| Layer 2 — Transformed SHA-256 | `{l2.get('transformed_sha256')}` |
| Layer 2 — Detector Outcome | `{l2.get('layer2_detector')}` (`{l2.get('layer2_detected')}`) |

---

## 2. Cryptographic Integrity & Third-Party Timestamp Proof

- **Canonical Receipt Bundle SHA-256:** `{p['bundle_sha256']}`
- **RFC 3161 Timestamp Authority:** `{p['tsa_provider']}`
- **c2patool Version:** `{r['c2patool_version']}`
- **Official C2PA Trust List SHA-256:** `{r['trust_list_sha256']}`
- **Open-Source Runner Commit:** `{r['runner_git_commit']}`

### Local Reproduction
```bash
git clone https://github.com/TabareMajem/abouit-ai-audit
cd abouit-ai-audit
{r['repro_command']}
python audit.py verify-receipt receipt.json
```

---

## 3. 72-Hour Right of Reply

Before publishing this timestamped technical observation on `abouit.online/fair/ai/audit` (and where applicable archiving it as technical documentation for EU AI transparency monitoring), we invite your engineering or compliance team to respond within **72 hours** with any factual clarification, including:

1. Whether the observed output reflects an expected configuration, a documented exemption, or a technical defect on this endpoint/surface.
2. Whether an imperceptible Layer-2 watermark and public/interoperable detector apply to this output, and how third-party verifiers should invoke it.

Any factual response received will be published verbatim alongside the cryptographic receipt. If no response is received within 72 hours, the timestamped technical observation will be published noting the date this notice was sent.
"""
