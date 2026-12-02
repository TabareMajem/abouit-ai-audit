"""RFC 3161 Trusted Timestamp Authority (TSA) anti-gaslighting stamper.

Uses DigiCert's public RFC 3161 TSA (globally trusted root) as primary and falls back
cleanly to FreeTSA so every archived provenance bundle can be mathematically proved
to have existed at an exact UTC second.
"""

from __future__ import annotations

import base64
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Tuple

TSA_ENDPOINTS: Tuple[Tuple[str, str], ...] = (
    ("digicert", "http://timestamp.digicert.com"),
    ("freetsa", "https://freetsa.org/tsr"),
)


def compute_sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def create_rfc3161_stamp(bundle_bytes: bytes, timeout_sec: int = 15) -> Tuple[str, str, str]:
    """Stamp bundle_bytes via RFC 3161 TSA.

    Returns:
        (bundle_sha256_hex, tsa_provider, base64_encoded_tsr)
    """
    digest_hex = compute_sha256_hex(bundle_bytes)
    last_err: Exception | None = None

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        req_path = tmp_dir / "req.tsq"
        res_path = tmp_dir / "res.tsr"

        subprocess.run(
            [
                "openssl", "ts", "-query",
                "-digest", digest_hex,
                "-sha256", "-cert",
                "-out", str(req_path),
            ],
            check=True,
            capture_output=True,
        )

        for provider, url in TSA_ENDPOINTS:
            try:
                subprocess.run(
                    [
                        "curl", "-sS", "-f",
                        "--max-time", str(timeout_sec),
                        "-H", "Content-Type: application/timestamp-query",
                        "--data-binary", f"@{req_path}",
                        url,
                        "-o", str(res_path),
                    ],
                    check=True,
                    capture_output=True,
                )
                tsr_bytes = res_path.read_bytes()
                if len(tsr_bytes) < 64:
                    raise RuntimeError(f"TSA {provider} returned unexpectedly short response ({len(tsr_bytes)} bytes)")
                tsr_b64 = base64.b64encode(tsr_bytes).decode("ascii")
                info = parse_tsr_text(inspect_tsr_text(tsr_b64))
                # The same checks POST /fair/ai/audit/ingest makes: a rejected or mismatched stamp is never kept.
                if not info["granted"] or info["hash_alg"] != "sha256" or info["imprint"] != digest_hex:
                    raise RuntimeError(f"TSA {provider} reply is not a Granted sha256 stamp of this bundle: {info}")
                return digest_hex, provider, tsr_b64
            except Exception as exc:
                last_err = exc
                continue

    raise RuntimeError(f"All RFC 3161 TSA endpoints failed: {last_err}")


def inspect_tsr_text(tsr_b64: str) -> str:
    """Decode base64 .tsr and print human-readable OpenSSL RFC 3161 reply info."""
    tsr_bytes = base64.b64decode(tsr_b64)
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "reply.tsr"
        p.write_bytes(tsr_bytes)
        proc = subprocess.run(
            ["openssl", "ts", "-reply", "-in", str(p), "-text"],
            check=True,
            capture_output=True,
            text=True,
        )
        return proc.stdout


def parse_tsr_text(out: str) -> dict:
    """Read `openssl ts -reply -text` output (same rules as the abouit.online ingest parser)."""
    granted = re.search(r"Status:\s*Granted", out, re.I) is not None
    m = re.search(r"Hash Algorithm:\s*(\S+)", out)
    hash_alg = (m.group(1) if m else "").lower()
    m = re.search(r"Time stamp:\s*(.+)", out)
    time = (m.group(1) if m else "").strip()
    m = re.search(r"Message data:\s*\n([\s\S]*?)\n\s*[A-Z][A-Za-z ]+:", out)
    imprint = ""
    for line in (m.group(1) if m else "").split("\n"):
        lm = re.match(r"^\s*[0-9a-f]{4} - ((?:[0-9a-f]{2}[ -]){0,15}[0-9a-f]{2})", line, re.I)
        if lm:
            imprint += re.sub(r"[^0-9a-f]", "", lm.group(1), flags=re.I)
    return {"granted": granted, "hash_alg": hash_alg, "imprint": imprint.lower(), "time": time}
