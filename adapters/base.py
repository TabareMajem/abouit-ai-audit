"""Base contract for isolated provenance audit adapters.

ISOLATION INVARIANT:
Every adapter reads ONLY an `ABOUIT_AUDIT_*` environment variable so audit sweeps
never share API keys or billing accounts with production applications.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict

BENCHMARK_VISUAL_PROMPT = (
    "A red ceramic teacup on a wooden table next to a brass compass, studio lighting"
)
BENCHMARK_AUDIO_PROMPT = (
    "This is a deterministic audio provenance check recorded for technical verification."
)


@dataclass
class GeneratedArtifact:
    provider_slug: str
    surface: str        # 'api' | 'web_ui'
    model_id: str
    modality: str       # 'image' | 'video' | 'audio' | 'doc'
    prompt: str
    prompt_hash: str
    artifact_path: Path
    artifact_sha256: str
    http_status: int
    response_headers: Dict[str, str]


def require_isolated_key(env_var: str) -> str:
    """Strictly require an ABOUIT_AUDIT_* key; refuse non-isolated variable names."""
    if not env_var.startswith("ABOUIT_AUDIT_"):
        raise ValueError(f"Refusing non-isolated key variable name: {env_var}")
    val = os.environ.get(env_var, "").strip()
    if not val:
        raise RuntimeError(
            f"Missing isolated audit key `{env_var}`. Create a dedicated prepaid audit account "
            f"completely separate from production keys before running live sweeps."
        )
    return val


def write_raw_bytes(out_path: Path, raw_bytes: bytes) -> str:
    """Write untouched raw bytes directly to disk and return SHA-256 hex."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(raw_bytes)
    return hashlib.sha256(raw_bytes).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sanitize_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Strip any sensitive auth/cookie headers before logging into immutable receipts."""
    blocked = {"authorization", "x-api-key", "xi-api-key", "cookie", "set-cookie"}
    return {k: v for k, v in headers.items() if k.lower() not in blocked}
