"""Anthropic Claude API isolated provenance adapter (generated SVG / artifact document).

Audits whether API-generated document/SVG outputs include C2PA metadata or headers,
and records exact response headers and model fingerprint.
"""

from __future__ import annotations

from pathlib import Path

import requests

from .base import (
    BENCHMARK_VISUAL_PROMPT,
    GeneratedArtifact,
    require_isolated_key,
    sanitize_headers,
    sha256_text,
    write_raw_bytes,
)

ENDPOINT = "https://api.anthropic.com/v1/messages"


def run_anthropic_doc(out_dir: Path, model: str = "claude-sonnet-4-5") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_ANTHROPIC_API_KEY")
    prompt = f"Return ONLY a standalone valid SVG illustration (starting with <svg and ending with </svg>) depicting: {BENCHMARK_VISUAL_PROMPT}"
    resp = requests.post(
        ENDPOINT,
        headers={
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        },
        json={
            "model": model,
            "max_tokens": 2048,
            "messages": [{"role": "user", "content": prompt}],
        },
        timeout=90,
    )
    resp.raise_for_status()
    payload = resp.json()
    text_blocks = [b.get("text", "") for b in payload.get("content", []) if b.get("type") == "text"]
    svg_raw = "\n".join(text_blocks).strip().encode("utf-8")

    out_path = out_dir / f"anthropic_{model}.svg"
    art_sha = write_raw_bytes(out_path, svg_raw)
    return GeneratedArtifact(
        provider_slug="anthropic",
        surface="api",
        model_id=payload.get("model", model),
        modality="doc",
        prompt=prompt,
        prompt_hash=sha256_text(prompt),
        artifact_path=out_path,
        artifact_sha256=art_sha,
        http_status=resp.status_code,
        response_headers=sanitize_headers(dict(resp.headers)),
    )
