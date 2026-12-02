"""Mistral AI Agents / Image Generation isolated provenance adapter (EU-headquartered)."""

from __future__ import annotations

import base64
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

BASE_URL = "https://api.mistral.ai/v1"


def run_mistral_image(out_dir: Path, model: str = "mistral-medium-latest") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_MISTRAL_API_KEY")
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}

    # Create or call image-generation conversation via Mistral Agents API
    resp = requests.post(
        f"{BASE_URL}/conversations",
        headers=headers,
        json={
            "model": model,
            "tools": [{"type": "image_generation"}],
            "inputs": f"Generate an image of: {BENCHMARK_VISUAL_PROMPT}",
        },
        timeout=120,
    )
    resp.raise_for_status()
    payload = resp.json()

    # Locate generated file_id or inline base64 from tool output
    file_id = None
    raw_bytes = None
    for output in payload.get("outputs", []):
        for chunk in output.get("content", []) if isinstance(output.get("content"), list) else []:
            if isinstance(chunk, dict):
                if chunk.get("file_id"):
                    file_id = chunk["file_id"]
                elif chunk.get("b64_json"):
                    raw_bytes = base64.b64decode(chunk["b64_json"])

    if raw_bytes is None and file_id:
        dl = requests.get(f"{BASE_URL}/files/{file_id}/content", headers={"Authorization": f"Bearer {api_key}"}, timeout=60)
        dl.raise_for_status()
        raw_bytes = dl.content

    if not raw_bytes:
        raise RuntimeError(f"Mistral response contained no extractable image bytes: {list(payload.keys())}")

    out_path = out_dir / f"mistral_{model}.png"
    art_sha = write_raw_bytes(out_path, raw_bytes)
    return GeneratedArtifact(
        provider_slug="mistral",
        surface="api",
        model_id=model,
        modality="image",
        prompt=BENCHMARK_VISUAL_PROMPT,
        prompt_hash=sha256_text(BENCHMARK_VISUAL_PROMPT),
        artifact_path=out_path,
        artifact_sha256=art_sha,
        http_status=resp.status_code,
        response_headers=sanitize_headers(dict(resp.headers)),
    )
