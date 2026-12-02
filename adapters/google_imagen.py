"""Google Gemini Developer API (Imagen 4) isolated provenance adapter."""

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


def run_google_imagen(out_dir: Path, model: str = "imagen-4.0-generate-001") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_GOOGLE_API_KEY")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:predict"
    resp = requests.post(
        url,
        headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
        json={
            "instances": [{"prompt": BENCHMARK_VISUAL_PROMPT}],
            "parameters": {"sampleCount": 1},
        },
        timeout=120,
    )
    resp.raise_for_status()
    payload = resp.json()
    pred = payload["predictions"][0]
    b64 = pred.get("bytesBase64Encoded")
    mime = pred.get("mimeType", "image/png")
    if not b64:
        raise RuntimeError("Google Imagen response missing bytesBase64Encoded")

    ext = "jpg" if "jpeg" in mime else "png"
    out_path = out_dir / f"google_{model}.{ext}"
    art_sha = write_raw_bytes(out_path, base64.b64decode(b64))
    return GeneratedArtifact(
        provider_slug="google",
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
