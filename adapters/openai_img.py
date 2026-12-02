"""OpenAI Images API (`gpt-image-1`) isolated provenance adapter."""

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

ENDPOINT = "https://api.openai.com/v1/images/generations"


def run_openai_image(out_dir: Path, model: str = "gpt-image-1") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_OPENAI_API_KEY")
    resp = requests.post(
        ENDPOINT,
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json={"model": model, "prompt": BENCHMARK_VISUAL_PROMPT, "size": "1024x1024", "n": 1},
        timeout=120,
    )
    resp.raise_for_status()
    payload = resp.json()
    item = payload["data"][0]

    if "b64_json" in item and item["b64_json"]:
        raw = base64.b64decode(item["b64_json"])
    elif "url" in item and item["url"]:
        dl = requests.get(item["url"], timeout=60)
        dl.raise_for_status()
        raw = dl.content
    else:
        raise RuntimeError("OpenAI response contained neither b64_json nor url")

    out_path = out_dir / f"openai_{model}.png"
    art_sha = write_raw_bytes(out_path, raw)
    return GeneratedArtifact(
        provider_slug="openai",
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
