"""ByteDance Seedance / BytePlus ModelArk Video API isolated provenance adapter."""

from __future__ import annotations

import time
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

BASE_URL = "https://ark.ap-southeast.bytepluses.com/api/v3"


def run_bytedance_video(out_dir: Path, model: str = "seedance-1-0-pro") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_BYTEDANCE_API_KEY")
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    resp = requests.post(
        f"{BASE_URL}/contents/generations/tasks",
        headers=headers,
        json={"model": model, "content": [{"type": "text", "text": BENCHMARK_VISUAL_PROMPT}]},
        timeout=60,
    )
    resp.raise_for_status()
    task_id = resp.json()["id"]

    video_url = None
    for _ in range(90):
        pr = requests.get(f"{BASE_URL}/contents/generations/tasks/{task_id}", headers=headers, timeout=30)
        pr.raise_for_status()
        data = pr.json()
        if data.get("status") == "succeeded":
            video_url = data["content"]["video_url"]
            break
        if data.get("status") in ("failed", "canceled"):
            raise RuntimeError(f"ByteDance Seedance generation failed: {data}")
        time.sleep(4)

    if not video_url:
        raise TimeoutError("Timed out polling ByteDance Seedance video result")

    dl = requests.get(video_url, timeout=120)
    dl.raise_for_status()
    out_path = out_dir / f"bytedance_{model}.mp4"
    art_sha = write_raw_bytes(out_path, dl.content)
    return GeneratedArtifact(
        provider_slug="bytedance",
        surface="api",
        model_id=model,
        modality="video",
        prompt=BENCHMARK_VISUAL_PROMPT,
        prompt_hash=sha256_text(BENCHMARK_VISUAL_PROMPT),
        artifact_path=out_path,
        artifact_sha256=art_sha,
        http_status=dl.status_code,
        response_headers=sanitize_headers(dict(dl.headers)),
    )
