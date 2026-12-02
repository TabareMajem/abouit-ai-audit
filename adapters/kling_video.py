"""Kling AI Video Generation API isolated provenance adapter (paid tier, no visible watermark)."""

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

BASE_URL = "https://api.klingai.com/v1"


def run_kling_video(out_dir: Path, model: str = "kling-v2-master") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_KLING_API_KEY")
    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    resp = requests.post(
        f"{BASE_URL}/videos/text2video",
        headers=headers,
        json={"model_name": model, "prompt": BENCHMARK_VISUAL_PROMPT, "duration": "5"},
        timeout=60,
    )
    resp.raise_for_status()
    task_id = resp.json()["data"]["task_id"]

    video_url = None
    for _ in range(90):
        pr = requests.get(f"{BASE_URL}/videos/text2video/{task_id}", headers=headers, timeout=30)
        pr.raise_for_status()
        data = pr.json().get("data", {})
        status = data.get("task_status")
        if status == "succeed":
            video_url = data["task_result"]["videos"][0]["url"]
            break
        if status == "failed":
            raise RuntimeError(f"Kling generation failed: {data}")
        time.sleep(4)

    if not video_url:
        raise TimeoutError("Timed out polling Kling AI video result")

    dl = requests.get(video_url, timeout=120)
    dl.raise_for_status()
    out_path = out_dir / f"kling_{model}.mp4"
    art_sha = write_raw_bytes(out_path, dl.content)
    return GeneratedArtifact(
        provider_slug="kling",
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
