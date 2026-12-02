"""Runway Video API (`gen4_turbo`) isolated provenance adapter (raw MP4 container)."""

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

BASE_URL = "https://api.dev.runwayml.com/v1"


def run_runway_video(out_dir: Path, model: str = "gen4_turbo") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_RUNWAY_API_KEY")
    headers = {
        "Authorization": f"Bearer {api_key}",
        "X-Runway-Version": "2024-11-06",
        "Content-Type": "application/json",
    }
    resp = requests.post(
        f"{BASE_URL}/text_to_video",
        headers=headers,
        json={"model": model, "promptText": BENCHMARK_VISUAL_PROMPT, "duration": 5, "ratio": "1280:720"},
        timeout=60,
    )
    resp.raise_for_status()
    task_id = resp.json()["id"]

    video_url = None
    for _ in range(90):
        pr = requests.get(f"{BASE_URL}/tasks/{task_id}", headers=headers, timeout=30)
        pr.raise_for_status()
        pdata = pr.json()
        status = pdata.get("status")
        if status == "SUCCEEDED":
            video_url = pdata["output"][0]
            break
        if status in ("FAILED", "CANCELED"):
            raise RuntimeError(f"Runway task failed: {pdata}")
        time.sleep(3)

    if not video_url:
        raise TimeoutError("Timed out polling Runway video generation")

    dl = requests.get(video_url, timeout=120)
    dl.raise_for_status()
    out_path = out_dir / f"runway_{model}.mp4"
    art_sha = write_raw_bytes(out_path, dl.content)
    return GeneratedArtifact(
        provider_slug="runway",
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
