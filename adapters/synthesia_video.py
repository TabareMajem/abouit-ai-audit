"""Synthesia Video Generation API isolated provenance adapter (MP4 container)."""

from __future__ import annotations

import time
from pathlib import Path

import requests

from .base import (
    BENCHMARK_AUDIO_PROMPT,
    GeneratedArtifact,
    require_isolated_key,
    sanitize_headers,
    sha256_text,
    write_raw_bytes,
)

BASE_URL = "https://api.synthesia.io/v2"


def run_synthesia_video(out_dir: Path, model: str = "synthesia-v2") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_SYNTHESIA_API_KEY")
    headers = {"Authorization": api_key, "Content-Type": "application/json"}
    resp = requests.post(
        f"{BASE_URL}/videos",
        headers=headers,
        json={
            "test": False,
            "title": "Abouit Provenance Technical Check",
            "input": [
                {
                    "scriptText": BENCHMARK_AUDIO_PROMPT,
                    "avatar": "anna_costume1_cameraA",
                    "background": "off_white",
                }
            ],
        },
        timeout=60,
    )
    resp.raise_for_status()
    video_id = resp.json()["id"]

    download_url = None
    for _ in range(90):
        pr = requests.get(f"{BASE_URL}/videos/{video_id}", headers=headers, timeout=30)
        pr.raise_for_status()
        pdata = pr.json()
        if pdata.get("status") == "complete" and pdata.get("download"):
            download_url = pdata["download"]
            break
        if pdata.get("status") in ("error", "failed", "rejected"):
            raise RuntimeError(f"Synthesia generation failed: {pdata}")
        time.sleep(4)

    if not download_url:
        raise TimeoutError("Timed out polling Synthesia video export")

    dl = requests.get(download_url, timeout=120)
    dl.raise_for_status()
    out_path = out_dir / f"synthesia_{model}.mp4"
    art_sha = write_raw_bytes(out_path, dl.content)
    return GeneratedArtifact(
        provider_slug="synthesia",
        surface="api",
        model_id=model,
        modality="video",
        prompt=BENCHMARK_AUDIO_PROMPT,
        prompt_hash=sha256_text(BENCHMARK_AUDIO_PROMPT),
        artifact_path=out_path,
        artifact_sha256=art_sha,
        http_status=dl.status_code,
        response_headers=sanitize_headers(dict(dl.headers)),
    )
