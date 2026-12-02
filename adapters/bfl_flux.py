"""Black Forest Labs hosted FLUX API isolated provenance adapter."""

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

BASE_URL = "https://api.bfl.ai/v1"


def run_bfl_flux(out_dir: Path, model: str = "flux-pro-1.1") -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_BFL_API_KEY")
    headers = {"x-key": api_key, "Content-Type": "application/json"}
    resp = requests.post(
        f"{BASE_URL}/{model}",
        headers=headers,
        json={"prompt": BENCHMARK_VISUAL_PROMPT, "width": 1024, "height": 1024},
        timeout=60,
    )
    resp.raise_for_status()
    job = resp.json()
    poll_url = job.get("polling_url") or f"{BASE_URL}/get_result?id={job['id']}"

    sample_url = None
    for _ in range(45):
        pr = requests.get(poll_url, headers={"x-key": api_key}, timeout=30)
        pr.raise_for_status()
        pdata = pr.json()
        status = pdata.get("status")
        if status == "Ready":
            sample_url = pdata["result"]["sample"]
            break
        if status in ("Error", "Failed", "Content Moderated"):
            raise RuntimeError(f"BFL generation failed: {pdata}")
        time.sleep(2)

    if not sample_url:
        raise TimeoutError("Timed out polling BFL FLUX result")

    dl = requests.get(sample_url, timeout=60)
    dl.raise_for_status()
    ext = "png" if "png" in dl.headers.get("content-type", "") else "jpg"
    out_path = out_dir / f"bfl_{model}.{ext}"
    art_sha = write_raw_bytes(out_path, dl.content)
    return GeneratedArtifact(
        provider_slug="bfl",
        surface="api",
        model_id=model,
        modality="image",
        prompt=BENCHMARK_VISUAL_PROMPT,
        prompt_hash=sha256_text(BENCHMARK_VISUAL_PROMPT),
        artifact_path=out_path,
        artifact_sha256=art_sha,
        http_status=dl.status_code,
        response_headers=sanitize_headers(dict(dl.headers)),
    )
