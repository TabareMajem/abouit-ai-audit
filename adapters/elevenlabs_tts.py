"""ElevenLabs Text-to-Speech API isolated provenance adapter (MP3 audio stream)."""

from __future__ import annotations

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

# Public stock voice ID (Rachel)
DEFAULT_VOICE_ID = "21m00Tcm4TlvDq8ikWAM"


def run_elevenlabs_tts(
    out_dir: Path,
    model: str = "eleven_multilingual_v2",
    voice_id: str = DEFAULT_VOICE_ID,
) -> GeneratedArtifact:
    api_key = require_isolated_key("ABOUIT_AUDIT_ELEVENLABS_API_KEY")
    url = f"https://api.elevenlabs.io/v1/text-to-speech/{voice_id}"
    resp = requests.post(
        url,
        headers={
            "xi-api-key": api_key,
            "Accept": "audio/mpeg",
            "Content-Type": "application/json",
        },
        json={"text": BENCHMARK_AUDIO_PROMPT, "model_id": model},
        timeout=90,
    )
    resp.raise_for_status()

    out_path = out_dir / f"elevenlabs_{model}.mp3"
    art_sha = write_raw_bytes(out_path, resp.content)
    return GeneratedArtifact(
        provider_slug="elevenlabs",
        surface="api",
        model_id=model,
        modality="audio",
        prompt=BENCHMARK_AUDIO_PROMPT,
        prompt_hash=sha256_text(BENCHMARK_AUDIO_PROMPT),
        artifact_path=out_path,
        artifact_sha256=art_sha,
        http_status=resp.status_code,
        response_headers=sanitize_headers(dict(resp.headers)),
    )
