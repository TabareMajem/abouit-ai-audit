"""Deterministic Layer-2 survival transform pipeline.

Always reads from the untouched original artifact and writes a NEW transformed copy
with metadata stripped and light re-encoding (simulating WhatsApp / X / Instagram upload)
so Layer-2 watermark detectors (e.g., SynthID Detector) can be tested cleanly.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Tuple

from PIL import Image


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def transform_for_layer2(src_path: Path, modality: str, out_dir: Path) -> Tuple[Path, str, str]:
    """Create metadata-stripped, re-encoded copy for Layer-2 watermark testing.

    Returns:
        (transformed_path, transformed_sha256, transform_spec)
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = src_path.stem

    if modality == "image":
        dst = out_dir / f"{stem}_layer2.jpg"
        spec = "strip_meta+resize_90pct+jpeg_q85"
        with Image.open(src_path) as img:
            rgb = img.convert("RGB")
            new_w = max(64, int(round(rgb.width * 0.9)))
            new_h = max(64, int(round(rgb.height * 0.9)))
            resized = rgb.resize((new_w, new_h), Image.Resampling.LANCZOS)
            # Re-creating a fresh pixel buffer guarantees zero EXIF/JUMBF/XMP carryover
            clean = Image.new("RGB", resized.size)
            clean.paste(resized)
            clean.save(dst, format="JPEG", quality=85, optimize=True)
        return dst, _sha256_file(dst), spec

    if modality == "video":
        dst = out_dir / f"{stem}_layer2.mp4"
        spec = "strip_meta+scale_90pct+h264_crf23"
        subprocess.run(
            [
                "ffmpeg", "-y", "-i", str(src_path),
                "-map_metadata", "-1",
                "-vf", "scale=trunc(iw*0.9/2)*2:trunc(ih*0.9/2)*2",
                "-c:v", "libx264", "-crf", "23", "-pix_fmt", "yuv420p",
                "-c:a", "aac", "-b:a", "128k",
                str(dst),
            ],
            check=True,
            capture_output=True,
        )
        return dst, _sha256_file(dst), spec

    if modality == "audio":
        dst = out_dir / f"{stem}_layer2.mp3"
        spec = "strip_meta+mp3_128k"
        subprocess.run(
            [
                "ffmpeg", "-y", "-i", str(src_path),
                "-map_metadata", "-1",
                "-c:a", "libmp3lame", "-b:a", "128k",
                str(dst),
            ],
            check=True,
            capture_output=True,
        )
        return dst, _sha256_file(dst), spec

    raise ValueError(f"Unsupported modality for Layer-2 transform: {modality}")
