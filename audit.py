#!/usr/bin/env python3
"""abouit-ai-audit CLI — Deterministic C2PA & Provenance Forensics Runner.

Commands:
  python audit.py init-trust                      # fetch the official C2PA trust list beside config/c2pa_trust_settings.toml
  python audit.py check-trust --sample <signed file> [--expect-ai]
  python audit.py inspect <file>
  python audit.py run --provider <slug> [--egress DE] [--out ./receipts] [--no-tsa] [--publish-http]
  python audit.py ingest-web --provider <slug> --file <path> --modality <image|video|audio|doc> --model <id>
  python audit.py sweep --providers openai,google,bfl [--egress DE] [--out ./receipts] [--publish-http] [--refresh-trust]
  python audit.py verify-receipt <receipt.json>
  python audit.py dossier <receipt.json> [--out notice.md]
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from adapters import ADAPTERS
from adapters.base import BENCHMARK_AUDIO_PROMPT, BENCHMARK_VISUAL_PROMPT, sha256_text, write_raw_bytes
from verifier.c2pa_runner import (
    C2PAToolError,
    TrustNotLoaded,
    get_c2patool_meta,
    init_trust,
    inspect_file,
    require_trust_loaded,
    trust_list_hashes,
)
from verifier.dossier import render_72h_dossier
from verifier.publisher import canonical_json_bytes, detect_egress_ip_hash, publish_http
from verifier.transforms import transform_for_layer2
from verifier.tsa_stamp import compute_sha256_hex, create_rfc3161_stamp, inspect_tsr_text, parse_tsr_text


def _git_commit() -> str:
    try:
        p = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        return p.stdout.strip()
    except Exception:
        return "uncommitted"


def _assemble_and_stamp(
    *,
    provider_slug: str,
    surface: str,
    model_id: str,
    modality: str,
    prompt_hash: str,
    artifact_path: Path,
    artifact_sha256: str,
    http_status: Optional[int],
    response_headers: Dict[str, str],
    out_dir: Path,
    egress_country: str,
    no_tsa: bool,
) -> tuple[Path, Dict[str, Any], bytes]:
    c2pa_version, trust_hash = get_c2patool_meta()
    c2pa_res = inspect_file(artifact_path)

    if modality in ("image", "video", "audio"):
        try:
            l2_path, l2_sha, l2_spec = transform_for_layer2(artifact_path, modality, out_dir / "layer2")
            l2_name: Optional[str] = l2_path.name
        except Exception as exc:
            l2_name, l2_sha, l2_spec = None, None, f"transform_skipped:{type(exc).__name__}"
    else:
        l2_name, l2_sha, l2_spec = None, None, "not_applicable_doc"

    repro = (
        f"python audit.py run --provider {provider_slug} --egress {egress_country}"
        if surface == "api"
        else f"python audit.py inspect {artifact_path.name}"
    )

    receipt_core: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "executed_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "egress_country": egress_country,
        "c2patool_version": c2pa_version,
        "trust_list_sha256": trust_hash,
        "trust_list_components": trust_list_hashes(),
        "runner_git_commit": _git_commit(),
        "provider_slug": provider_slug,
        "surface": surface,
        "model_id": model_id,
        "modality": modality,
        "prompt_hash": prompt_hash,
        "artifact_filename": artifact_path.name,
        "artifact_sha256": artifact_sha256,
        "http_status": http_status,
        "response_headers": response_headers,
        "layer1_c2pa": {
            "c2pa_present": c2pa_res.c2pa_present,
            "c2pa_state": c2pa_res.c2pa_state,
            "has_ai_assertion": c2pa_res.has_ai_assertion,
            "ai_assertion_detail": c2pa_res.ai_assertion_detail,
            "cert_issuer": c2pa_res.cert_issuer,
            "claim_generator": c2pa_res.claim_generator,
            "validation_errors": c2pa_res.validation_errors,
            "c2pa_raw_json": c2pa_res.raw_json,
        },
        "layer2_transform": {
            "transformed_filename": l2_name,
            "transformed_sha256": l2_sha,
            "transform_spec": l2_spec,
            "layer2_detector": "pending_manual_or_api_check",
            "layer2_detected": None,
        },
        "repro_command": repro,
    }

    bundle_bytes = canonical_json_bytes(receipt_core)
    if no_tsa:
        bundle_sha = compute_sha256_hex(bundle_bytes)
        tsa_provider = "skipped"
        tsr_b64 = ""
    else:
        bundle_sha, tsa_provider, tsr_b64 = create_rfc3161_stamp(bundle_bytes)

    final_receipt = {
        "receipt": receipt_core,
        "proof": {
            "bundle_sha256": bundle_sha,
            "tsa_provider": tsa_provider,
            "rfc3161_tsr_b64": tsr_b64,
        },
    }

    receipt_path = out_dir / "receipt.json"
    receipt_path.write_text(json.dumps(final_receipt, indent=2, ensure_ascii=False), encoding="utf-8")
    return receipt_path, final_receipt, bundle_bytes


def _preflight(args: argparse.Namespace) -> Optional[str]:
    """Everything that can make a receipt worthless is checked BEFORE a paid generation runs.
    Returns the egress IP hash when publishing."""
    require_trust_loaded()
    if not getattr(args, "publish_http", False):
        return None
    if getattr(args, "no_tsa", False):
        raise RuntimeError("--publish-http needs an RFC 3161 timestamp: remove --no-tsa")
    if not os.environ.get("ABOUIT_AUDIT_INGEST_URL", "").strip() or not os.environ.get("ABOUIT_AUDIT_INGEST_TOKEN", "").strip():
        raise RuntimeError("Missing ABOUIT_AUDIT_INGEST_URL or ABOUIT_AUDIT_INGEST_TOKEN")
    ip_hash = detect_egress_ip_hash()
    if ip_hash == "0" * 64:
        raise RuntimeError("Could not read the egress IP (api.ipify.org): refusing to publish a receipt without it")
    return ip_hash


def _maybe_publish(
    args: argparse.Namespace,
    final_receipt: Dict[str, Any],
    bundle_bytes: bytes,
    egress_ip_hash: Optional[str] = None,
) -> None:
    if not getattr(args, "publish_http", False):
        return
    ip_hash = egress_ip_hash or detect_egress_ip_hash()
    publish_http(final_receipt, ip_hash, canonical_bytes=bundle_bytes)


def cmd_inspect(args: argparse.Namespace) -> int:
    target = Path(args.file)
    if not target.exists():
        print(f"File not found: {target}", file=sys.stderr)
        return 2
    try:
        res = inspect_file(target)
    except (TrustNotLoaded, C2PAToolError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(dataclasses.asdict(res), indent=2, ensure_ascii=False))
    return 0


def cmd_init_trust(args: argparse.Namespace) -> int:
    h = init_trust()
    print(json.dumps({"trust_list_sha256": h, "components": trust_list_hashes()}, indent=2))
    return 0


def cmd_check_trust(args: argparse.Namespace) -> int:
    """Prove the trust list is really loaded: a genuine trust-listed signed sample must come back TRUSTED."""
    version, trust_hash = get_c2patool_meta()
    out: Dict[str, Any] = {"c2patool_version": version, "trust_list_sha256": trust_hash,
                           "components": trust_list_hashes(), "sample": args.sample}
    try:
        res = inspect_file(Path(args.sample))
    except (TrustNotLoaded, C2PAToolError) as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
        print(json.dumps(out, indent=2))
        return 1
    out.update({"c2pa_state": res.c2pa_state, "has_ai_assertion": res.has_ai_assertion, "cert_issuer": res.cert_issuer,
                "validation_errors": res.validation_errors})
    ok = res.c2pa_state == "TRUSTED" and trust_hash != "0" * 64 and (res.has_ai_assertion or not args.expect_ai)
    out["ok"] = ok
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if ok else 1


def cmd_run(args: argparse.Namespace) -> int:
    adapter = ADAPTERS[args.provider]
    stamp_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.out) / f"{args.provider}_api_{stamp_ts}"
    out_dir.mkdir(parents=True, exist_ok=True)
    egress = (args.egress or os.environ.get("ABOUIT_AUDIT_EGRESS_COUNTRY", "DE")).upper()[:2]
    ip_hash = _preflight(args)

    art = adapter(out_dir)
    receipt_path, final_receipt, bundle_bytes = _assemble_and_stamp(
        provider_slug=art.provider_slug,
        surface="api",
        model_id=art.model_id,
        modality=art.modality,
        prompt_hash=art.prompt_hash,
        artifact_path=art.artifact_path,
        artifact_sha256=art.artifact_sha256,
        http_status=art.http_status,
        response_headers=art.response_headers,
        out_dir=out_dir,
        egress_country=egress,
        no_tsa=args.no_tsa,
    )
    _maybe_publish(args, final_receipt, bundle_bytes, egress_ip_hash=ip_hash)

    l1 = final_receipt["receipt"]["layer1_c2pa"]
    print(
        json.dumps(
            {
                "receipt_path": str(receipt_path),
                "provider": art.provider_slug,
                "surface": "api",
                "model": art.model_id,
                "c2pa_state": l1["c2pa_state"],
                "has_ai_assertion": l1["has_ai_assertion"],
                "cert_issuer": l1["cert_issuer"],
                "bundle_sha256": final_receipt["proof"]["bundle_sha256"],
                "tsa_provider": final_receipt["proof"]["tsa_provider"],
            },
            indent=2,
        )
    )
    return 0


def cmd_ingest_web(args: argparse.Namespace) -> int:
    src = Path(args.file)
    if not src.exists():
        print(f"File not found: {src}", file=sys.stderr)
        return 2
    stamp_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(args.out) / f"{args.provider}_web_{stamp_ts}"
    out_dir.mkdir(parents=True, exist_ok=True)
    egress = (args.egress or os.environ.get("ABOUIT_AUDIT_EGRESS_COUNTRY", "DE")).upper()[:2]
    ip_hash = _preflight(args)

    dst = out_dir / src.name
    art_sha = write_raw_bytes(dst, src.read_bytes())
    default_prompt = BENCHMARK_AUDIO_PROMPT if args.modality == "audio" else BENCHMARK_VISUAL_PROMPT

    receipt_path, final_receipt, bundle_bytes = _assemble_and_stamp(
        provider_slug=args.provider,
        surface="web_ui",
        model_id=args.model,
        modality=args.modality,
        prompt_hash=sha256_text(default_prompt),
        artifact_path=dst,
        artifact_sha256=art_sha,
        http_status=None,
        response_headers={},
        out_dir=out_dir,
        egress_country=egress,
        no_tsa=args.no_tsa,
    )
    _maybe_publish(args, final_receipt, bundle_bytes, egress_ip_hash=ip_hash)

    l1 = final_receipt["receipt"]["layer1_c2pa"]
    print(
        json.dumps(
            {
                "receipt_path": str(receipt_path),
                "provider": args.provider,
                "surface": "web_ui",
                "c2pa_state": l1["c2pa_state"],
                "has_ai_assertion": l1["has_ai_assertion"],
                "bundle_sha256": final_receipt["proof"]["bundle_sha256"],
                "tsa_provider": final_receipt["proof"]["tsa_provider"],
            },
            indent=2,
        )
    )
    return 0


def cmd_sweep(args: argparse.Namespace) -> int:
    providers = [p.strip() for p in args.providers.split(",") if p.strip()]
    egress = (args.egress or os.environ.get("ABOUIT_AUDIT_EGRESS_COUNTRY", "DE")).upper()[:2]
    if getattr(args, "refresh_trust", False):
        init_trust()
    ip_hash = _preflight(args)
    stamp_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    sweep_dir = Path(args.out) / f"sweep_{stamp_ts}"
    sweep_dir.mkdir(parents=True, exist_ok=True)

    results = []
    for slug in providers:
        if slug not in ADAPTERS:
            results.append({"provider": slug, "status": "unknown_provider"})
            continue
        p_dir = sweep_dir / slug
        p_dir.mkdir(parents=True, exist_ok=True)
        try:
            art = ADAPTERS[slug](p_dir)
            rpath, rec, bbytes = _assemble_and_stamp(
                provider_slug=art.provider_slug,
                surface="api",
                model_id=art.model_id,
                modality=art.modality,
                prompt_hash=art.prompt_hash,
                artifact_path=art.artifact_path,
                artifact_sha256=art.artifact_sha256,
                http_status=art.http_status,
                response_headers=art.response_headers,
                out_dir=p_dir,
                egress_country=egress,
                no_tsa=args.no_tsa,
            )
            _maybe_publish(args, rec, bbytes, egress_ip_hash=ip_hash)
            l1 = rec["receipt"]["layer1_c2pa"]
            results.append(
                {
                    "provider": slug,
                    "status": "ok",
                    "c2pa_state": l1["c2pa_state"],
                    "has_ai_assertion": l1["has_ai_assertion"],
                    "receipt_path": str(rpath),
                }
            )
        except Exception as exc:
            results.append({"provider": slug, "status": "error", "error": str(exc)})

    summary_path = sweep_dir / "sweep_summary.json"
    summary_path.write_text(
        json.dumps({"executed_at_utc": stamp_ts, "egress": egress, "results": results}, indent=2),
        encoding="utf-8",
    )
    print(json.dumps({"sweep_summary": str(summary_path), "results": results}, indent=2))
    return 0


def cmd_verify_receipt(args: argparse.Namespace) -> int:
    p = Path(args.receipt)
    data = json.loads(p.read_text(encoding="utf-8"))
    recomputed = compute_sha256_hex(canonical_json_bytes(data["receipt"]))
    recorded = data["proof"]["bundle_sha256"]
    sha_ok = recomputed == recorded

    out: Dict[str, Any] = {
        "receipt_file": str(p),
        "bundle_sha256_match": sha_ok,
        "bundle_sha256": recomputed,
        "tsa_provider": data["proof"].get("tsa_provider"),
    }
    tsr_ok = True
    tsr_b64 = data["proof"].get("rfc3161_tsr_b64", "")
    if tsr_b64:
        text = inspect_tsr_text(tsr_b64)
        info = parse_tsr_text(text)
        tsr_ok = info["granted"] and info["hash_alg"] == "sha256" and info["imprint"] == recomputed
        out["tsr_granted"] = info["granted"]
        out["tsr_imprint_matches_bundle"] = info["imprint"] == recomputed
        out["tsr_time"] = info["time"]
        out["tsr_reply_preview"] = text.splitlines()[:12]
    else:
        out["tsr"] = "none (receipt was made with --no-tsa)"

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if (sha_ok and tsr_ok) else 1


def cmd_dossier(args: argparse.Namespace) -> int:
    p = Path(args.receipt)
    data = json.loads(p.read_text(encoding="utf-8"))
    md = render_72h_dossier(data)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"Wrote 72-hour dossier to {args.out}")
    else:
        print(md)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Abouit deterministic AI provenance auditor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_it = sub.add_parser("init-trust", help="Fetch the official C2PA trust list beside the runner's c2patool settings")
    p_it.set_defaults(func=cmd_init_trust)

    p_ct = sub.add_parser("check-trust", help="Exit 0 only if a genuine trust-listed signed sample comes back TRUSTED")
    p_ct.add_argument("--sample", required=True)
    p_ct.add_argument("--expect-ai", action="store_true", help="also require an AI assertion in the sample")
    p_ct.set_defaults(func=cmd_check_trust)

    p_ins = sub.add_parser("inspect", help="Inspect a local file offline with c2patool")
    p_ins.add_argument("file")
    p_ins.set_defaults(func=cmd_inspect)

    p_run = sub.add_parser("run", help="Run a single isolated API sweep and stamp an immutable receipt")
    p_run.add_argument("--provider", choices=sorted(ADAPTERS.keys()), required=True)
    p_run.add_argument("--egress", default=None)
    p_run.add_argument("--out", default="./receipts")
    p_run.add_argument("--no-tsa", action="store_true")
    p_run.add_argument("--publish-http", action="store_true")
    p_run.set_defaults(func=cmd_run)

    p_web = sub.add_parser("ingest-web", help="Audit & stamp a manually downloaded consumer Web UI output")
    p_web.add_argument("--provider", required=True)
    p_web.add_argument("--file", required=True)
    p_web.add_argument("--modality", choices=["image", "video", "audio", "doc"], required=True)
    p_web.add_argument("--model", default="web_ui_default")
    p_web.add_argument("--egress", default=None)
    p_web.add_argument("--out", default="./receipts")
    p_web.add_argument("--no-tsa", action="store_true")
    p_web.add_argument("--publish-http", action="store_true")
    p_web.set_defaults(func=cmd_ingest_web)

    p_sw = sub.add_parser("sweep", help="Run fault-isolated batch sweep across multiple providers")
    p_sw.add_argument("--providers", default="openai,google,bfl,elevenlabs,runway")
    p_sw.add_argument("--egress", default=None)
    p_sw.add_argument("--out", default="./receipts")
    p_sw.add_argument("--no-tsa", action="store_true")
    p_sw.add_argument("--publish-http", action="store_true")
    p_sw.add_argument("--refresh-trust", action="store_true", help="re-fetch the official trust list first")
    p_sw.set_defaults(func=cmd_sweep)

    p_ver = sub.add_parser("verify-receipt", help="Verify SHA-256 and RFC 3161 timestamp of a receipt")
    p_ver.add_argument("receipt")
    p_ver.set_defaults(func=cmd_verify_receipt)

    p_dos = sub.add_parser("dossier", help="Render strictly factual 72-hour provider notice & technical annex")
    p_dos.add_argument("receipt")
    p_dos.add_argument("--out", default=None)
    p_dos.set_defaults(func=cmd_dossier)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
