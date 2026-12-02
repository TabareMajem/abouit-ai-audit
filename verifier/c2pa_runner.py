"""Deterministic C2PA provenance forensics wrapper around the official c2patool (c2pa-rs).

Behaviour verified on 2026-12-02 against c2patool 0.27.23 (contentauth/c2pa-rs) and real signed files:

1. TRUST LIST LOCATION. `c2patool init trust` writes `c2pa-trust-list.pem` beside the settings file it is given
   (default `~/.config/c2pa/c2pa.toml`), and c2patool loads that sidecar only from the directory of the settings
   file in use. Passing `--settings config/c2pa_trust_settings.toml` while the list sits in `~/.config/c2pa/` makes a
   genuine Google-signed photo come back `signingCredential.untrusted`. So the runner keeps everything in ONE
   directory (config/) and hashes exactly the lists it loads. Bootstrap with `python audit.py init-trust`.
2. TIMESTAMP TRUST. `init trust` fetches only the C2PA signer trust list. c2patool 0.29 (C2PA 2.4 validation)
   checks timestamp authorities against a separate list, so without the official C2PA TSA trust list a genuine
   Pixel photo whose short-lived signing certificate has since expired comes back Invalid
   (`signingCredential.expired` + `timeStamp.untrusted`). init-trust therefore also fetches the official
   C2PA-TSA-TRUST-LIST.pem and writes `config/c2pa_effective.toml` = the committed settings + that list as
   `[[trust.anchors]] trust_kind = "tsa"`. With it, 0.27.23 and 0.29.0 agree on every sample we tried.
3. OUTPUT FORMAT. The runner reads c2patool's normal JSON (no `-d`). The `-d` dump has no `assertions` list, no
   `signature_info.issuer` and no `validation_results`, so AI assertions, issuer and status codes would be lost.
4. STATE. `validation_state == "Valid"` is never TRUSTED. TRUSTED needs `validation_state == "Trusted"` AND a
   `signingCredential.trusted` success code for the active manifest AND no untrusted / fatal failure code.
5. FAIL CLOSED. Only c2patool's own "No claim found" / "No JUMBF data found" means NONE. Any other c2patool error
   (unsupported file type, unreadable file, crash) raises C2PAToolError: no receipt is written for a check that
   never ran.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# IPTC digitalSourceType values that declare trained-model (AI) generation. `algorithmicMedia` ("created purely
# by an algorithm not based on any sampled training data") is deliberately NOT counted as an AI assertion; every
# source type seen is still recorded in ai_assertion_detail["digital_source_types"].
AI_SOURCE_SUFFIXES = (
    "trainedalgorithmicmedia",
    "compositewithtrainedalgorithmicmedia",
)

FATAL_STATUS_PREFIXES = (
    "assertion.hasheduri.mismatch",
    "assertion.datahash.mismatch",
    "assertion.bmffhash.mismatch",
    "assertion.boxeshash.mismatch",
    "assertion.collectionhash.mismatch",
    "claimsignature.mismatch",
    "signingcredential.revoked",
    "signingcredential.ocsp.revoked",
    "signingcredential.invalid",
    "manifest.inaccessible",
    "timestamp.mismatch",
)

UNTRUSTED_CODES = {
    "signingcredential.untrusted",
    "signingcredential.expired",
    "timestamp.untrusted",
}

NO_MANIFEST_MESSAGES = ("no claim found", "no jumbf data found")

TRUST_LIST_NAME = "c2pa-trust-list.pem"            # written by `c2patool init trust`
TSA_LIST_NAME = "c2pa-tsa-trust-list.pem"           # official C2PA TSA trust list
EFFECTIVE_SETTINGS_NAME = "c2pa_effective.toml"     # generated: settings + TSA anchors; c2patool runs with this
TSA_TRUST_LIST_URL = (
    "https://raw.githubusercontent.com/c2pa-org/conformance-public/refs/heads/main/trust-list/C2PA-TSA-TRUST-LIST.pem"
)
SETTINGS_ENV = "ABOUIT_AUDIT_C2PA_SETTINGS"
DEFAULT_TRUST_SETTINGS = Path(__file__).resolve().parent.parent / "config" / "c2pa_trust_settings.toml"
ZERO_HASH = "0" * 64


class C2PAToolError(RuntimeError):
    """c2patool did not produce a usable observation (the check did not run)."""


class TrustNotLoaded(RuntimeError):
    """The official C2PA trust list is not beside the settings file in use."""


@dataclass
class C2PAAuditResult:
    c2pa_present: bool
    c2pa_state: str  # NONE | INVALID | VALID_UNTRUSTED | TRUSTED
    has_ai_assertion: bool
    ai_assertion_detail: Dict[str, Any] = field(default_factory=dict)
    cert_issuer: Optional[str] = None
    claim_generator: Optional[str] = None
    validation_errors: List[str] = field(default_factory=list)
    raw_json: Dict[str, Any] = field(default_factory=dict)


def _normalize_source_type(uri: str) -> str:
    """Extract normalized lowercase token after last '/' or '#'."""
    s = (uri or "").strip().lower().rstrip("/")
    for sep in ("#", "/"):
        if sep in s:
            s = s.rsplit(sep, 1)[-1]
    return s


def check_ai_assertions(manifest: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
    """Inspect active-manifest assertions (c2patool normal JSON) for an explicit AI generation disclosure."""
    detail: Dict[str, Any] = {}
    seen: List[str] = []
    found = False
    assertions = manifest.get("assertions", []) if isinstance(manifest, dict) else []
    for assertion in assertions if isinstance(assertions, list) else []:
        if not isinstance(assertion, dict):
            continue
        label = str(assertion.get("label", ""))
        payload = assertion.get("data", {})
        if not isinstance(payload, dict):
            continue

        # C2PA 2.x explicit AI disclosure assertion
        if label.startswith("c2pa.ai-disclosure") and not found:
            found = True
            detail["assertion_type"] = label
            for key in ("modelName", "modelIdentifier", "humanOversightLevel", "generator"):
                if key in payload:
                    detail[key] = payload[key]

        # c2pa.actions / c2pa.actions.v2 with an IPTC digitalSourceType
        if label.startswith("c2pa.actions"):
            actions = payload.get("actions", [])
            if not isinstance(actions, list):
                continue
            for action in actions:
                if not isinstance(action, dict):
                    continue
                src = str(action.get("digitalSourceType", ""))
                if not src:
                    continue
                seen.append(src)
                norm = _normalize_source_type(src)
                if norm in AI_SOURCE_SUFFIXES and not found:
                    found = True
                    detail["assertion_type"] = label
                    detail["digitalSourceType"] = src
                    detail["normalized_source"] = norm
                    if "action" in action:
                        detail["action"] = action["action"]
                    if "softwareAgent" in action:
                        detail["softwareAgent"] = action["softwareAgent"]

    if seen:
        detail["digital_source_types"] = sorted(set(seen))
    return found, detail


def _codes(entries: Any) -> List[str]:
    if not isinstance(entries, list):
        return []
    return [str(e.get("code", "unknown")) for e in entries if isinstance(e, dict)]


def _dedupe(items: List[str]) -> List[str]:
    out: List[str] = []
    for i in items:
        if i not in out:
            out.append(i)
    return out


def parse_c2patool_output(stdout: str, stderr: str = "") -> C2PAAuditResult:
    """Pure parser for `c2patool <file>` normal JSON output (no `-d`). Raises C2PAToolError if the check did not run."""
    out = (stdout or "").strip()
    err = (stderr or "").strip()

    if not out:
        if any(m in err.lower() for m in NO_MANIFEST_MESSAGES):
            return C2PAAuditResult(
                c2pa_present=False,
                c2pa_state="NONE",
                has_ai_assertion=False,
                ai_assertion_detail={},
                cert_issuer=None,
                validation_errors=["manifest.absent"],
                raw_json={"stderr": err},
            )
        raise C2PAToolError(f"c2patool produced no report: {err or 'empty output'}")

    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise C2PAToolError(f"c2patool output is not JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise C2PAToolError("c2patool output is not a JSON object")
    if "validation_state" not in data:
        # e.g. the detailed (-d) dump, which has no validation_state / assertions / signature_info
        raise C2PAToolError("c2patool output has no validation_state (run without -d, c2patool >= 0.27)")

    active_id = data.get("active_manifest")
    manifests = data.get("manifests", {})
    active = manifests.get(active_id, {}) if (active_id and isinstance(manifests, dict)) else {}
    if not isinstance(active, dict):
        active = {}

    results = data.get("validation_results")
    am = results.get("activeManifest") if isinstance(results, dict) else None
    am = am if isinstance(am, dict) else {}
    success = _codes(am.get("success"))
    failure = _codes(am.get("failure"))
    # Top-level validation_status repeats the failures (all manifests); keep both, in order, once.
    error_codes = _dedupe(failure + _codes(data.get("validation_status")))
    lower_fail = [c.lower() for c in error_codes]
    lower_ok = {c.lower() for c in success}

    raw_state = str(data.get("validation_state") or "Invalid").strip().lower()
    has_fatal = any(c.startswith(FATAL_STATUS_PREFIXES) for c in lower_fail)
    has_untrusted = any(c in UNTRUSTED_CODES for c in lower_fail)

    if has_fatal or raw_state == "invalid":
        normalized_state = "INVALID"
    elif raw_state == "trusted" and "signingcredential.trusted" in lower_ok and not has_untrusted:
        normalized_state = "TRUSTED"
    elif raw_state in ("valid", "trusted"):
        # c2pa-rs reports Valid when the manifest is intact but the signer does not chain to the trust list
        normalized_state = "VALID_UNTRUSTED"
    else:
        normalized_state = "INVALID"

    has_ai, ai_detail = check_ai_assertions(active)
    sig_info = active.get("signature_info", {})
    issuer = sig_info.get("issuer") if isinstance(sig_info, dict) else None
    claim_gen = active.get("claim_generator")
    if not claim_gen:
        gen_info = active.get("claim_generator_info")
        if isinstance(gen_info, list) and gen_info and isinstance(gen_info[0], dict):
            name, ver = gen_info[0].get("name"), gen_info[0].get("version")
            claim_gen = f"{name}/{ver}" if name and ver else name

    return C2PAAuditResult(
        c2pa_present=True,
        c2pa_state=normalized_state,
        has_ai_assertion=has_ai,
        ai_assertion_detail=ai_detail,
        cert_issuer=issuer,
        claim_generator=claim_gen,
        validation_errors=error_codes,
        raw_json=data,
    )


def trust_settings_path(trust_settings: Optional[Path] = None) -> Path:
    """The committed base settings file; its directory holds the trust lists and the generated effective settings."""
    if trust_settings is not None:
        return Path(trust_settings).resolve()
    env = os.environ.get(SETTINGS_ENV, "").strip()
    return Path(env).resolve() if env else DEFAULT_TRUST_SETTINGS


def trust_list_path(trust_settings: Optional[Path] = None) -> Path:
    return trust_settings_path(trust_settings).parent / TRUST_LIST_NAME


def tsa_list_path(trust_settings: Optional[Path] = None) -> Path:
    return trust_settings_path(trust_settings).parent / TSA_LIST_NAME


def effective_settings_path(trust_settings: Optional[Path] = None) -> Path:
    return trust_settings_path(trust_settings).parent / EFFECTIVE_SETTINGS_NAME


def _pem_bytes(path: Path) -> Optional[bytes]:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return data if b"-----BEGIN CERTIFICATE-----" in data else None


def trust_list_hashes(trust_settings: Optional[Path] = None) -> Dict[str, str]:
    """Per-list SHA-256 (zeros if missing). Reproducible: `sha256sum config/c2pa-*.pem`."""
    out = {}
    for key, path in (("signer", trust_list_path(trust_settings)), ("tsa", tsa_list_path(trust_settings))):
        data = _pem_bytes(path)
        out[key] = hashlib.sha256(data).hexdigest() if data else ZERO_HASH
    return out


def trust_list_sha256(trust_settings: Optional[Path] = None) -> str:
    """SHA-256 of exactly the trust anchors c2patool loads: the signer list followed by the TSA list.
    Reproducible: `cat config/c2pa-trust-list.pem config/c2pa-tsa-trust-list.pem | sha256sum`.
    All zeros if either list is missing or holds no certificate."""
    signer = _pem_bytes(trust_list_path(trust_settings))
    tsa = _pem_bytes(tsa_list_path(trust_settings))
    if not signer or not tsa:
        return ZERO_HASH
    return hashlib.sha256(signer + tsa).hexdigest()


def _toml_multiline(text: str) -> str:
    if '"""' in text or "\\" in text:
        raise TrustNotLoaded("TSA trust list contains characters that cannot be embedded in TOML")
    return '"""\n' + text + ('' if text.endswith("\n") else "\n") + '"""'


def write_effective_settings(trust_settings: Optional[Path] = None) -> Path:
    """Write config/c2pa_effective.toml = committed settings + the official TSA list as `trust_kind = "tsa"` anchors.
    It sits beside c2pa-trust-list.pem, so c2patool also loads the signer list as a sidecar."""
    base = trust_settings_path(trust_settings)
    tsa = _pem_bytes(tsa_list_path(base))
    if not tsa:
        raise TrustNotLoaded(f"No C2PA TSA trust list at {tsa_list_path(base)}. Run: python audit.py init-trust")
    content = (
        "# GENERATED by abouit-ai-audit from " + base.name + " + " + TSA_LIST_NAME + ". Do not edit.\n"
        + base.read_text(encoding="utf-8").rstrip("\n")
        + "\n\n[[trust.anchors]]\ntrust_kind = \"tsa\"\ntrust_uri = \"" + TSA_TRUST_LIST_URL + "\"\n"
        + "trust_anchors = " + _toml_multiline(tsa.decode("ascii")) + "\n"
    )
    eff = effective_settings_path(base)
    if not eff.exists() or eff.read_text(encoding="utf-8") != content:
        eff.write_text(content, encoding="utf-8")
    return eff


def require_trust_loaded(trust_settings: Optional[Path] = None) -> str:
    """Fail closed before anything is generated, stamped or published. Returns the combined trust hash."""
    base = trust_settings_path(trust_settings)
    if not base.is_file():
        raise TrustNotLoaded(f"c2patool settings file not found: {base}")
    h = trust_list_sha256(base)
    if h == ZERO_HASH:
        raise TrustNotLoaded(
            f"C2PA trust lists missing beside {base} (need {TRUST_LIST_NAME} and {TSA_LIST_NAME}). "
            "Run: python audit.py init-trust"
        )
    write_effective_settings(base)
    return h


def init_trust(trust_settings: Optional[Path] = None, timeout_sec: int = 30) -> str:
    """Fetch the official C2PA signer + TSA trust lists into the settings directory; return the combined hash."""
    import urllib.request

    base = trust_settings_path(trust_settings)
    subprocess.run(["c2patool", "--settings", str(base), "init", "trust"], check=True, capture_output=True, text=True)
    req = urllib.request.Request(TSA_TRUST_LIST_URL, headers={"User-Agent": "abouit-ai-audit"})
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # noqa: S310 (fixed https URL)
        data = resp.read()
    if b"-----BEGIN CERTIFICATE-----" not in data:
        raise TrustNotLoaded("Downloaded C2PA TSA trust list holds no certificate")
    tmp = tsa_list_path(base).with_suffix(".pem.tmp")
    tmp.write_bytes(data)
    tmp.replace(tsa_list_path(base))
    return require_trust_loaded(base)


def inspect_file(artifact_path: Path, trust_settings: Optional[Path] = None) -> C2PAAuditResult:
    """Run c2patool on an untouched local file with the effective settings (signer + TSA trust lists loaded)."""
    base = trust_settings_path(trust_settings)
    require_trust_loaded(base)
    cmd = ["c2patool", "--settings", str(effective_settings_path(base)), str(artifact_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0 and (proc.stdout or "").strip():
        raise C2PAToolError(f"c2patool exited {proc.returncode}: {(proc.stderr or '').strip()}")
    return parse_c2patool_output(proc.stdout, proc.stderr)


def get_c2patool_meta(trust_settings: Optional[Path] = None) -> Tuple[str, str]:
    """Return (c2patool_version, trust_list_sha256) for audit-run provenance."""
    try:
        ver_proc = subprocess.run(["c2patool", "--version"], capture_output=True, text=True, check=True)
        version = ver_proc.stdout.strip()
    except Exception:
        version = "unavailable"
    return version, trust_list_sha256(trust_settings)
