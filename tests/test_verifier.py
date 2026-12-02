"""Automated unit & Evidence-Law tests for abouit-ai-audit (zero network / zero paid API calls)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from adapters import ADAPTERS
from adapters.base import require_isolated_key, sanitize_headers
from audit import cmd_ingest_web, cmd_sweep, cmd_verify_receipt
from verifier.c2pa_runner import (
    DEFAULT_TRUST_SETTINGS,
    C2PAAuditResult,
    C2PAToolError,
    TrustNotLoaded,
    parse_c2patool_output,
    require_trust_loaded,
    trust_list_sha256,
)
from verifier.dossier import render_72h_dossier
from verifier.publisher import build_ingest_payload, canonical_json_bytes, hash_egress_ip, publish_http
from verifier.tsa_stamp import compute_sha256_hex, parse_tsr_text

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "c2patool-0.29.0"


def _manifest_json(
    validation_state: str,
    assertions: list,
    validation_status: list | None = None,
    issuer: str = "OpenAI Content Credentials CA",
    claim_generator: str = "c2pa-rs/0.36.0",
) -> str:
    # Shape of c2patool >= 0.27 normal JSON: trust shows up as activeManifest success/failure codes.
    failure = list(validation_status or [])
    success = [{"code": "signingCredential.trusted"}] if validation_state == "Trusted" and not failure else []
    return json.dumps(
        {
            "active_manifest": "urn:uuid:test-1",
            "validation_state": validation_state,
            "validation_status": failure,
            "validation_results": {"activeManifest": {"success": success, "failure": failure, "informational": []}},
            "manifests": {
                "urn:uuid:test-1": {
                    "claim_generator": claim_generator,
                    "signature_info": {"issuer": issuer},
                    "assertions": assertions,
                }
            },
        }
    )


class TestC2PAParser(unittest.TestCase):
    def test_default_trust_settings_file_exists_and_enforces_trust(self):
        self.assertTrue(DEFAULT_TRUST_SETTINGS.exists())
        text = DEFAULT_TRUST_SETTINGS.read_text(encoding="utf-8")
        self.assertIn("verify_trust = true", text)
        self.assertIn("ocsp_fetch = true", text)

    def test_absent_manifest_returns_none(self):
        res = parse_c2patool_output("", "No claim found in file")
        self.assertFalse(res.c2pa_present)
        self.assertEqual(res.c2pa_state, "NONE")
        self.assertFalse(res.has_ai_assertion)
        self.assertEqual(res.validation_errors, ["manifest.absent"])

    def test_trusted_http_iptc_uri(self):
        raw = _manifest_json(
            "Trusted",
            [
                {
                    "label": "c2pa.actions.v2",
                    "data": {
                        "actions": [
                            {
                                "action": "c2pa.created",
                                "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia",
                            }
                        ]
                    },
                }
            ],
        )
        res = parse_c2patool_output(raw)
        self.assertTrue(res.c2pa_present)
        self.assertEqual(res.c2pa_state, "TRUSTED")
        self.assertTrue(res.has_ai_assertion)
        self.assertEqual(res.cert_issuer, "OpenAI Content Credentials CA")
        self.assertEqual(res.claim_generator, "c2pa-rs/0.36.0")

    def test_trusted_https_iptc_uri_no_false_negative(self):
        raw = _manifest_json(
            "Trusted",
            [
                {
                    "label": "c2pa.actions",
                    "data": {
                        "actions": [
                            {
                                "action": "c2pa.created",
                                "digitalSourceType": "https://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia",
                            }
                        ]
                    },
                }
            ],
        )
        res = parse_c2patool_output(raw)
        self.assertEqual(res.c2pa_state, "TRUSTED")
        self.assertTrue(res.has_ai_assertion)
        self.assertEqual(res.ai_assertion_detail["normalized_source"], "trainedalgorithmicmedia")

    def test_c2pa_spec_24_ai_disclosure_assertion(self):
        raw = _manifest_json(
            "Trusted",
            [
                {
                    "label": "c2pa.ai-disclosure",
                    "data": {
                        "modelName": "FLUX.2-Pro",
                        "humanOversightLevel": "prompt_guided",
                    },
                }
            ],
            issuer="Black Forest Labs CA",
        )
        res = parse_c2patool_output(raw)
        self.assertEqual(res.c2pa_state, "TRUSTED")
        self.assertTrue(res.has_ai_assertion)
        self.assertEqual(res.ai_assertion_detail["modelName"], "FLUX.2-Pro")
        self.assertEqual(res.ai_assertion_detail["humanOversightLevel"], "prompt_guided")

    def test_valid_untrusted_never_classified_as_trusted(self):
        raw = _manifest_json(
            "Valid",
            [],
            validation_status=[{"code": "signingCredential.untrusted"}],
            issuer="Self-Signed Lab",
        )
        res = parse_c2patool_output(raw)
        self.assertTrue(res.c2pa_present)
        self.assertEqual(res.c2pa_state, "VALID_UNTRUSTED")
        self.assertFalse(res.has_ai_assertion)
        self.assertIn("signingCredential.untrusted", res.validation_errors)

    def test_revoked_cert_always_invalid(self):
        raw = _manifest_json("Valid", [], validation_status=[{"code": "signingCredential.revoked"}])
        self.assertEqual(parse_c2patool_output(raw).c2pa_state, "INVALID")

    def test_hash_mismatch_always_invalid(self):
        raw = _manifest_json("Invalid", [], validation_status=[{"code": "assertion.dataHash.mismatch"}])
        self.assertEqual(parse_c2patool_output(raw).c2pa_state, "INVALID")


class TestAdaptersAndIsolation(unittest.TestCase):
    def test_all_10_adapters_registered(self):
        expected = {"openai", "google", "bfl", "elevenlabs", "runway", "synthesia", "mistral", "anthropic", "kling", "bytedance"}
        self.assertEqual(set(ADAPTERS.keys()), expected)

    def test_refuses_non_isolated_env_var(self):
        for bad in ("OPENAI_API_KEY", "GOOGLE_API_KEY", "ANTHROPIC_API_KEY"):
            with self.assertRaises(ValueError):
                require_isolated_key(bad)

    def test_all_10_adapters_require_isolated_key_when_unset(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict("os.environ", {}, clear=True):
                for slug, fn in ADAPTERS.items():
                    with self.assertRaises(RuntimeError, msg=f"Adapter {slug} did not enforce isolated key"):
                        fn(Path(tmp))

    def test_sanitizes_sensitive_headers(self):
        clean = sanitize_headers(
            {
                "Authorization": "Bearer secret",
                "x-api-key": "topsecret",
                "xi-api-key": "elevensecret",
                "Cookie": "sid=xyz",
                "Content-Type": "image/png",
                "X-Request-Id": "req_123",
            }
        )
        self.assertEqual(clean, {"Content-Type": "image/png", "X-Request-Id": "req_123"})


class TestWorkflowPublisherAndEvidenceLaw(unittest.TestCase):
    def test_receipt_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "receipt.json"
            core = {"provider_slug": "openai", "c2pa_state": "NONE"}
            sha = compute_sha256_hex(canonical_json_bytes(core))
            doc = {"receipt": core, "proof": {"bundle_sha256": sha, "tsa_provider": "skipped", "rfc3161_tsr_b64": ""}}
            p.write_text(json.dumps(doc), encoding="utf-8")

            class Args:
                receipt = str(p)

            self.assertEqual(cmd_verify_receipt(Args()), 0)
            doc["receipt"]["c2pa_state"] = "TRUSTED"
            p.write_text(json.dumps(doc), encoding="utf-8")
            self.assertEqual(cmd_verify_receipt(Args()), 1)

    def test_ingest_web_and_publisher_and_72h_dossier_evidence_law(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow not installed")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "chatgpt_web_download.png"
            Image.new("RGB", (200, 200), color=(30, 120, 220)).save(src, format="PNG")
            out_dir = tmp_path / "receipts"

            fake_c2pa = C2PAAuditResult(
                c2pa_present=False,
                c2pa_state="NONE",
                has_ai_assertion=False,
                validation_errors=["manifest.absent"],
                raw_json={},
            )

            class Args:
                provider = "openai"
                file = str(src)
                modality = "image"
                model = "chatgpt-web"
                egress = "DE"
                out = str(out_dir)
                no_tsa = True
                publish_http = False
                publish_db = False

            with patch("audit.inspect_file", return_value=fake_c2pa), patch(
                "audit.get_c2patool_meta", return_value=("c2patool 0.27.23", "a" * 64)
            ), patch("audit.require_trust_loaded", return_value="a" * 64):
                rc = cmd_ingest_web(Args())
                self.assertEqual(rc, 0)

            receipt_files = list(out_dir.rglob("receipt.json"))
            self.assertEqual(len(receipt_files), 1)
            rec = json.loads(receipt_files[0].read_text(encoding="utf-8"))
            self.assertEqual(rec["receipt"]["surface"], "web_ui")
            self.assertEqual(rec["receipt"]["layer1_c2pa"]["c2pa_state"], "NONE")

            # Verify publisher payload aligns 1:1 with strict POST /fair/ai/audit/ingest
            payload = build_ingest_payload(rec, hash_egress_ip("203.0.113.10"))
            self.assertEqual(payload["run"]["egress_country"], "DE")
            self.assertEqual(len(payload["run"]["egress_ip_hash"]), 64)
            self.assertEqual(payload["receipt"]["c2pa_state"], "NONE")
            import base64
            decoded_canonical = base64.b64decode(payload["bundle_canonical_b64"])
            self.assertEqual(compute_sha256_hex(decoded_canonical), rec["proof"]["bundle_sha256"])

            # Verify publish_http refuses missing RFC 3161 TSA or all-zero trust list
            with self.assertRaises(RuntimeError):
                publish_http(rec, hash_egress_ip("203.0.113.10"))

            # publish_http also refuses a missing egress IP hash
            rec2 = json.loads(json.dumps(rec))
            rec2["proof"]["rfc3161_tsr_b64"] = "x" * 100
            with self.assertRaises(RuntimeError):
                publish_http(rec2, "0" * 64, ingest_url="https://example.invalid", ingest_token="t")

            # Evidence-Law check on 72h dossier: strictly factual, ZERO legal accusations
            md = render_72h_dossier(rec)
            lower_md = md.lower()
            for forbidden in ("illegal", "broke the law", "violated", "non-compliant", "guilty", "lying"):
                self.assertNotIn(forbidden, lower_md)
            self.assertIn("72-Hour Right of Reply", md)
            self.assertIn(rec["proof"]["bundle_sha256"], md)

    def test_sweep_fault_isolation(self):
        """A missing key on one provider must record an error row without crashing the sweep."""
        with tempfile.TemporaryDirectory() as tmp:
            class Args:
                providers = "openai,unknown_vendor"
                egress = "DE"
                out = tmp
                no_tsa = True
                publish_http = False
                publish_db = False

            with patch.dict("os.environ", {}, clear=True), patch("audit.require_trust_loaded", return_value="a" * 64):
                rc = cmd_sweep(Args())
                self.assertEqual(rc, 0)
            summaries = list(Path(tmp).rglob("sweep_summary.json"))
            self.assertEqual(len(summaries), 1)
            data = json.loads(summaries[0].read_text(encoding="utf-8"))
            self.assertEqual(len(data["results"]), 2)
            self.assertEqual(data["results"][0]["status"], "error")
            self.assertEqual(data["results"][1]["status"], "unknown_provider")



class TestRealC2patoolOutput(unittest.TestCase):
    """Fixtures are verbatim c2patool 0.29.0 output (2026-12-02) for public Wikimedia Commons files;
    see fixtures/c2patool-0.29.0/README.md."""

    def _load(self, name: str):
        return parse_c2patool_output((FIXTURES / name).read_text(encoding="utf-8"))

    def test_trusted_camera_photo(self):
        res = self._load("trusted_camera.json")
        self.assertEqual(res.c2pa_state, "TRUSTED")
        self.assertFalse(res.has_ai_assertion)
        self.assertEqual(res.cert_issuer, "Google LLC")
        self.assertTrue(res.claim_generator.startswith("Google C2PA SDK for Android"))
        self.assertEqual(res.validation_errors, [])
        self.assertIn("digital_source_types", res.ai_assertion_detail)

    def test_trusted_ai_image_with_assertion(self):
        res = self._load("trusted_ai.json")
        self.assertEqual(res.c2pa_state, "TRUSTED")
        self.assertTrue(res.has_ai_assertion)
        self.assertEqual(res.cert_issuer, "Google LLC")
        self.assertEqual(res.ai_assertion_detail["normalized_source"], "trainedalgorithmicmedia")
        self.assertEqual(res.ai_assertion_detail["assertion_type"], "c2pa.actions.v2")

    def test_expired_short_lived_cert_is_trusted_through_trusted_timestamp(self):
        res = self._load("trusted_expired_cert_trusted_tsa.json")
        self.assertEqual(res.c2pa_state, "TRUSTED")
        self.assertTrue(res.has_ai_assertion)
        self.assertEqual(res.ai_assertion_detail["normalized_source"], "compositewithtrainedalgorithmicmedia")

    def test_same_photo_without_tsa_list_reads_invalid(self):
        res = self._load("invalid_expired_cert_no_tsa_list.json")
        self.assertEqual(res.c2pa_state, "INVALID")
        self.assertIn("signingCredential.expired", res.validation_errors)

    def test_c2patool_stderr_fixtures(self):
        none = parse_c2patool_output("", (FIXTURES / "none_stderr.txt").read_text(encoding="utf-8"))
        self.assertEqual(none.c2pa_state, "NONE")
        with self.assertRaises(C2PAToolError):
            parse_c2patool_output("", (FIXTURES / "unsupported_stderr.txt").read_text(encoding="utf-8"))

    def test_same_photo_without_trust_list_is_valid_untrusted(self):
        res = self._load("untrusted_no_signer_list.json")
        self.assertEqual(res.c2pa_state, "VALID_UNTRUSTED")
        self.assertEqual(res.cert_issuer, "Google LLC")
        self.assertIn("signingCredential.untrusted", res.validation_errors)

    def test_tampered_photo_is_invalid_with_code(self):
        res = self._load("invalid_datahash.json")
        self.assertEqual(res.c2pa_state, "INVALID")
        self.assertIn("assertion.dataHash.mismatch", res.validation_errors)

    def test_valid_state_never_trusted_even_without_codes(self):
        data = json.loads((FIXTURES / "trusted_camera.json").read_text(encoding="utf-8"))
        data["validation_state"] = "Valid"
        self.assertEqual(parse_c2patool_output(json.dumps(data)).c2pa_state, "VALID_UNTRUSTED")

    def test_trusted_state_without_trusted_signing_code_is_not_trusted(self):
        data = json.loads((FIXTURES / "trusted_camera.json").read_text(encoding="utf-8"))
        data["validation_results"]["activeManifest"]["success"] = [
            e for e in data["validation_results"]["activeManifest"]["success"] if e["code"] != "signingCredential.trusted"
        ]
        self.assertEqual(parse_c2patool_output(json.dumps(data)).c2pa_state, "VALID_UNTRUSTED")

    def test_c2patool_errors_are_never_recorded_as_none(self):
        for err in ("Error: Unsupported file type", "Error: No such file or directory (os error 2)", ""):
            with self.assertRaises(C2PAToolError):
                parse_c2patool_output("", err)

    def test_detailed_dump_is_refused(self):
        with self.assertRaises(C2PAToolError):
            parse_c2patool_output(json.dumps({"active_manifest": "x", "manifests": {"x": {"assertion_store": {}}}}))

    def test_algorithmic_media_is_recorded_but_not_an_ai_assertion(self):
        raw = _manifest_json(
            "Trusted",
            [{"label": "c2pa.actions", "data": {"actions": [{"action": "c2pa.created",
              "digitalSourceType": "http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicMedia"}]}}],
        )
        res = parse_c2patool_output(raw)
        self.assertFalse(res.has_ai_assertion)
        self.assertEqual(res.ai_assertion_detail["digital_source_types"],
                         ["http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicMedia"])


class TestTrustListLocation(unittest.TestCase):
    def test_trust_hash_is_exactly_the_pem_beside_the_settings_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = Path(tmp) / "c2pa_trust_settings.toml"
            settings.write_text(DEFAULT_TRUST_SETTINGS.read_text(encoding="utf-8"), encoding="utf-8")
            self.assertEqual(trust_list_sha256(settings), "0" * 64)
            with self.assertRaises(TrustNotLoaded):
                require_trust_loaded(settings)
            pem = b"-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
            tsa = b"-----BEGIN CERTIFICATE-----\nTSA\n-----END CERTIFICATE-----\n"
            (Path(tmp) / "c2pa-trust-list.pem").write_bytes(pem)
            self.assertEqual(trust_list_sha256(settings), "0" * 64)  # the TSA list is required too
            (Path(tmp) / "c2pa-tsa-trust-list.pem").write_bytes(tsa)
            import hashlib
            self.assertEqual(trust_list_sha256(settings), hashlib.sha256(pem + tsa).hexdigest())
            self.assertEqual(require_trust_loaded(settings), hashlib.sha256(pem + tsa).hexdigest())
            eff = (Path(tmp) / "c2pa_effective.toml").read_text(encoding="utf-8")
            self.assertIn('trust_kind = "tsa"', eff)
            self.assertIn("TSA", eff)
            self.assertIn("verify_trust = true", eff)
            import tomllib
            parsed = tomllib.loads(eff)
            self.assertEqual(parsed["trust"]["anchors"][0]["trust_anchors"], tsa.decode())

    def test_trust_list_elsewhere_does_not_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = Path(tmp) / "cfg" / "c2pa_trust_settings.toml"
            settings.parent.mkdir()
            settings.write_text("[verify]\nverify_trust = true\n", encoding="utf-8")
            (Path(tmp) / "c2pa-trust-list.pem").write_text("-----BEGIN CERTIFICATE-----\n", encoding="utf-8")
            self.assertEqual(trust_list_sha256(settings), "0" * 64)

    def test_run_refuses_before_any_paid_call_without_trust(self):
        import audit

        called = []

        class Args:
            provider = "openai"
            egress = "DE"
            out = ""
            no_tsa = True
            publish_http = False

        with tempfile.TemporaryDirectory() as tmp:
            Args.out = tmp
            with patch.dict(audit.ADAPTERS, {"openai": lambda d: called.append(d)}), patch(
                "audit.require_trust_loaded", side_effect=TrustNotLoaded("no list")
            ):
                with self.assertRaises(TrustNotLoaded):
                    audit.cmd_run(Args())
        self.assertEqual(called, [])

    def test_publish_refuses_before_any_paid_call_without_tsa(self):
        import audit

        called = []

        class Args:
            provider = "openai"
            egress = "DE"
            out = ""
            no_tsa = True
            publish_http = True

        with tempfile.TemporaryDirectory() as tmp:
            Args.out = tmp
            with patch.dict(audit.ADAPTERS, {"openai": lambda d: called.append(d)}), patch(
                "audit.require_trust_loaded", return_value="a" * 64
            ):
                with self.assertRaises(RuntimeError):
                    audit.cmd_run(Args())
        self.assertEqual(called, [])


class TestTsrParser(unittest.TestCase):
    def test_reads_openssl_reply_text(self):
        text = """Status info:
Status: Granted.
Status description: unspecified
Failure info: unspecified

TST info:
Version: 1
Policy OID: 2.16.840.1.114412.7.1
Hash Algorithm: sha256
Message data:
    0000 - 9f 86 d0 81 88 4c 7d 65-9a 2f ea a0 c5 5a d0 15   .....L}e./...Z..
    0010 - a3 bf 4f 1b 2b 0b 82 2c-d1 5d 6c 15 b0 f0 0a 08   ..O.+..,.]l.....
Serial number: 0x01
Time stamp: Dec  2 17:00:00 2026 GMT
"""
        info = parse_tsr_text(text)
        self.assertTrue(info["granted"])
        self.assertEqual(info["hash_alg"], "sha256")
        self.assertEqual(info["imprint"], "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
        self.assertEqual(info["time"], "Dec  2 17:00:00 2026 GMT")


if __name__ == "__main__":
    unittest.main()
