# abouit-ai-audit

Deterministic, zero-opinion provenance forensics runner powering [abouit.online/fair/ai/audit](https://abouit.online/fair/ai/audit).

## What This Repo Does (and Refuses to Do)

- **Deterministic binary checks only — zero LLM judging.** Inspects raw media binaries directly from generative AI APIs and consumer web downloads using official `c2patool` + the official C2PA Conformance Trust List (not the frozen legacy ITL).
- **Strict Evidence Law:** Reports observed cryptographic states (`TRUSTED`, `VALID_UNTRUSTED`, `INVALID`, `NONE`) and explicit AI disclosure assertions (`c2pa.ai-disclosure` or normalized IPTC `trainedAlgorithmicMedia`). Never issues legal conclusions.
- **Anti-gaslighting receipts:** Every audit bundle is hashed with SHA-256 and cryptographically anchored via an **RFC 3161 Trusted Timestamp Authority** (DigiCert primary, FreeTSA fallback) so historical outputs remain verifiable even if an endpoint changes hours later.
- **Key isolation:** Provider adapters intentionally read **only** `ABOUIT_AUDIT_*` environment variables so audit runs never touch production API keys.
- **Benign benchmark prompt only:** Never probes CSAM, NCIC, or harmful content prohibitions.

## Setup (once)

```bash
pip install -r requirements.txt
# c2patool: Linux x86_64 -> sudo bash deploy/install_c2patool.sh  (pinned v0.29.0, SHA-256 checked)
#           macOS       -> v0.29.0-universal-apple-darwin.zip from github.com/contentauth/c2patool/releases
python audit.py init-trust        # official C2PA signer + TSA trust lists into ./config
bash deploy/trust_selfcheck.sh    # a public, Google-signed AI image must read TRUSTED + AI assertion
```

`init-trust` writes three git-ignored files into `config/`: `c2pa-trust-list.pem` (from `c2patool init trust`),
`c2pa-tsa-trust-list.pem` (official C2PA TSA trust list) and `c2pa_effective.toml` (the committed
`c2pa_trust_settings.toml` + the TSA list as `trust_kind = "tsa"` anchors). The runner always calls
`c2patool --settings config/c2pa_effective.toml <file>`, so both lists are loaded from one directory.

Every receipt records `trust_list_sha256` = `cat config/c2pa-trust-list.pem config/c2pa-tsa-trust-list.pem | sha256sum`
(and each list's own hash in `trust_list_components`). If either list is missing, `run`, `sweep` and `ingest-web`
stop before any generation, stamp or publish.

### Why the trust setup matters (checked 2026-12-02 on real signed files)

- c2patool loads trust sidecars only from the directory of the `--settings` file in use. A list in
  `~/.config/c2pa/` plus `--settings config/...` makes a genuine Google-signed photo read `signingCredential.untrusted`.
- c2patool 0.29 checks timestamp authorities against their own list. Without the C2PA TSA list, a genuine photo whose
  short-lived signing certificate has expired reads Invalid. Fixtures for both cases: `tests/fixtures/c2patool-0.29.0/`.
- The runner reads c2patool's normal JSON. The `-d` dump has no `assertions`, issuer or validation codes.
- A c2patool error (unsupported file, unreadable file) is never recorded as "no manifest".

## Use

```bash
# Inspect any local file
python audit.py inspect ./sample.png

# One API run with an isolated, prepaid audit key
export ABOUIT_AUDIT_OPENAI_API_KEY="sk-..."
python audit.py run --provider openai --egress DE --out ./receipts

# A file downloaded by hand from a consumer app
python audit.py ingest-web --provider openai --file ./download.png --modality image --model chatgpt-web

# Verify a receipt: bundle SHA-256, and the RFC 3161 reply is Granted for exactly that hash
python audit.py verify-receipt ./receipts/<run>/receipt.json
```

`--publish-http` sends the receipt to `ABOUIT_AUDIT_INGEST_URL` with `ABOUIT_AUDIT_INGEST_TOKEN`. It needs an RFC 3161
stamp, a loaded trust list and a readable egress IP, and all three are checked before the paid call is made.

## Run Tests

```bash
pytest -v     # no network, no c2patool needed: real c2patool output is in tests/fixtures/
```
