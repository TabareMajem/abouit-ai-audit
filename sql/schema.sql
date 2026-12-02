-- Abouit AI Provenance Audit — Append-Only Immutable Ledger Schema
-- Strict Evidence Law: stores ONLY deterministic binary observations & cryptographic proofs,
-- never legal verdicts or LLM-judged compliance scores.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS ai_audit_runs (
    run_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    executed_at_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    egress_country      CHAR(2) NOT NULL,            -- e.g. 'DE' (Frankfurt EU egress)
    egress_ip_hash      CHAR(64) NOT NULL,           -- SHA-256 of egress IP (no raw PII)
    c2patool_version    TEXT NOT NULL,
    trust_list_sha256   CHAR(64) NOT NULL,           -- Hash of cached official C2PA trust list
    runner_git_commit   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ai_provenance_receipts (
    receipt_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id              UUID NOT NULL REFERENCES ai_audit_runs(run_id),
    provider_slug       TEXT NOT NULL,               -- 'openai', 'google', 'bfl', 'elevenlabs', 'runway'
    surface             TEXT NOT NULL CHECK (surface IN ('api', 'web_ui')),
    model_id            TEXT NOT NULL,
    modality            TEXT NOT NULL CHECK (modality IN ('image', 'video', 'audio', 'doc')),
    prompt_hash         CHAR(64) NOT NULL,
    artifact_sha256     CHAR(64) NOT NULL,
    artifact_storage_key TEXT NOT NULL,              -- Path / S3 key to untouched raw binary
    -- Layer 1: Deterministic C2PA Observations
    c2pa_present        BOOLEAN NOT NULL,
    c2pa_state          TEXT NOT NULL CHECK (c2pa_state IN ('NONE', 'INVALID', 'VALID_UNTRUSTED', 'TRUSTED')),
    has_ai_assertion    BOOLEAN NOT NULL,            -- trainedAlgorithmicMedia or c2pa.ai-disclosure
    ai_assertion_detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    cert_issuer         TEXT,
    validation_errors   JSONB NOT NULL DEFAULT '[]'::jsonb,
    c2pa_raw_json       JSONB NOT NULL,
    -- Layer 2: Post-Transform Watermark Survival Check
    transformed_sha256  CHAR(64),
    transform_spec      TEXT,                        -- e.g. 'strip_meta+resize_90pct+jpeg_q85'
    layer2_detector     TEXT,                        -- 'synthid_detector', 'none_published', etc.
    layer2_detected     BOOLEAN,                     -- NULL if no public detector exists
    -- Anti-Gaslighting Cryptographic Anchor (RFC 3161 TSA)
    bundle_sha256       CHAR(64) NOT NULL,
    tsa_provider        TEXT NOT NULL,               -- 'digicert' | 'freetsa'
    rfc3161_tsr_b64     TEXT NOT NULL,               -- Base64 RFC 3161 TimeStampResp (.tsr)
    repro_command       TEXT NOT NULL,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ai_receipts_provider_created
    ON ai_provenance_receipts (provider_slug, surface, created_at_utc DESC);

CREATE OR REPLACE FUNCTION block_ai_receipt_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'ai_provenance_receipts is strictly append-only; historical receipts cannot be mutated or deleted';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_immutable_ai_receipts ON ai_provenance_receipts;
CREATE TRIGGER trg_immutable_ai_receipts
BEFORE UPDATE OR DELETE ON ai_provenance_receipts
FOR EACH ROW EXECUTE FUNCTION block_ai_receipt_mutation();
