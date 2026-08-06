BEGIN;

ALTER TABLE red_campaigns
    ADD COLUMN IF NOT EXISTS cleanup_status VARCHAR(24),
    ADD COLUMN IF NOT EXISTS mitre_coverage_percent DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS final_report_imported BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE red_operations
    ADD COLUMN IF NOT EXISTS poll_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS cleanup_status VARCHAR(24),
    ADD COLUMN IF NOT EXISTS cleanup_detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS report_imported_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS terminal_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE UNIQUE INDEX IF NOT EXISTS uq_red_operations_provider_external
    ON red_operations (provider, external_id)
    WHERE external_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_red_evidence_campaign_kind_sha
    ON red_evidence (campaign_id, kind, sha256);

CREATE TABLE IF NOT EXISTS red_mitre_coverage (
    campaign_id         VARCHAR(64) NOT NULL
                        REFERENCES red_campaigns(campaign_id) ON DELETE CASCADE,
    technique_id        VARCHAR(32) NOT NULL,
    tenant_id           VARCHAR(64) NOT NULL,
    technique_name      VARCHAR(240) NOT NULL,
    tactics             JSONB NOT NULL DEFAULT '[]'::jsonb,
    planned_abilities   INTEGER NOT NULL DEFAULT 0,
    executed_steps      INTEGER NOT NULL DEFAULT 0,
    successful_steps    INTEGER NOT NULL DEFAULT 0,
    failed_steps        INTEGER NOT NULL DEFAULT 0,
    skipped_abilities   INTEGER NOT NULL DEFAULT 0,
    status              VARCHAR(24) NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (campaign_id, technique_id)
);

CREATE INDEX IF NOT EXISTS ix_red_mitre_tenant_campaign
    ON red_mitre_coverage (tenant_id, campaign_id);

COMMIT;
