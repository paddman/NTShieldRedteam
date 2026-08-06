BEGIN;

CREATE TABLE IF NOT EXISTS red_campaigns (
    campaign_id        VARCHAR(64) PRIMARY KEY,
    tenant_id          VARCHAR(64) NOT NULL,
    scenario_id        VARCHAR(80) NOT NULL,
    target_ip          VARCHAR(64) NOT NULL,
    requested_by       VARCHAR(120) NOT NULL,
    status             VARCHAR(24) NOT NULL DEFAULT 'created',
    policy_allowed     BOOLEAN,
    policy_reason      TEXT,
    judge_score        INTEGER CHECK (judge_score BETWEEN 0 AND 100),
    operator_summary   TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at       TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_red_campaigns_tenant_created
    ON red_campaigns (tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS red_operations (
    id                 BIGSERIAL PRIMARY KEY,
    campaign_id        VARCHAR(64) NOT NULL REFERENCES red_campaigns(campaign_id) ON DELETE CASCADE,
    tenant_id          VARCHAR(64) NOT NULL,
    provider           VARCHAR(32) NOT NULL,
    external_id        VARCHAR(128),
    status             VARCHAR(32) NOT NULL,
    request_payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_payload   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_red_operations_campaign_provider
    ON red_operations (campaign_id, provider);

CREATE TABLE IF NOT EXISTS red_evidence (
    evidence_id        VARCHAR(64) PRIMARY KEY,
    campaign_id        VARCHAR(64) NOT NULL REFERENCES red_campaigns(campaign_id) ON DELETE CASCADE,
    tenant_id          VARCHAR(64) NOT NULL,
    kind               VARCHAR(80) NOT NULL,
    sha256             CHAR(64) NOT NULL,
    payload            JSONB NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_red_evidence_campaign_kind
    ON red_evidence (campaign_id, kind);

CREATE TABLE IF NOT EXISTS red_telemetry (
    event_id           VARCHAR(64) PRIMARY KEY,
    campaign_id        VARCHAR(64) NOT NULL REFERENCES red_campaigns(campaign_id) ON DELETE CASCADE,
    tenant_id          VARCHAR(64) NOT NULL,
    source             VARCHAR(80) NOT NULL,
    event_type         VARCHAR(120) NOT NULL,
    severity           VARCHAR(16) NOT NULL,
    target_ip          VARCHAR(64),
    correlation_id     VARCHAR(128),
    observed_at        TIMESTAMPTZ NOT NULL,
    delivery_status    VARCHAR(32),
    payload            JSONB NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_red_telemetry_campaign_observed
    ON red_telemetry (campaign_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS red_audit_events (
    id                 BIGSERIAL PRIMARY KEY,
    campaign_id        VARCHAR(64) REFERENCES red_campaigns(campaign_id) ON DELETE SET NULL,
    tenant_id          VARCHAR(64) NOT NULL,
    actor              VARCHAR(120) NOT NULL,
    action             VARCHAR(120) NOT NULL,
    outcome            VARCHAR(32) NOT NULL,
    detail             JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_red_audit_tenant_created
    ON red_audit_events (tenant_id, created_at DESC);

CREATE OR REPLACE FUNCTION ntshield_forbid_immutable_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION '% is append-only; UPDATE and DELETE are forbidden', TG_TABLE_NAME;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS red_evidence_immutable ON red_evidence;
CREATE TRIGGER red_evidence_immutable
BEFORE UPDATE OR DELETE ON red_evidence
FOR EACH ROW EXECUTE FUNCTION ntshield_forbid_immutable_mutation();

DROP TRIGGER IF EXISTS red_audit_events_immutable ON red_audit_events;
CREATE TRIGGER red_audit_events_immutable
BEFORE UPDATE OR DELETE ON red_audit_events
FOR EACH ROW EXECUTE FUNCTION ntshield_forbid_immutable_mutation();

COMMIT;
