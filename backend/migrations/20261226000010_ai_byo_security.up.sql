ALTER TABLE incidents
    ADD COLUMN verdict TEXT NOT NULL DEFAULT 'indeterminado',
    ADD COLUMN verdict_confidence DOUBLE PRECISION,
    ADD COLUMN verdict_reason TEXT,
    ADD COLUMN verdict_decided_by TEXT,
    ADD COLUMN verdict_at TIMESTAMPTZ,
    ADD COLUMN quarantined BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE security_events (
    id TEXT PRIMARY KEY,
    company_id TEXT REFERENCES companies(id) ON DELETE CASCADE,
    ip TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT '',
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    processed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX security_events_pending_idx ON security_events(processed_at, created_at);

CREATE TABLE blocked_entities (
    id TEXT PRIMARY KEY,
    company_id TEXT REFERENCES companies(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
    expires_at TIMESTAMPTZ,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX blocked_entities_lookup_idx ON blocked_entities(kind, value, active);

CREATE TABLE security_policies (
    company_id TEXT PRIMARY KEY REFERENCES companies(id) ON DELETE CASCADE,
    mode TEXT NOT NULL DEFAULT 'enforce',
    auto_block_ips BOOLEAN NOT NULL DEFAULT TRUE,
    auto_disable_users BOOLEAN NOT NULL DEFAULT FALSE,
    auto_revoke_keys BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE containment_actions (
    id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    incident_id TEXT REFERENCES incidents(id) ON DELETE SET NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    executed_by TEXT NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE company_ai_settings (
    company_id TEXT PRIMARY KEY REFERENCES companies(id) ON DELETE CASCADE,
    mode TEXT NOT NULL DEFAULT 'local' CHECK (mode IN ('local', 'byo', 'platform')),
    base_url TEXT,
    model TEXT,
    embedding_model TEXT,
    api_key_encrypted TEXT,
    monthly_token_budget BIGINT NOT NULL DEFAULT 100000,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE companies ADD COLUMN ai_platform_addon BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE ai_usage ADD COLUMN billing_mode TEXT NOT NULL DEFAULT 'platform';
