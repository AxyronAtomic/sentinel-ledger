ALTER TABLE detection_rules
    ADD COLUMN sigma JSONB;

ALTER TABLE forensic_custody_events
    ADD COLUMN seq BIGSERIAL NOT NULL,
    ADD COLUMN prev_hash TEXT,
    ADD COLUMN entry_hash TEXT;

CREATE TABLE forensic_seals (
    id TEXT PRIMARY KEY,
    collection_id TEXT NOT NULL REFERENCES forensic_collections(id) ON DELETE CASCADE,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    object_key TEXT,
    seal_hash TEXT NOT NULL,
    hmac TEXT NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX forensic_seals_collection_idx ON forensic_seals(collection_id, created_at DESC);

CREATE TABLE ueba_settings (
    company_id TEXT PRIMARY KEY REFERENCES companies(id) ON DELETE CASCADE,
    sensitivity DOUBLE PRECISION NOT NULL DEFAULT 1.0 CHECK (sensitivity >= 0.5 AND sensitivity <= 5.0),
    min_baseline_days INTEGER NOT NULL DEFAULT 7 CHECK (min_baseline_days >= 1 AND min_baseline_days <= 30),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE ueba_suppressions (
    id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    entity TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (company_id, kind, entity)
);

CREATE INDEX ueba_suppressions_company_idx ON ueba_suppressions(company_id, expires_at);

ALTER TABLE playbook_runs
    ADD COLUMN rollback_results JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN rolled_back_at TIMESTAMPTZ;
