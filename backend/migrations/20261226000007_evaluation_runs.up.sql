CREATE TABLE evaluation_runs (
    id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    passed_count INTEGER NOT NULL,
    total_cases INTEGER NOT NULL,
    false_positive_count INTEGER NOT NULL,
    omitted_count INTEGER NOT NULL,
    median_review_time_ms BIGINT NOT NULL,
    total_ai_cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
    model TEXT NOT NULL,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX evaluation_runs_company_created_idx ON evaluation_runs(company_id, created_at DESC);
