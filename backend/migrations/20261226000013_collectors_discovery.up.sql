CREATE TABLE discovery_scans (
    id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    cidr TEXT NOT NULL,
    ports INTEGER[] NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    hosts_scanned INTEGER NOT NULL DEFAULT 0,
    hosts_found INTEGER NOT NULL DEFAULT 0,
    open_services JSONB NOT NULL DEFAULT '[]'::jsonb,
    error TEXT,
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX discovery_scans_company_idx ON discovery_scans(company_id, created_at DESC);

CREATE TABLE snmp_targets (
    id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 161,
    community_enc TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '2c' CHECK (version IN ('2c')),
    interval_seconds INTEGER NOT NULL DEFAULT 300,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    last_polled_at TIMESTAMPTZ,
    last_status TEXT,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (company_id, host, port)
);

CREATE INDEX snmp_targets_due_idx ON snmp_targets(enabled, last_polled_at);

CREATE TABLE collector_bindings (
    id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('netflow')),
    name TEXT NOT NULL,
    exporter_ip TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (company_id, kind, exporter_ip)
);

CREATE INDEX collector_bindings_lookup_idx ON collector_bindings(kind, exporter_ip) WHERE enabled = TRUE;
