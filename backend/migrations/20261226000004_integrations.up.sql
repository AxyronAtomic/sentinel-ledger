-- Ingesta idempotente de alertas normalizadas desde SIEM/EDR vía API key.
CREATE TABLE integration_events (
    id TEXT PRIMARY KEY,
    company_id TEXT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    external_id TEXT NOT NULL,
    incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (company_id, source, external_id)
);

CREATE INDEX integration_events_incident_id_idx ON integration_events(incident_id);
