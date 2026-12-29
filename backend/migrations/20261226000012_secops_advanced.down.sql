DROP INDEX IF EXISTS playbook_runs_company_idx;
DROP TABLE IF EXISTS playbook_runs;
DROP TABLE IF EXISTS playbooks;
DROP INDEX IF EXISTS metric_samples_company_idx;
DROP TABLE IF EXISTS metric_samples;
DROP TABLE IF EXISTS discovered_assets;
DROP TABLE IF EXISTS threat_intel_feeds;
ALTER TABLE saved_hunts
    DROP COLUMN IF EXISTS alert_on_results,
    DROP COLUMN IF EXISTS last_run_at,
    DROP COLUMN IF EXISTS next_run_at,
    DROP COLUMN IF EXISTS enabled,
    DROP COLUMN IF EXISTS schedule_frequency;
DROP INDEX IF EXISTS forensic_custody_collection_idx;
DROP TABLE IF EXISTS forensic_custody_events;
ALTER TABLE forensic_collections
    DROP COLUMN IF EXISTS signature,
    DROP COLUMN IF EXISTS artifacts_hash;
