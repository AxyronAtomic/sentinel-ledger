ALTER TABLE playbook_runs
    DROP COLUMN IF EXISTS rolled_back_at,
    DROP COLUMN IF EXISTS rollback_results;

DROP INDEX IF EXISTS ueba_suppressions_company_idx;
DROP TABLE IF EXISTS ueba_suppressions;
DROP TABLE IF EXISTS ueba_settings;

DROP INDEX IF EXISTS forensic_seals_collection_idx;
DROP TABLE IF EXISTS forensic_seals;

ALTER TABLE forensic_custody_events
    DROP COLUMN IF EXISTS entry_hash,
    DROP COLUMN IF EXISTS prev_hash,
    DROP COLUMN IF EXISTS seq;

ALTER TABLE detection_rules
    DROP COLUMN IF EXISTS sigma;
