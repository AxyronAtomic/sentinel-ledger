ALTER TABLE ai_usage DROP COLUMN IF EXISTS billing_mode;
ALTER TABLE companies DROP COLUMN IF EXISTS ai_platform_addon;
DROP TABLE IF EXISTS company_ai_settings;
DROP TABLE IF EXISTS containment_actions;
DROP TABLE IF EXISTS security_policies;
DROP INDEX IF EXISTS blocked_entities_lookup_idx;
DROP TABLE IF EXISTS blocked_entities;
DROP INDEX IF EXISTS security_events_pending_idx;
DROP TABLE IF EXISTS security_events;
ALTER TABLE incidents
    DROP COLUMN IF EXISTS quarantined,
    DROP COLUMN IF EXISTS verdict_at,
    DROP COLUMN IF EXISTS verdict_decided_by,
    DROP COLUMN IF EXISTS verdict_reason,
    DROP COLUMN IF EXISTS verdict_confidence,
    DROP COLUMN IF EXISTS verdict;
