DROP INDEX IF EXISTS scim_tokens_company_idx;
DROP TABLE IF EXISTS scim_tokens;
DROP INDEX IF EXISTS two_factor_recovery_codes_user_idx;
DROP TABLE IF EXISTS two_factor_recovery_codes;
DROP INDEX IF EXISTS ai_usage_company_created_idx;
DROP TABLE IF EXISTS ai_usage;
DROP INDEX IF EXISTS webhook_deliveries_retry_idx;
DROP INDEX IF EXISTS webhook_deliveries_company_idx;
DROP TABLE IF EXISTS webhook_deliveries;
DROP INDEX IF EXISTS webhook_endpoints_company_idx;
DROP TABLE IF EXISTS webhook_endpoints;
DROP INDEX IF EXISTS audit_logs_company_created_idx;
DROP TABLE IF EXISTS audit_logs;
DROP INDEX IF EXISTS attachments_incident_idx;
DROP TABLE IF EXISTS attachments;
DROP INDEX IF EXISTS incident_comments_incident_idx;
DROP TABLE IF EXISTS incident_comments;
DROP INDEX IF EXISTS incidents_assignee_idx;
ALTER TABLE incidents
    DROP COLUMN IF EXISTS closed_at,
    DROP COLUMN IF EXISTS tags,
    DROP COLUMN IF EXISTS assignee_id;
ALTER TABLE users
    DROP COLUMN IF EXISTS custom_role_id,
    DROP COLUMN IF EXISTS two_factor_secret,
    DROP COLUMN IF EXISTS two_factor_enabled,
    DROP COLUMN IF EXISTS is_active;
DROP TABLE IF EXISTS custom_roles;
ALTER TABLE subscriptions DROP COLUMN IF EXISTS is_trial;
