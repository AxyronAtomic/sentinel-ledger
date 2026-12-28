DROP TABLE IF EXISTS oidc_states;
ALTER TABLE api_keys
    DROP COLUMN IF EXISTS revoked_at,
    DROP COLUMN IF EXISTS expires_at,
    DROP COLUMN IF EXISTS scopes;
