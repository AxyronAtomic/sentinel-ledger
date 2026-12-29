DELETE FROM collector_bindings WHERE kind IN ('sflow', 'snmp_trap');
ALTER TABLE collector_bindings
    DROP CONSTRAINT IF EXISTS collector_bindings_kind_check;
ALTER TABLE collector_bindings
    ADD CONSTRAINT collector_bindings_kind_check
    CHECK (kind IN ('netflow', 'syslog'));

DELETE FROM snmp_targets WHERE version = '3';
ALTER TABLE snmp_targets
    DROP COLUMN IF EXISTS auth_password_enc,
    DROP COLUMN IF EXISTS auth_protocol,
    DROP COLUMN IF EXISTS security_level,
    DROP COLUMN IF EXISTS security_username;
UPDATE snmp_targets SET community_enc = '' WHERE community_enc IS NULL;
ALTER TABLE snmp_targets
    ALTER COLUMN community_enc SET NOT NULL;
ALTER TABLE snmp_targets
    DROP CONSTRAINT IF EXISTS snmp_targets_version_check;
ALTER TABLE snmp_targets
    ADD CONSTRAINT snmp_targets_version_check CHECK (version IN ('2c'));
