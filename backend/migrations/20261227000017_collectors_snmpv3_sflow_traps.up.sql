-- SNMPv3 targets (USM authNoPriv with SHA1/MD5; authPriv privacy not supported)
ALTER TABLE snmp_targets
    DROP CONSTRAINT IF EXISTS snmp_targets_version_check;
ALTER TABLE snmp_targets
    ADD CONSTRAINT snmp_targets_version_check CHECK (version IN ('2c', '3'));
ALTER TABLE snmp_targets
    ALTER COLUMN community_enc DROP NOT NULL;
ALTER TABLE snmp_targets
    ADD COLUMN security_username TEXT,
    ADD COLUMN security_level TEXT NOT NULL DEFAULT 'authNoPriv'
        CHECK (security_level IN ('noAuthNoPriv', 'authNoPriv')),
    ADD COLUMN auth_protocol TEXT NOT NULL DEFAULT 'SHA1'
        CHECK (auth_protocol IN ('SHA1', 'MD5')),
    ADD COLUMN auth_password_enc TEXT;

-- Collector bindings for sFlow and SNMP traps, keyed by exporter IP.
ALTER TABLE collector_bindings
    DROP CONSTRAINT IF EXISTS collector_bindings_kind_check;
ALTER TABLE collector_bindings
    ADD CONSTRAINT collector_bindings_kind_check
    CHECK (kind IN ('netflow', 'syslog', 'sflow', 'snmp_trap'));
