-- Opt-in tenant policy for blocking private/ULA/link-local addresses.
-- Defaults to FALSE so loopback/private sources are only recorded as skipped
-- unless an administrator explicitly enables containment for them.
ALTER TABLE security_policies
    ADD COLUMN auto_block_private_ips BOOLEAN NOT NULL DEFAULT FALSE;
