DELETE FROM collector_bindings WHERE kind = 'syslog';

ALTER TABLE collector_bindings
    DROP CONSTRAINT IF EXISTS collector_bindings_kind_check;

ALTER TABLE collector_bindings
    ADD CONSTRAINT collector_bindings_kind_check
    CHECK (kind IN ('netflow'));
