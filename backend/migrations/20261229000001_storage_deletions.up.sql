CREATE TABLE storage_deletions (
    storage_path TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE FUNCTION queue_storage_deletion() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO storage_deletions (storage_path)
    VALUES (OLD.storage_path)
    ON CONFLICT DO NOTHING;
    RETURN OLD;
END;
$$;

CREATE TRIGGER attachments_queue_storage_deletion
    AFTER DELETE ON attachments
    FOR EACH ROW EXECUTE FUNCTION queue_storage_deletion();
