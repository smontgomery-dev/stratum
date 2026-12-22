ALTER TABLE audit ADD COLUMN ip TEXT;
ALTER TABLE audit ADD COLUMN request_id TEXT;
CREATE INDEX audit_actor ON audit(actor,stamp)
