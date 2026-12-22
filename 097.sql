ALTER TABLE site_connectors ADD COLUMN previous_certificate TEXT;
ALTER TABLE site_connectors ADD COLUMN previous_until BIGINT;
ALTER TABLE site_connectors ADD COLUMN key_store TEXT;
ALTER TABLE site_connectors ADD COLUMN key_best TEXT;
ALTER TABLE site_connectors ADD COLUMN retired_used BIGINT;
ALTER TABLE site_connectors ADD COLUMN key_move_asked BIGINT;
CREATE INDEX connectors_previous_certificate ON site_connectors(previous_certificate)
