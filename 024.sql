ALTER TABLE remote_sites ADD COLUMN updates TEXT NOT NULL DEFAULT 'auto';
ALTER TABLE site_connectors ADD COLUMN code_version TEXT;
ALTER TABLE site_connectors ADD COLUMN code_mode TEXT;
ALTER TABLE site_connectors ADD COLUMN runtime_kind TEXT;
ALTER TABLE site_connectors ADD COLUMN runtime_api INTEGER;
ALTER TABLE site_connectors ADD COLUMN can_update INTEGER;
ALTER TABLE site_connectors ADD COLUMN update_problem TEXT;
ALTER TABLE site_connectors ADD COLUMN rejected TEXT;
ALTER TABLE site_connectors ADD COLUMN offered TEXT;
ALTER TABLE site_connectors ADD COLUMN offered_at BIGINT;
ALTER TABLE site_connectors ADD COLUMN update_requested BIGINT
