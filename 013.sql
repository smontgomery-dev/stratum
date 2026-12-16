ALTER TABLE remote_sites ADD COLUMN failover TEXT NOT NULL DEFAULT 'shared';
ALTER TABLE site_connectors ADD COLUMN priority INTEGER NOT NULL DEFAULT 100;
ALTER TABLE site_connectors ADD COLUMN connected_at BIGINT;
ALTER TABLE site_connectors ADD COLUMN last_result BIGINT;
ALTER TABLE site_connectors ADD COLUMN results BIGINT NOT NULL DEFAULT 0
