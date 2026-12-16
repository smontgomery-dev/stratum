ALTER TABLE site_connectors ADD COLUMN guard_targets TEXT;
ALTER TABLE guard_runs ADD COLUMN connector TEXT;
ALTER TABLE guard_runs ADD COLUMN dispatch TEXT;
CREATE INDEX guard_connector ON guard_runs(connector,deadline);
