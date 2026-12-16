CREATE TABLE backup_jobs (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 hours INTEGER NOT NULL, due BIGINT NOT NULL, checked BIGINT, outcome TEXT
);
CREATE TABLE config_versions (
 id TEXT PRIMARY KEY, device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 stamp BIGINT NOT NULL, digest TEXT NOT NULL, encrypted TEXT NOT NULL, release TEXT
);
CREATE INDEX version_timeline ON config_versions(device,stamp);
