ALTER TABLE backup_jobs ADD COLUMN own INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_jobs ADD COLUMN reason TEXT;
ALTER TABLE backup_jobs ADD COLUMN fails INTEGER NOT NULL DEFAULT 0;
ALTER TABLE backup_jobs ADD COLUMN good BIGINT;
ALTER TABLE backup_jobs ADD COLUMN asked BIGINT;
ALTER TABLE backup_jobs ADD COLUMN failing_since BIGINT;
ALTER TABLE backup_jobs ADD COLUMN alerted INTEGER NOT NULL DEFAULT 0;
UPDATE backup_jobs SET own=1 WHERE hours>0;
UPDATE backup_jobs SET good=checked WHERE outcome IN ('unchanged','changed','baseline');
UPDATE backup_jobs SET failing_since=checked,fails=1 WHERE outcome='unavailable';
CREATE TABLE backup_policies (
 tenant TEXT NOT NULL, site TEXT NOT NULL, hours INTEGER NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE version_details (
 version TEXT PRIMARY KEY REFERENCES config_versions(id) ON DELETE CASCADE,
 note TEXT, kept INTEGER NOT NULL DEFAULT 0, added INTEGER, removed INTEGER
);
