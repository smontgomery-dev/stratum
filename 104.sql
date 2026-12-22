CREATE TABLE alert_channels (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT,
 name TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('teams','slack','pagerduty','webhook')),
 secret TEXT NOT NULL,
 hint TEXT NOT NULL,
 creator TEXT NOT NULL,
 created BIGINT NOT NULL,
 delivered BIGINT,
 failed BIGINT,
 problem TEXT,
 UNIQUE(tenant,name),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
ALTER TABLE alert_events ADD COLUMN ref TEXT;
ALTER TABLE alert_events ADD COLUMN state TEXT;
ALTER TABLE alert_events ADD COLUMN problem TEXT;
CREATE TABLE maintenance_windows (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 name TEXT NOT NULL,
 repeats TEXT NOT NULL CHECK(repeats IN ('once','weekly','monthly')),
 starts BIGINT NOT NULL,
 minutes INTEGER NOT NULL,
 timezone TEXT NOT NULL,
 local_time TEXT NOT NULL,
 days TEXT NOT NULL DEFAULT '[]',
 week INTEGER NOT NULL DEFAULT 0,
 until TEXT NOT NULL DEFAULT '',
 skipped BIGINT NOT NULL DEFAULT 0,
 creator TEXT NOT NULL,
 created BIGINT NOT NULL
);
CREATE INDEX maintenance_windows_tenant ON maintenance_windows(tenant);
CREATE TABLE maintenance_targets (
 maintenance TEXT NOT NULL REFERENCES maintenance_windows(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL,
 site TEXT NOT NULL,
 device TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(maintenance,site,device),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
