CREATE TABLE firewall_apps (
 tenant TEXT NOT NULL, site TEXT NOT NULL, firewall TEXT NOT NULL, bucket BIGINT NOT NULL,
 app TEXT NOT NULL, source TEXT NOT NULL, hits BIGINT NOT NULL DEFAULT 0, bytes BIGINT NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX firewall_apps_key ON firewall_apps(firewall,bucket,app,source);
CREATE INDEX firewall_apps_scope ON firewall_apps(tenant,site,bucket);
CREATE TABLE firewall_names (
 tenant TEXT NOT NULL, site TEXT NOT NULL, address TEXT NOT NULL, name TEXT NOT NULL,
 firewall TEXT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY (tenant,site,address)
);
