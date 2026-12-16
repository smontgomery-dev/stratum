CREATE TABLE alert_rules (
 tenant TEXT NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL,
 channels TEXT NOT NULL, snapshot TEXT NOT NULL, due BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,kind),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE alert_events (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL,
 stamp BIGINT NOT NULL, message TEXT NOT NULL, channel TEXT NOT NULL, outcome TEXT NOT NULL,
 attempts INTEGER NOT NULL, due BIGINT NOT NULL,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX alert_dispatch ON alert_events(outcome,due);
