CREATE TABLE change_plans (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, kind TEXT NOT NULL,
 actor TEXT NOT NULL, stamp BIGINT NOT NULL, plan TEXT NOT NULL, state TEXT NOT NULL,
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX change_history ON change_plans(tenant,site,stamp);
