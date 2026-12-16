CREATE TABLE ai_connections (
 tenant TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
 url TEXT NOT NULL, api TEXT NOT NULL CHECK(api IN ('openwebui','openai')), model TEXT NOT NULL,
 secret TEXT, ca TEXT, timeout INTEGER NOT NULL DEFAULT 300,
 updated BIGINT NOT NULL, actor TEXT NOT NULL
);
CREATE TABLE ai_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
 schedule TEXT NOT NULL DEFAULT 'off' CHECK(schedule IN ('off','daily','weekly')),
 hour INTEGER NOT NULL DEFAULT 6, weekday INTEGER NOT NULL DEFAULT 0,
 configs INTEGER NOT NULL DEFAULT 0, due BIGINT, updated BIGINT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX ai_sites_due ON ai_sites(due);
CREATE TABLE ai_reports (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, stamp BIGINT NOT NULL,
 origin TEXT NOT NULL CHECK(origin IN ('manual','schedule')), actor TEXT, model TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('running','done','failed')), sent_bytes INTEGER,
 score INTEGER, findings INTEGER, advice TEXT, error TEXT, finished BIGINT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX ai_report_history ON ai_reports(tenant,site,stamp)
