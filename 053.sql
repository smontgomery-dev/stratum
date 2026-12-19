CREATE TABLE api_tokens (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, hint TEXT NOT NULL,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE, site TEXT,
 creator TEXT NOT NULL, created BIGINT NOT NULL, expires BIGINT, used BIGINT, revoked BIGINT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE api_webhooks (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, secret TEXT NOT NULL,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE, site TEXT,
 creator TEXT NOT NULL, created BIGINT NOT NULL, snapshot TEXT, due BIGINT NOT NULL DEFAULT 0,
 delivered BIGINT, failed BIGINT, problem TEXT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE api_webhook_events (
 id TEXT PRIMARY KEY, hook TEXT NOT NULL REFERENCES api_webhooks(id) ON DELETE CASCADE,
 stamp BIGINT NOT NULL, body TEXT NOT NULL, outcome TEXT NOT NULL,
 attempts INTEGER NOT NULL, due BIGINT NOT NULL
);
CREATE INDEX api_webhook_events_due ON api_webhook_events(outcome,due)
