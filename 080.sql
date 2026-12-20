CREATE TABLE mail_settings (
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT NOT NULL DEFAULT '',
 provider TEXT CHECK(provider IN ('google','microsoft')),
 method TEXT,
 sender TEXT NOT NULL DEFAULT '',
 display TEXT NOT NULL DEFAULT '',
 config TEXT NOT NULL DEFAULT '{}',
 secret TEXT,
 recipients TEXT,
 status TEXT NOT NULL DEFAULT 'incomplete',
 problem TEXT,
 checked BIGINT,
 sent BIGINT,
 updated BIGINT NOT NULL,
 actor TEXT NOT NULL,
 PRIMARY KEY (tenant,site)
);
CREATE TABLE mail_oauth_flows (
 handle TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT NOT NULL,
 actor TEXT NOT NULL,
 verifier TEXT NOT NULL,
 redirect TEXT NOT NULL,
 expires BIGINT NOT NULL
);
