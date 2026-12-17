ALTER TABLE users ADD COLUMN sso_provider TEXT;
ALTER TABLE users ADD COLUMN sso_subject TEXT;
CREATE UNIQUE INDEX users_sso ON users(sso_provider,sso_subject);
CREATE TABLE sso_settings (name TEXT PRIMARY KEY, config TEXT NOT NULL, secret TEXT, updated BIGINT NOT NULL, actor TEXT NOT NULL DEFAULT '');
CREATE TABLE sso_flows (handle TEXT PRIMARY KEY, provider TEXT NOT NULL, browser TEXT NOT NULL, secret TEXT NOT NULL, expires BIGINT NOT NULL, result TEXT)
