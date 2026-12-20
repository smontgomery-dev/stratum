CREATE TABLE access_apps (id TEXT PRIMARY KEY, tenant TEXT REFERENCES organizations(id) ON DELETE CASCADE, internal SMALLINT NOT NULL DEFAULT 0, hostname TEXT NOT NULL UNIQUE, team_domain TEXT NOT NULL, audience TEXT NOT NULL DEFAULT '', entra_tenant TEXT NOT NULL DEFAULT '', idp TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'draft', tested BIGINT, test_detail TEXT NOT NULL DEFAULT '', last_success BIGINT, last_user TEXT, mappings TEXT NOT NULL DEFAULT '[]', created BIGINT NOT NULL, updated BIGINT NOT NULL, actor TEXT NOT NULL DEFAULT '');
CREATE TABLE access_links (app TEXT NOT NULL REFERENCES access_apps(id) ON DELETE CASCADE, subject TEXT NOT NULL, username TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE, email TEXT NOT NULL DEFAULT '', idp_tenant TEXT, idp_object TEXT, created BIGINT NOT NULL, actor TEXT NOT NULL DEFAULT '', last_used BIGINT, PRIMARY KEY(app,subject));
CREATE UNIQUE INDEX access_links_user ON access_links(app,username);
CREATE UNIQUE INDEX access_links_idp ON access_links(app,idp_tenant,idp_object);
CREATE INDEX access_links_username ON access_links(username);
CREATE TABLE access_invites (app TEXT NOT NULL REFERENCES access_apps(id) ON DELETE CASCADE, username TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE, email TEXT NOT NULL, created BIGINT NOT NULL, expires BIGINT NOT NULL, actor TEXT NOT NULL DEFAULT '', pending TEXT, seen BIGINT, PRIMARY KEY(app,username));
ALTER TABLE sessions ADD COLUMN access_ref TEXT;
ALTER TABLE sessions ADD COLUMN access_app TEXT
