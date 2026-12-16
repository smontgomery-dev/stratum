ALTER TABLE memberships ADD COLUMN access TEXT NOT NULL DEFAULT 'read';
UPDATE memberships SET access = CASE WHEN site IS NOT NULL THEN 'none' WHEN role='admin' THEN 'full' ELSE 'read' END;
ALTER TABLE sites ADD COLUMN tags TEXT NOT NULL DEFAULT '';
CREATE TABLE site_access (
 username TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
 tenant TEXT NOT NULL,
 site TEXT NOT NULL,
 privilege TEXT NOT NULL CHECK(privilege IN ('full','read','monitor')),
 PRIMARY KEY(username,tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
INSERT INTO site_access(username,tenant,site,privilege)
 SELECT username,tenant,site,CASE WHEN role='admin' THEN 'full' ELSE 'read' END FROM memberships WHERE site IS NOT NULL;
UPDATE memberships SET site=NULL WHERE access='none';
CREATE TABLE tag_access (
 username TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 tag TEXT NOT NULL,
 privilege TEXT NOT NULL CHECK(privilege IN ('full','read','monitor')),
 PRIMARY KEY(username,tenant,tag)
);
CREATE INDEX site_access_user ON site_access(username,tenant)
