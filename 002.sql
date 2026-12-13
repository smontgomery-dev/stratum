CREATE TABLE organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    collector TEXT NOT NULL,
    networks TEXT NOT NULL DEFAULT '',
    UNIQUE(id,collector)
);
INSERT INTO organizations (id,name,collector) VALUES ('default','Default organization','local');
CREATE TABLE sites (
    tenant TEXT NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    networks TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(tenant,name)
);
INSERT INTO sites (tenant,name) SELECT DISTINCT 'default',site FROM devices;

CREATE TABLE memberships (
    username TEXT NOT NULL REFERENCES users(name),
    tenant TEXT NOT NULL REFERENCES organizations(id),
    site TEXT,
    role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
    PRIMARY KEY(username,tenant),
    FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE
);
INSERT INTO memberships (username,tenant,role) SELECT name,'default','viewer' FROM users WHERE role='viewer';

CREATE TABLE managed_devices (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    collector TEXT NOT NULL,
    site TEXT NOT NULL,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    platform TEXT NOT NULL CHECK(platform IN ('nxos','eos','sonic','iosxe','ios')),
    secret TEXT NOT NULL,
    due BIGINT DEFAULT 0,
    lease TEXT,
    until_at BIGINT DEFAULT 0,
    latest TEXT,
    UNIQUE(tenant,name),
    UNIQUE(collector,address),
    FOREIGN KEY(tenant,collector) REFERENCES organizations(id,collector),
    FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE
);
INSERT INTO managed_devices SELECT id,'default','local',site,name,address,'nxos',secret,due,lease,until_at,latest FROM devices;
CREATE TABLE managed_samples (
    device TEXT NOT NULL REFERENCES managed_devices(id),
    stamp BIGINT NOT NULL,
    payload TEXT NOT NULL
);
INSERT INTO managed_samples SELECT device,stamp,payload FROM samples;
DROP TABLE samples;
DROP TABLE devices;
ALTER TABLE managed_devices RENAME TO devices;
ALTER TABLE managed_samples RENAME TO samples;
CREATE INDEX timeline ON samples(device,stamp);
CREATE INDEX poll_queue ON devices(collector,due,id);
CREATE INDEX by_site ON devices(tenant,site);
ALTER TABLE audit ADD COLUMN tenant TEXT;
ALTER TABLE audit ADD COLUMN site TEXT;
CREATE INDEX audit_scope ON audit(tenant,site,stamp);
