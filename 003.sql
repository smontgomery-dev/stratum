CREATE TABLE device_platforms (code TEXT PRIMARY KEY NOT NULL);
INSERT INTO device_platforms VALUES ('nxos'), ('eos'), ('sonic'), ('iosxe'), ('ios'), ('c9800');

CREATE TABLE next_devices (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    collector TEXT NOT NULL,
    site TEXT NOT NULL,
    name TEXT NOT NULL,
    address TEXT NOT NULL,
    platform TEXT NOT NULL REFERENCES device_platforms(code),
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
INSERT INTO next_devices SELECT id,tenant,collector,site,name,address,platform,secret,due,lease,until_at,latest FROM devices;

CREATE TABLE next_samples (
    device TEXT NOT NULL REFERENCES next_devices(id),
    stamp BIGINT NOT NULL,
    payload TEXT NOT NULL
);
INSERT INTO next_samples SELECT device,stamp,payload FROM samples;
DROP TABLE samples;
DROP TABLE devices;
ALTER TABLE next_devices RENAME TO devices;
ALTER TABLE next_samples RENAME TO samples;
CREATE INDEX timeline ON samples(device,stamp);
CREATE INDEX poll_queue ON devices(collector,due,id);
CREATE INDEX by_site ON devices(tenant,site);
