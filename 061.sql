INSERT INTO device_platforms VALUES ('asa');
INSERT INTO device_platforms VALUES ('ftd');
INSERT INTO device_platforms VALUES ('panos');
INSERT INTO device_platforms VALUES ('watchguard');
CREATE TABLE firewall_tunnels (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 name TEXT NOT NULL, tenant TEXT NOT NULL, site TEXT NOT NULL,
 peer TEXT, kind TEXT NOT NULL, status TEXT NOT NULL,
 since BIGINT NOT NULL, first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, last_up BIGINT,
 uptime BIGINT, in_bytes BIGINT, out_bytes BIGINT, selectors INTEGER, selectors_up INTEGER,
 description TEXT,
 PRIMARY KEY (device,name)
);
CREATE INDEX firewall_tunnels_scope ON firewall_tunnels(tenant,site);
