-- What is normal for each device, and what was not (behavior.py).
-- sent: the part of bytes that the side which opened the connection sent. 0 with bytes above
-- 0: the firewall does not say. Rows from before this migration are such rows.
ALTER TABLE firewall_flows ADD COLUMN sent BIGINT NOT NULL DEFAULT 0;
-- One row per device and hour in which it was active. client: its MAC address, or its IP
-- address where the MAC address is not known. sent: bytes that left for the internet, NULL
-- when nobody could tell the direction. inside, outside: how many addresses it contacted.
CREATE TABLE behavior_hours (
 tenant TEXT NOT NULL, site TEXT NOT NULL, client TEXT NOT NULL, bucket BIGINT NOT NULL,
 sent BIGINT, inside INTEGER NOT NULL, outside INTEGER NOT NULL,
 PRIMARY KEY(tenant,site,client,bucket),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX behavior_hours_age ON behavior_hours(bucket);
CREATE INDEX behavior_hours_site ON behavior_hours(tenant,site,bucket);
-- The services a device uses. service: like out:tcp/443 (internet) or in:tcp/445 (inside).
CREATE TABLE behavior_services (
 tenant TEXT NOT NULL, site TEXT NOT NULL, client TEXT NOT NULL, service TEXT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,client,service),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX behavior_services_age ON behavior_services(last_seen);
-- finding: its id in Security > Suspicious clients, where it is shown and marked as expected.
-- first_hour to last_hour are not learned as normal until somebody marks it as expected.
CREATE TABLE behavior_findings (
 tenant TEXT NOT NULL, finding TEXT NOT NULL, site TEXT NOT NULL, rule TEXT NOT NULL,
 client TEXT NOT NULL, mac TEXT, ip TEXT NOT NULL, severity TEXT NOT NULL,
 detail TEXT NOT NULL, first_hour BIGINT NOT NULL, last_hour BIGINT NOT NULL,
 found BIGINT NOT NULL, last_seen BIGINT NOT NULL,
 PRIMARY KEY(tenant,finding),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX behavior_findings_client ON behavior_findings(tenant,site,client,last_hour);
-- No row: on, with normal sensitivity.
CREATE TABLE behavior_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled SMALLINT NOT NULL,
 sensitivity TEXT NOT NULL, changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- done: traffic up to this hour has been added up.
CREATE TABLE behavior_turns (
 tenant TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
 due BIGINT NOT NULL, done BIGINT NOT NULL, full_at BIGINT NOT NULL
)
