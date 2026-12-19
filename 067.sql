CREATE TABLE connector_traffic (
 tenant TEXT NOT NULL, site TEXT NOT NULL, connector TEXT NOT NULL, bucket BIGINT NOT NULL,
 exchanges BIGINT NOT NULL DEFAULT 0, bytes BIGINT NOT NULL DEFAULT 0,
 syslog BIGINT NOT NULL DEFAULT 0, traps BIGINT NOT NULL DEFAULT 0,
 firewall BIGINT NOT NULL DEFAULT 0, results BIGINT NOT NULL DEFAULT 0,
 PRIMARY KEY (connector,bucket)
);
CREATE INDEX connector_traffic_scope ON connector_traffic(tenant,site,bucket)
