-- NetFlow, IPFIX and sFlow per interface (flow_analysis.py, flow_collector.py).
CREATE TABLE flow_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled SMALLINT NOT NULL DEFAULT 0,
 netflow_port INTEGER NOT NULL DEFAULT 2055, sflow_port INTEGER NOT NULL DEFAULT 6343,
 changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE flow_receivers (
 connector TEXT PRIMARY KEY, status TEXT NOT NULL, updated BIGINT NOT NULL
);
CREATE TABLE flow_exporters (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, address TEXT NOT NULL,
 agent TEXT, kind TEXT NOT NULL, via TEXT NOT NULL, first_seen BIGINT NOT NULL,
 last_seen BIGINT NOT NULL, packets BIGINT NOT NULL DEFAULT 0, records BIGINT NOT NULL DEFAULT 0,
 lost BIGINT NOT NULL DEFAULT 0, sampling INTEGER NOT NULL DEFAULT 1,
 last_batch TEXT, hour BIGINT NOT NULL DEFAULT 0,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE UNIQUE INDEX flow_exporters_address ON flow_exporters(tenant,site,address);
CREATE TABLE flow_interfaces (
 exporter TEXT NOT NULL REFERENCES flow_exporters(id) ON DELETE CASCADE,
 ifindex BIGINT NOT NULL, name TEXT NOT NULL, alias TEXT NOT NULL DEFAULT '',
 PRIMARY KEY(exporter,ifindex)
);
-- One row per conversation, direction and interface pair, for each 5 minutes (step
-- 300) and each hour (3600). No client and server: the sum of the smaller ones.
CREATE TABLE flow_usage (
 exporter TEXT NOT NULL, step INTEGER NOT NULL, bucket BIGINT NOT NULL,
 client TEXT NOT NULL, server TEXT NOT NULL, proto SMALLINT NOT NULL, port INTEGER NOT NULL,
 app TEXT NOT NULL, up SMALLINT NOT NULL, in_if BIGINT NOT NULL, out_if BIGINT NOT NULL,
 echo SMALLINT NOT NULL, bytes BIGINT NOT NULL, packets BIGINT NOT NULL, flows BIGINT NOT NULL,
 PRIMARY KEY(exporter,step,bucket,client,server,proto,port,app,up,in_if,out_if,echo)
);
CREATE INDEX flow_usage_age ON flow_usage(step,bucket)
