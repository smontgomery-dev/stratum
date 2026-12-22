-- VMware ESXi hosts (drivers.EsxiHost, virtual.py): the latest report of each host,
-- encrypted because it names virtual machines with their addresses, and the traffic
-- of every adapter per poll. Traffic is in KB/s as the host counts it, keyed by
-- "<virtual machine>/<adapter>": average in, average out, highest in, highest out.
INSERT INTO device_platforms VALUES ('esxi');
CREATE TABLE esxi_hosts (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 stamp BIGINT NOT NULL,
 sampled BIGINT NOT NULL DEFAULT 0,
 encrypted TEXT NOT NULL
);
CREATE TABLE esxi_traffic (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 stamp BIGINT NOT NULL,
 seconds BIGINT NOT NULL,
 data TEXT NOT NULL,
 PRIMARY KEY (device,stamp)
);
CREATE INDEX esxi_traffic_stamp ON esxi_traffic(stamp)
