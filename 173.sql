-- A firewall read from the Meraki dashboard (meraki.py). device is the MX it belongs to.
-- cloud 1: only the dashboard tells about it, so no Stratum Relay accepts its address.
-- cloud_read is when its security events were last read there.
ALTER TABLE firewalls ADD COLUMN device TEXT;
ALTER TABLE firewalls ADD COLUMN cloud INTEGER NOT NULL DEFAULT 0;
ALTER TABLE firewalls ADD COLUMN cloud_read BIGINT;
CREATE INDEX firewalls_device ON firewalls(device)
