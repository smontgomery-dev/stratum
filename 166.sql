-- The serial number of a Stratum Sensor (connector_serial.py): given once, when its
-- entry is made, and never reused. Entries from before get theirs at the next start.
ALTER TABLE site_connectors ADD COLUMN serial TEXT;
CREATE UNIQUE INDEX site_connectors_serial ON site_connectors(serial)
