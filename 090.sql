-- UDP ports a site connector should receive syslog and SNMP traps on, set in the
-- console (receiver_ports.py). NULL means nobody set one: the connector keeps the
-- port from its own installation. The *_before columns hold the port in use when
-- the setting last changed, to name devices that still have to be moved.
ALTER TABLE site_connectors ADD COLUMN syslog_port INTEGER;
ALTER TABLE site_connectors ADD COLUMN trap_port INTEGER;
ALTER TABLE site_connectors ADD COLUMN syslog_before INTEGER;
ALTER TABLE site_connectors ADD COLUMN trap_before INTEGER;
ALTER TABLE site_connectors ADD COLUMN ports_changed BIGINT;
