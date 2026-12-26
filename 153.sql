-- Overview, Connectors: how the computer of each site connector is doing
-- (connector_health.py). The latest report, and what is wrong with it by code.
CREATE TABLE connector_health (
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 report TEXT NOT NULL,
 problems TEXT NOT NULL DEFAULT '[]',
 updated BIGINT NOT NULL
);
-- The highest use per 5 minutes, in percent, for a week.
CREATE TABLE connector_health_history (
 connector TEXT NOT NULL REFERENCES site_connectors(id) ON DELETE CASCADE,
 bucket BIGINT NOT NULL,
 cpu REAL, memory REAL, disk REAL,
 PRIMARY KEY(connector,bucket)
);
CREATE INDEX connector_health_history_age ON connector_health_history(bucket);
-- Logs a connector kept on its disk during an outage (log_spool.py) and delivered since.
-- The chunk's id is here so that one that is sent again is not stored again.
CREATE TABLE connector_spooled (
 connector TEXT NOT NULL REFERENCES site_connectors(id) ON DELETE CASCADE,
 chunk TEXT NOT NULL,
 stored BIGINT NOT NULL,
 messages BIGINT NOT NULL,
 first_at BIGINT NOT NULL,
 last_at BIGINT NOT NULL,
 PRIMARY KEY(connector,chunk)
);
CREATE INDEX connector_spooled_age ON connector_spooled(stored)
