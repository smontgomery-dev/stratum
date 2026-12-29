-- Restarts of a site connector, its own log, and who removed it (connector_self.py,
-- connector_removal.py). journal and have: which log the connector keeps, and up to
-- which line it is here. The last order to start again is kept with what it came to.
CREATE TABLE connector_self (
 connector TEXT PRIMARY KEY REFERENCES site_connectors(id) ON DELETE CASCADE,
 run TEXT NOT NULL, began BIGINT NOT NULL, reboot SMALLINT NOT NULL DEFAULT 0,
 journal TEXT, have BIGINT NOT NULL DEFAULT 0,
 order_id TEXT, order_what TEXT, order_at BIGINT, order_by TEXT, order_state TEXT,
 order_changed BIGINT, order_why TEXT, order_run TEXT
);
CREATE TABLE connector_lines (
 connector TEXT NOT NULL REFERENCES site_connectors(id) ON DELETE CASCADE,
 journal TEXT NOT NULL, n BIGINT NOT NULL, stamp BIGINT NOT NULL,
 level SMALLINT NOT NULL, source TEXT NOT NULL, event TEXT NOT NULL,
 text TEXT NOT NULL, fields TEXT NOT NULL, stored BIGINT NOT NULL,
 PRIMARY KEY(connector,journal,n)
);
CREATE INDEX connector_lines_time ON connector_lines(connector,stamp,n);
CREATE INDEX connector_lines_age ON connector_lines(stamp);
ALTER TABLE site_connectors ADD COLUMN removed_by TEXT;
ALTER TABLE site_connectors ADD COLUMN then_local SMALLINT;
ALTER TABLE site_connectors ADD COLUMN then_block SMALLINT
