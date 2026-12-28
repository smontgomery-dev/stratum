-- The connector this one takes over from when it first connects (connector_stock.py).
ALTER TABLE site_connectors ADD COLUMN replaces TEXT;
-- When another computer last asked to join with the first key of this connector's box.
ALTER TABLE site_connectors ADD COLUMN copied BIGINT;
-- Boxes that are set up but belong to no site yet, and serial numbers that are blocked.
-- claim_code: the fingerprint of the box's own key, which is what lets it in. The serial
-- number never does. connector: the site connector it became. A box in
-- stock has neither connector nor blocked. tried: when a blocked one last called.
CREATE TABLE connector_units (
 serial TEXT PRIMARY KEY, tenant TEXT NOT NULL,
 claim_code TEXT UNIQUE, note TEXT NOT NULL DEFAULT '',
 added BIGINT NOT NULL, actor TEXT NOT NULL,
 connector TEXT,
 blocked BIGINT, blocked_by TEXT, replaced_by TEXT, tried BIGINT
);
CREATE INDEX connector_units_tenant ON connector_units(tenant,blocked);
CREATE INDEX connector_units_connector ON connector_units(connector)
