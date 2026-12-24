-- Rotating switch passwords and SNMPv3 users (credential_rotation.py). One rotation covers
-- many switches, one item each. Secrets are encrypted: what a switch was sent, what it had
-- before and the temporary account of the change. An item's secret is kept until one
-- password is proven to work, and longer only when a person may still need it.
CREATE TABLE credential_rotations (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT,
 kind TEXT NOT NULL CHECK(kind IN ('login','snmp')),
 state TEXT NOT NULL CHECK(state IN ('waiting','running','done','cancelled')),
 actor TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', generated INTEGER NOT NULL DEFAULT 0,
 created BIGINT NOT NULL, finished BIGINT, request TEXT, secret TEXT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX credential_rotations_tenant ON credential_rotations(tenant,created);
CREATE INDEX credential_rotations_state ON credential_rotations(state);
CREATE TABLE credential_items (
 id TEXT PRIMARY KEY,
 rotation TEXT NOT NULL REFERENCES credential_rotations(id) ON DELETE CASCADE,
 device TEXT REFERENCES devices(id) ON DELETE SET NULL,
 name TEXT NOT NULL, position INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('queued','sending','unsure','done','skipped','failed','locked','cancelled')),
 code TEXT, saved TEXT, leftover TEXT, seen INTEGER NOT NULL DEFAULT 0,
 job TEXT, tries INTEGER NOT NULL DEFAULT 0, retry BIGINT NOT NULL DEFAULT 0,
 finished BIGINT, secret TEXT
);
CREATE INDEX credential_items_rotation ON credential_items(rotation,position);
CREATE INDEX credential_items_device ON credential_items(device,finished);
-- The new secrets of a site's SNMPv3 user while its switches change one after another.
-- The connector accepts traps with either pair until then.
ALTER TABLE snmp_credentials ADD COLUMN pending TEXT
