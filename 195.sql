-- Logins that Stratum makes and changes itself, for each device that uses them
-- (meraki_access.py). The secret stays encrypted where it always was, in devices.secret.
-- kind "key": a Dashboard API key, "snmp": an SNMPv3 user. name: what a person can tell it
-- by, never the secret. pending: the next key, encrypted, until every place accepts it.
-- revoke: take the old one away then. tried: the last time it was looked at.
CREATE TABLE managed_logins (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 kind TEXT NOT NULL, tenant TEXT NOT NULL, name TEXT NOT NULL,
 made BIGINT NOT NULL, changed BIGINT, actor TEXT NOT NULL,
 pending TEXT, revoke SMALLINT NOT NULL DEFAULT 0,
 tried BIGINT NOT NULL DEFAULT 0, error TEXT,
 PRIMARY KEY(device,kind)
);
CREATE INDEX managed_logins_tenant ON managed_logins(tenant,kind)
