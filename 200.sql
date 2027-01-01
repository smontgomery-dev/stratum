-- Accounts of Stratum's own on devices it signs in to (service_accounts.py). One row for
-- each device where it has one or is to make one. name: the account, empty until it is
-- made and on a Firebox, where firewall_accounts holds it. next_at: when the next password
-- is due. problem: why the last try did not work, in words. warned: since when people were
-- told. former: an account of ours that is no longer signed in with and still has to be
-- removed from the device. asked: when a person asked for the next change. No secret is kept here.
CREATE TABLE service_accounts (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 name TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL,
 created BIGINT NOT NULL, changed BIGINT, next_at BIGINT NOT NULL,
 tries INTEGER NOT NULL DEFAULT 0, problem TEXT, warned BIGINT, former TEXT,
 asked BIGINT
);
CREATE INDEX service_accounts_due ON service_accounts(next_at);
-- How often an organization wants new passwords, in days. 0: never. No row: 15.
CREATE TABLE service_account_rules (
 tenant TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
 every INTEGER NOT NULL,
 actor TEXT NOT NULL, updated BIGINT NOT NULL
);
-- The accounts Stratum already made on a Firebox get a new password 15 days after the last.
INSERT INTO service_accounts(device,actor,created,changed,next_at)
 SELECT device,actor,changed,changed,changed+1296000 FROM firewall_accounts;
-- 1: a rotation of service_accounts.py. Each switch gets a new account of Stratum's own.
ALTER TABLE credential_rotations ADD COLUMN service INTEGER NOT NULL DEFAULT 0
