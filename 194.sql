-- The admin account Stratum made for itself on a WatchGuard Firebox (watchguard_setup.py).
-- secret: [name, password], encrypted. pending: the new passwords of a change while nobody
-- knows yet whether the Firebox took them, encrypted. host_key: SHA-256 of its SSH key.
CREATE TABLE firewall_accounts (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 secret TEXT NOT NULL, pending TEXT, host_key TEXT NOT NULL,
 port INTEGER NOT NULL DEFAULT 4118,
 actor TEXT NOT NULL, changed BIGINT NOT NULL
)
