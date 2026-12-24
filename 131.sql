-- Quarantine recommendations (auto_quarantine.py). One row for each client and kind of
-- threat. clear says a switch caught the client on its port, or it keeps calling a known
-- botnet server. job is the read of the port before Stratum acts by itself, auto says that
-- it did. problem is why it did not.
CREATE TABLE quarantine_advice (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, mac TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('dhcp','arp','address')),
 state TEXT NOT NULL CHECK(state IN ('open','acting','held','dismissed','over')),
 clear INTEGER NOT NULL DEFAULT 0, severity TEXT NOT NULL, ip TEXT, detail TEXT NOT NULL,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, found BIGINT NOT NULL,
 auto INTEGER NOT NULL DEFAULT 0, quarantine TEXT, job TEXT, asked BIGINT,
 tries INTEGER NOT NULL DEFAULT 0, problem TEXT NOT NULL DEFAULT '',
 decided BIGINT, decided_by TEXT, note TEXT NOT NULL DEFAULT '',
 UNIQUE(tenant,site,mac,kind),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX quarantine_advice_state ON quarantine_advice(state);
-- Acting without a person: which kinds of threat (empty means off), how, for how many hours,
-- how many clients a day, and since when. Older threats are left to a person.
ALTER TABLE quarantine_settings ADD COLUMN auto TEXT NOT NULL DEFAULT '';
ALTER TABLE quarantine_settings ADD COLUMN auto_method TEXT NOT NULL DEFAULT 'vlan';
ALTER TABLE quarantine_settings ADD COLUMN auto_hours INTEGER NOT NULL DEFAULT 24;
ALTER TABLE quarantine_settings ADD COLUMN auto_limit INTEGER NOT NULL DEFAULT 3;
ALTER TABLE quarantine_settings ADD COLUMN auto_since BIGINT;
ALTER TABLE quarantine_settings ADD COLUMN auto_actor TEXT;
-- IP and MAC addresses that Stratum leaves alone whatever happens, separated by spaces.
ALTER TABLE quarantine_settings ADD COLUMN auto_never TEXT NOT NULL DEFAULT ''
