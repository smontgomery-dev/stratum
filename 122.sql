-- Client VPN (vpn_clients.py): who is and was connected to a firewall's remote access VPN.
-- source is the polled firewall (devices.id) or a firewall that only sends logs
-- (firewalls.id). who is the user name for comparing. ended is 0 while connected. polled
-- is 1 once the firewall's own list showed the session, exact is 0 when it had begun
-- before Stratum first saw it and nothing told since when.
CREATE TABLE vpn_sessions (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, source TEXT NOT NULL,
 device TEXT REFERENCES devices(id) ON DELETE CASCADE,
 username TEXT NOT NULL DEFAULT '', who TEXT NOT NULL DEFAULT '',
 ip TEXT NOT NULL DEFAULT '', public_ip TEXT NOT NULL DEFAULT '',
 computer TEXT, os TEXT, client TEXT, grp TEXT, kind TEXT,
 polled INTEGER NOT NULL DEFAULT 0, started BIGINT NOT NULL, exact INTEGER NOT NULL DEFAULT 1,
 seen BIGINT NOT NULL, ended BIGINT NOT NULL DEFAULT 0, reason TEXT,
 in_bytes BIGINT, out_bytes BIGINT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX vpn_sessions_scope ON vpn_sessions(tenant,site,ended);
CREATE INDEX vpn_sessions_source ON vpn_sessions(source,ended);
CREATE INDEX vpn_sessions_who ON vpn_sessions(tenant,who);
CREATE INDEX vpn_sessions_ip ON vpn_sessions(tenant,ip);
CREATE INDEX vpn_sessions_seen ON vpn_sessions(seen);
CREATE TABLE vpn_reads (
 source TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 device TEXT REFERENCES devices(id) ON DELETE CASCADE,
 method TEXT NOT NULL DEFAULT '', state TEXT NOT NULL DEFAULT '',
 checked BIGINT NOT NULL DEFAULT 0, stamp BIGINT NOT NULL DEFAULT 0,
 logged BIGINT NOT NULL DEFAULT 0,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
