-- Authentication: RADIUS accounting, sign-in logs and RADIUS server checks
-- (radius_auth.py, radius_logs.py, radius_collector.py).
CREATE TABLE radius_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled SMALLINT NOT NULL DEFAULT 0,
 port INTEGER NOT NULL DEFAULT 1813, secret TEXT NOT NULL,
 changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- A RADIUS server of a site. Its syslog lines are read as sign-in logs, and the
-- connector can ask it whether it answers (probe: off, status or login). ms is the
-- last answer time in milliseconds, and cert is what its certificate said, as JSON.
-- last_line is when any syslog line of it arrived, last_log when one was understood.
CREATE TABLE radius_servers (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 name TEXT NOT NULL, address TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'other',
 port INTEGER NOT NULL DEFAULT 1812, probe TEXT NOT NULL DEFAULT 'off',
 certificate SMALLINT NOT NULL DEFAULT 0, created BIGINT NOT NULL, actor TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT '', checked BIGINT NOT NULL DEFAULT 0, since BIGINT NOT NULL DEFAULT 0,
 ms INTEGER, fails INTEGER NOT NULL DEFAULT 0, problem TEXT NOT NULL DEFAULT '',
 cert TEXT NOT NULL DEFAULT '{}', cert_checked BIGINT NOT NULL DEFAULT 0,
 cert_problem TEXT NOT NULL DEFAULT '',
 last_line BIGINT NOT NULL DEFAULT 0, last_log BIGINT NOT NULL DEFAULT 0,
 last_accounting BIGINT NOT NULL DEFAULT 0,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE UNIQUE INDEX radius_servers_address ON radius_servers(tenant,site,address);
CREATE TABLE radius_receivers (
 connector TEXT PRIMARY KEY, status TEXT NOT NULL, updated BIGINT NOT NULL
);
-- Answers of a server per 5 minutes, in milliseconds.
CREATE TABLE radius_checks (
 server TEXT NOT NULL, bucket BIGINT NOT NULL,
 sent INTEGER NOT NULL DEFAULT 0, answered INTEGER NOT NULL DEFAULT 0,
 ms_sum BIGINT NOT NULL DEFAULT 0, ms_max INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(server,bucket)
);
CREATE INDEX radius_checks_age ON radius_checks(bucket);
-- One row per session a switch, controller or access point accounted for. who is
-- the user name in lower case without its domain. ended is 0 while it is open.
CREATE TABLE radius_sessions (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 nas TEXT NOT NULL, session TEXT NOT NULL,
 who TEXT NOT NULL DEFAULT '', user_name TEXT NOT NULL DEFAULT '',
 mac TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', ip6 TEXT NOT NULL DEFAULT '',
 nas_name TEXT NOT NULL DEFAULT '', port TEXT NOT NULL DEFAULT '',
 medium TEXT NOT NULL DEFAULT '', ssid TEXT NOT NULL DEFAULT '', ap TEXT NOT NULL DEFAULT '',
 vlan TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '',
 role TEXT NOT NULL DEFAULT '', profile TEXT NOT NULL DEFAULT '',
 started BIGINT NOT NULL, updated BIGINT NOT NULL, ended BIGINT NOT NULL DEFAULT 0,
 seconds BIGINT NOT NULL DEFAULT 0, rx BIGINT NOT NULL DEFAULT 0, tx BIGINT NOT NULL DEFAULT 0,
 cause TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '',
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE UNIQUE INDEX radius_sessions_key ON radius_sessions(tenant,site,nas,session);
CREATE INDEX radius_sessions_open ON radius_sessions(tenant,site,ended,updated);
CREATE INDEX radius_sessions_who ON radius_sessions(tenant,who,started);
CREATE INDEX radius_sessions_mac ON radius_sessions(tenant,mac,started);
CREATE INDEX radius_sessions_ip ON radius_sessions(tenant,ip,started);
CREATE INDEX radius_sessions_age ON radius_sessions(updated);
-- Sign-ins that passed or failed, folded per 10 minutes: the same user, device,
-- switch port, reason and server make one row with a count.
CREATE TABLE radius_events (
 tenant TEXT NOT NULL, site TEXT NOT NULL, bucket BIGINT NOT NULL, outcome TEXT NOT NULL,
 who TEXT NOT NULL, mac TEXT NOT NULL, nas TEXT NOT NULL, port TEXT NOT NULL,
 reason TEXT NOT NULL, server TEXT NOT NULL,
 user_name TEXT NOT NULL DEFAULT '', nas_name TEXT NOT NULL DEFAULT '',
 method TEXT NOT NULL DEFAULT '', protocol TEXT NOT NULL DEFAULT '',
 detail TEXT NOT NULL DEFAULT '', policy TEXT NOT NULL DEFAULT '',
 origin TEXT NOT NULL DEFAULT '',
 hits INTEGER NOT NULL DEFAULT 1, seen_first BIGINT NOT NULL, seen_last BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,bucket,outcome,who,mac,nas,port,reason,server),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX radius_events_who ON radius_events(tenant,who,bucket);
CREATE INDEX radius_events_mac ON radius_events(tenant,mac,bucket);
CREATE INDEX radius_events_age ON radius_events(bucket);
-- Certificates devices signed in with, as far as the RADIUS server's log names them.
CREATE TABLE radius_certificates (
 tenant TEXT NOT NULL, site TEXT NOT NULL, subject TEXT NOT NULL, serial TEXT NOT NULL DEFAULT '',
 issuer TEXT NOT NULL DEFAULT '', who TEXT NOT NULL DEFAULT '', user_name TEXT NOT NULL DEFAULT '',
 mac TEXT NOT NULL DEFAULT '', expires BIGINT NOT NULL, seen BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,subject,serial),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- A switch said a RADIUS server stopped answering it. ended is 0 until it says the
-- server answers again. An empty server means every server of the switch.
CREATE TABLE radius_outages (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 server TEXT NOT NULL, device TEXT NOT NULL, device_name TEXT NOT NULL DEFAULT '',
 started BIGINT NOT NULL, ended BIGINT NOT NULL DEFAULT 0,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX radius_outages_site ON radius_outages(tenant,site,started)
