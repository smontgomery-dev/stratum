CREATE TABLE app_events (
 id TEXT PRIMARY KEY, stamp BIGINT NOT NULL, service TEXT NOT NULL, level TEXT NOT NULL,
 event TEXT NOT NULL, category TEXT NOT NULL, message TEXT NOT NULL, detail TEXT NOT NULL,
 request_id TEXT, actor TEXT, tenant TEXT
);
CREATE INDEX app_events_recent ON app_events(stamp);
CREATE INDEX app_events_level ON app_events(level,stamp);
CREATE TABLE syslog_messages (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, device TEXT,
 stamp BIGINT NOT NULL, sent TEXT, source TEXT NOT NULL, host TEXT,
 facility INTEGER, severity INTEGER NOT NULL, tag TEXT, kind TEXT NOT NULL, subject TEXT,
 message TEXT NOT NULL, transport TEXT NOT NULL, via TEXT NOT NULL,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX syslog_scope ON syslog_messages(tenant,site,stamp);
CREATE INDEX syslog_device ON syslog_messages(device,stamp);
CREATE INDEX syslog_kind ON syslog_messages(tenant,kind,stamp);
CREATE TABLE syslog_senders (
 receiver TEXT NOT NULL, source TEXT NOT NULL, tenant TEXT, site TEXT,
 first_seen BIGINT NOT NULL, last_seen BIGINT NOT NULL, count BIGINT NOT NULL, host TEXT,
 PRIMARY KEY(receiver,source)
);
CREATE TABLE syslog_receivers (
 name TEXT PRIMARY KEY, tenant TEXT, site TEXT, status TEXT NOT NULL, updated BIGINT NOT NULL
)
;
CREATE TABLE snmp_credentials (
 tenant TEXT NOT NULL, site TEXT NOT NULL, username TEXT NOT NULL, auth TEXT NOT NULL,
 priv TEXT NOT NULL, secret TEXT NOT NULL, updated BIGINT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
