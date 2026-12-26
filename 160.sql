-- Network > Call quality (call_quality.py): voice and video calls that a connector
-- measured in the copy of the firewall's traffic (packet_probe.CallMeter).
CREATE TABLE call_sites (
 tenant TEXT NOT NULL, site TEXT NOT NULL, enabled SMALLINT NOT NULL DEFAULT 0,
 changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- One call of one client. peer: the service (teams, zoom, ...) or the other address, which
-- is what keeps its streams together. due: 1 while minutes came that are not judged yet.
-- detail: what was seen around it at the time, as JSON.
CREATE TABLE calls (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 client TEXT NOT NULL, peer TEXT NOT NULL, far TEXT NOT NULL, port INTEGER NOT NULL,
 started BIGINT NOT NULL, last_at BIGINT NOT NULL,
 audio SMALLINT NOT NULL DEFAULT 0, video SMALLINT NOT NULL DEFAULT 0,
 packets BIGINT NOT NULL DEFAULT 0,
 verdict TEXT NOT NULL DEFAULT 'unknown', cause TEXT NOT NULL DEFAULT '',
 detail TEXT NOT NULL DEFAULT '{}', due SMALLINT NOT NULL DEFAULT 1,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX calls_seen ON calls(tenant,site,last_at);
CREATE INDEX calls_client ON calls(tenant,site,client,last_at);
CREATE INDEX calls_due ON calls(due,last_at);
CREATE INDEX calls_age ON calls(last_at);
-- way: out is from the client, in is to it. jitter in hundredths of a millisecond per
-- step. gap in milliseconds. state: 0 good, 1 fair, 2 poor, NULL not judged.
CREATE TABLE call_minutes (
 call_id TEXT NOT NULL REFERENCES calls(id) ON DELETE CASCADE,
 at BIGINT NOT NULL, way TEXT NOT NULL, media TEXT NOT NULL,
 packets BIGINT NOT NULL, lost BIGINT NOT NULL, jitter BIGINT,
 cuts INTEGER NOT NULL, gap INTEGER NOT NULL, missed SMALLINT NOT NULL,
 state SMALLINT,
 PRIMARY KEY(call_id,at,way,media)
)
