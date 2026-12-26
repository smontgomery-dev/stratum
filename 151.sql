-- Overview, Incidents (incidents.py): what happened together at a site, as one record with
-- a status and notes. The sources keep their own rows. What an incident shows is copied,
-- because most sources forget sooner.
-- ended: when the last of it was over, empty while something goes on.
-- raised: when it became serious after it had begun as less.
CREATE TABLE incidents (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('open','acknowledged','resolved')),
 severity TEXT NOT NULL CHECK(severity IN ('high','medium','low')),
 title TEXT NOT NULL, events INTEGER NOT NULL DEFAULT 0,
 started BIGINT NOT NULL, last_at BIGINT NOT NULL, ended BIGINT,
 created BIGINT NOT NULL, raised BIGINT, decided BIGINT, decided_by TEXT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX incidents_scope ON incidents(tenant,site,last_at);
CREATE INDEX incidents_age ON incidents(last_at);
-- source and ref name the finding where it comes from. live: it still goes on.
-- why: how it was linked to this incident, as JSON. device has no reference, so that an
-- incident still names a device that was removed.
CREATE TABLE incident_events (
 id TEXT PRIMARY KEY,
 incident TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, site TEXT NOT NULL, source TEXT NOT NULL, ref TEXT NOT NULL,
 at BIGINT NOT NULL, last BIGINT NOT NULL, ended BIGINT, live SMALLINT NOT NULL DEFAULT 0,
 severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
 ip TEXT, mac TEXT, device TEXT, device_name TEXT NOT NULL DEFAULT '',
 port TEXT NOT NULL DEFAULT '', page TEXT NOT NULL DEFAULT '', why TEXT NOT NULL,
 UNIQUE(tenant,site,source,ref,at),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX incident_events_incident ON incident_events(incident,at);
-- Notes, and what was done with the incident. No actor: Stratum itself.
CREATE TABLE incident_log (
 id TEXT PRIMARY KEY,
 incident TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
 at BIGINT NOT NULL, actor TEXT, action TEXT NOT NULL, body TEXT NOT NULL DEFAULT ''
);
CREATE INDEX incident_log_incident ON incident_log(incident,at);
-- One turn per organization at a time, whichever worker takes it. since: nothing that
-- began before this is made into an incident. full_at and slow_at: the last turn that
-- read two days, and the last that asked the sources with many rows.
CREATE TABLE incident_turns (
 tenant TEXT PRIMARY KEY, due BIGINT NOT NULL, since BIGINT NOT NULL,
 full_at BIGINT NOT NULL DEFAULT 0, slow_at BIGINT NOT NULL DEFAULT 0
)
