-- Quarantine at a firewall (firewall_ban.py): method 'firewall' bans the client's IP
-- addresses on the site's FortiGate. undo then holds {"held": {address: VDOM}}. hold_job is
-- the check that keeps the ban in place, checked when it last answered. The table is rebuilt
-- to widen the method check.
CREATE TABLE quarantines_164 (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, site TEXT NOT NULL, mac TEXT NOT NULL,
 name TEXT NOT NULL DEFAULT '', hostname TEXT, ip TEXT,
 device TEXT REFERENCES devices(id) ON DELETE SET NULL, device_name TEXT NOT NULL,
 port TEXT NOT NULL DEFAULT '', member TEXT,
 method TEXT NOT NULL CHECK(method IN ('vlan','shut','block','firewall')), vlan INTEGER, slot TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('waiting','applying','active','releasing','released','failed','cancelled')),
 reason TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, created BIGINT NOT NULL,
 hours INTEGER, started BIGINT, ends BIGINT,
 released BIGINT, released_by TEXT, release_reason TEXT NOT NULL DEFAULT '',
 save INTEGER NOT NULL DEFAULT 0, restart_link INTEGER NOT NULL DEFAULT 0,
 undo TEXT NOT NULL DEFAULT '{}', job TEXT, link_job TEXT, request TEXT,
 result TEXT NOT NULL DEFAULT '', stuck INTEGER NOT NULL DEFAULT 0, tries INTEGER NOT NULL DEFAULT 0,
 watch TEXT, hold_job TEXT, checked BIGINT,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
INSERT INTO quarantines_164(id,tenant,site,mac,name,hostname,ip,device,device_name,port,member,method,vlan,slot,state,reason,actor,created,hours,started,ends,released,released_by,release_reason,save,restart_link,undo,job,link_job,request,result,stuck,tries,watch)
 SELECT id,tenant,site,mac,name,hostname,ip,device,device_name,port,member,method,vlan,slot,state,reason,actor,created,hours,started,ends,released,released_by,release_reason,save,restart_link,undo,job,link_job,request,result,stuck,tries,watch FROM quarantines;
DROP TABLE quarantines;
ALTER TABLE quarantines_164 RENAME TO quarantines;
CREATE INDEX quarantines_client ON quarantines(tenant,mac);
CREATE INDEX quarantines_state ON quarantines(state,ends);
CREATE UNIQUE INDEX quarantines_slot ON quarantines(slot)
 WHERE state IN ('waiting','applying','active','releasing');
-- Hold clients at this firewall. Off until an administrator turns it on (firewall_access.py).
ALTER TABLE firewall_access ADD COLUMN quarantine SMALLINT NOT NULL DEFAULT 0
