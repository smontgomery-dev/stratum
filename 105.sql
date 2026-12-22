-- Change approvals (approvals.py): a second administrator signs off port and
-- configuration changes. payload is encrypted: it holds descriptions and lines.
CREATE TABLE approval_policies (
 tenant TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
 required INTEGER NOT NULL DEFAULT 0,
 actor TEXT NOT NULL,
 updated BIGINT NOT NULL
);
CREATE TABLE change_requests (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 site TEXT, device TEXT REFERENCES devices(id) ON DELETE SET NULL,
 kind TEXT NOT NULL, state TEXT NOT NULL,
 actor TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', created BIGINT NOT NULL, expires BIGINT NOT NULL,
 target TEXT NOT NULL DEFAULT '', fingerprint TEXT NOT NULL, payload TEXT NOT NULL,
 decided_by TEXT, decided BIGINT, note TEXT NOT NULL DEFAULT '',
 ref TEXT, result TEXT NOT NULL DEFAULT '', finished BIGINT,
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX change_requests_list ON change_requests(tenant,created);
CREATE INDEX change_requests_state ON change_requests(state,device);
CREATE UNIQUE INDEX change_requests_open ON change_requests(tenant,kind,target) WHERE state='pending'
