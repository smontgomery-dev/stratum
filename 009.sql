CREATE TABLE remote_sites (
    tenant TEXT NOT NULL,
    site TEXT NOT NULL,
    PRIMARY KEY (tenant,site),
    FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE
);

CREATE TABLE site_connectors (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    site TEXT NOT NULL,
    name TEXT NOT NULL,
    code_hash TEXT UNIQUE,
    expires BIGINT NOT NULL,
    certificate TEXT UNIQUE,
    session_id TEXT,
    last_seen BIGINT,
    revoked BIGINT,
    FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX connectors_by_site ON site_connectors(tenant,site,revoked);
ALTER TABLE devices ADD COLUMN remote_owner TEXT;
CREATE INDEX remote_work ON devices(remote_owner,lease);
ALTER TABLE connection_checks ADD COLUMN tenant TEXT;
ALTER TABLE connection_checks ADD COLUMN site TEXT;
ALTER TABLE connection_checks ADD COLUMN remote_owner TEXT;
