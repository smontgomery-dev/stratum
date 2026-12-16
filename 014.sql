CREATE TABLE discovery_scans (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    site TEXT NOT NULL,
    actor TEXT NOT NULL,
    secret TEXT,
    networks TEXT NOT NULL,
    platforms TEXT NOT NULL,
    created BIGINT NOT NULL,
    expires BIGINT NOT NULL,
    queued INTEGER NOT NULL DEFAULT 1,
    attempts INTEGER NOT NULL DEFAULT 0,
    remote_owner TEXT,
    lease_until BIGINT,
    finished BIGINT,
    outcome TEXT,
    scanned INTEGER,
    FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX scans_by_site ON discovery_scans(tenant,site,created);
CREATE TABLE discovery_found (
    scan TEXT NOT NULL REFERENCES discovery_scans(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    platform TEXT,
    status TEXT NOT NULL,
    reason TEXT,
    hostname TEXT,
    model TEXT,
    serial TEXT,
    release TEXT,
    device TEXT,
    PRIMARY KEY (scan,address)
)
