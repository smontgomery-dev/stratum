CREATE TABLE vpc_changes (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    site TEXT NOT NULL,
    actor TEXT NOT NULL,
    created BIGINT NOT NULL,
    deadline BIGINT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    plan TEXT NOT NULL,
    digest TEXT NOT NULL,
    domain_id INTEGER NOT NULL,
    left_state TEXT NOT NULL,
    right_state TEXT NOT NULL,
    FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE
);
CREATE INDEX vpc_timers ON vpc_changes(status, deadline);
CREATE INDEX vpc_history ON vpc_changes(tenant, site, created);
CREATE TABLE vpc_locks (
    device TEXT PRIMARY KEY REFERENCES devices(id),
    change_id TEXT NOT NULL REFERENCES vpc_changes(id)
);
CREATE UNIQUE INDEX vpc_active_domain ON vpc_changes(tenant, site, domain_id) WHERE status IN ('queued','applying','pending','confirming','committing','reverting','uncertain');
