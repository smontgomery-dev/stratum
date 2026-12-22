CREATE TABLE baselines (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 name TEXT NOT NULL, everywhere INTEGER NOT NULL DEFAULT 0,
 platforms TEXT NOT NULL DEFAULT '[]', checks TEXT NOT NULL DEFAULT '{}', lines TEXT NOT NULL DEFAULT '[]',
 edited BIGINT NOT NULL DEFAULT 0, editor TEXT
);
CREATE INDEX baselines_tenant ON baselines(tenant);
CREATE TABLE baseline_sites (
 baseline TEXT NOT NULL REFERENCES baselines(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, site TEXT NOT NULL,
 PRIMARY KEY(baseline,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE compliance_results (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 version TEXT NOT NULL, digest TEXT NOT NULL, rules TEXT NOT NULL,
 results TEXT NOT NULL, stamp BIGINT NOT NULL
);
CREATE TABLE compliance_exceptions (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 baseline TEXT NOT NULL REFERENCES baselines(id) ON DELETE CASCADE,
 item TEXT NOT NULL, reason TEXT NOT NULL, author TEXT NOT NULL, stamp BIGINT NOT NULL,
 PRIMARY KEY(device,baseline,item)
);
INSERT INTO baselines(id,tenant,name,checks)
 SELECT 'site-' || (SELECT COUNT(*) FROM config_policies o WHERE o.tenant<p.tenant OR (o.tenant=p.tenant AND o.site<=p.site)),
 p.tenant,p.site,p.templates FROM config_policies p WHERE p.templates<>'[]';
INSERT INTO baseline_sites(baseline,tenant,site)
 SELECT b.id,p.tenant,p.site FROM config_policies p JOIN baselines b ON b.tenant=p.tenant AND b.name=p.site;
DROP TABLE config_policies;
