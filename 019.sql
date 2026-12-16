CREATE TABLE config_policies (
 tenant TEXT NOT NULL, site TEXT NOT NULL, templates TEXT NOT NULL,
 PRIMARY KEY(tenant, site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
