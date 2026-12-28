-- Plugins (plugins.py): features that an organization adds to its site connectors.
-- everywhere: at every site, also those added later. A row in plugin_sites wins over it.
CREATE TABLE plugins (
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 plugin TEXT NOT NULL, everywhere SMALLINT NOT NULL DEFAULT 0,
 changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,plugin)
);
CREATE TABLE plugin_sites (
 tenant TEXT NOT NULL, plugin TEXT NOT NULL, site TEXT NOT NULL,
 enabled SMALLINT NOT NULL, changed BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY(tenant,plugin,site),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
-- Sites that already have decoys keep them, with their settings.
INSERT INTO plugin_sites(tenant,plugin,site,enabled,changed,actor)
SELECT tenant,'deception',site,1,changed,actor FROM decoy_sites
