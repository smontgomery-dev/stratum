-- Security alerts that an administrator dismissed (security_alerts.py): the red mark in
-- the menu goes, the finding itself stays on its page. item: the page's own id of it.
-- severity: how serious it was then, so that it returns when it gets worse.
CREATE TABLE security_dismissed (
 tenant TEXT NOT NULL, site TEXT NOT NULL, page TEXT NOT NULL, item TEXT NOT NULL,
 severity TEXT NOT NULL, actor TEXT NOT NULL, stamp BIGINT NOT NULL, until BIGINT NOT NULL,
 PRIMARY KEY(tenant,site,page,item),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
