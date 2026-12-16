CREATE TABLE version_sites (
 version TEXT PRIMARY KEY REFERENCES config_versions(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, site TEXT NOT NULL, sequence_no BIGINT NOT NULL,
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
INSERT INTO version_sites(version,tenant,site,sequence_no)
 SELECT v.id,d.tenant,d.site,ROW_NUMBER() OVER(PARTITION BY d.id ORDER BY v.stamp,v.id)
 FROM config_versions v JOIN devices d ON d.id=v.device;
CREATE VIEW site_versions AS
 SELECT v.*,s.sequence_no,s.site,s.tenant FROM config_versions v
 JOIN version_sites s ON s.version=v.id
 JOIN devices d ON d.id=v.device AND d.site=s.site AND d.tenant=s.tenant;
