-- Security › Segmentation (segmentation.py). What a network is for, where a person said so,
-- and connections between two networks that are meant to be open. mark: what was open then.
CREATE TABLE segment_roles (
 tenant TEXT NOT NULL, site TEXT NOT NULL, prefix TEXT NOT NULL,
 role TEXT NOT NULL, updated BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY (tenant,site,prefix),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE TABLE segment_accepted (
 tenant TEXT NOT NULL, site TEXT NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL,
 mark TEXT NOT NULL, note TEXT NOT NULL, updated BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY (tenant,site,source,target),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
