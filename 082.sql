CREATE TABLE site_diagrams (
 tenant TEXT NOT NULL, site TEXT NOT NULL,
 revision BIGINT NOT NULL, layout TEXT NOT NULL,
 updated BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY (tenant,site),
 FOREIGN KEY (tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE ON DELETE CASCADE
)
