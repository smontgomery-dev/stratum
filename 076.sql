CREATE TABLE client_aliases (
 tenant TEXT NOT NULL, site TEXT NOT NULL, mac TEXT NOT NULL, name TEXT NOT NULL,
 updated BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY (tenant,site,mac)
)
