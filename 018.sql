CREATE TABLE firmware_targets (
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 platform TEXT NOT NULL, version TEXT NOT NULL, PRIMARY KEY(tenant,platform)
);
