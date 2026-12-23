CREATE TABLE device_assets (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 purchased TEXT, warranty TEXT, warranty_end TEXT, note TEXT,
 serial TEXT, updated BIGINT NOT NULL, actor TEXT NOT NULL
);
CREATE TABLE hardware_dates (
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 model TEXT NOT NULL,
 sale TEXT, security TEXT, support TEXT, source TEXT,
 updated BIGINT NOT NULL, actor TEXT NOT NULL,
 PRIMARY KEY (tenant,model)
);
CREATE TABLE support_contracts (
 id TEXT PRIMARY KEY,
 tenant TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
 name TEXT NOT NULL, vendor TEXT, number TEXT, note TEXT,
 starts TEXT, ends TEXT NOT NULL,
 renews INTEGER NOT NULL DEFAULT 0, notice INTEGER NOT NULL DEFAULT 90,
 updated BIGINT NOT NULL, actor TEXT NOT NULL,
 UNIQUE (tenant,name)
);
CREATE TABLE contract_devices (
 contract TEXT NOT NULL REFERENCES support_contracts(id) ON DELETE CASCADE,
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 serial TEXT,
 PRIMARY KEY (contract,device)
);
CREATE INDEX contract_devices_device ON contract_devices(device)
