CREATE TABLE capacity_days (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('uplink','poe')),
 subject TEXT NOT NULL, day BIGINT NOT NULL,
 used DOUBLE PRECISION NOT NULL, size DOUBLE PRECISION,
 PRIMARY KEY (device,kind,subject,day)
);
CREATE TABLE capacity_forecasts (
 source TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('uplink','poe','dhcp')),
 subject TEXT NOT NULL, detail TEXT,
 state TEXT NOT NULL CHECK(state IN ('full','filling','growing','steady','learning')),
 used DOUBLE PRECISION NOT NULL, size DOUBLE PRECISION NOT NULL, full_level DOUBLE PRECISION NOT NULL,
 per_day DOUBLE PRECISION NOT NULL DEFAULT 0,
 full_at BIGINT, early BIGINT, late BIGINT,
 since BIGINT NOT NULL, days INTEGER NOT NULL, changed BIGINT, updated BIGINT NOT NULL,
 PRIMARY KEY (source,kind,subject)
)
