-- UniFi controllers whose gateway blocks Stratum Flare's list (flare_unifi.py).
-- The Network app reads a list from an address once a day at most, so an administrator lets
-- Stratum write the addresses into a list of its own through the UniFi API.
-- sum: which addresses it has. places: how many UniFi sites hold it. asked: the poll that
-- renews it is under way. stopped: somebody deleted the list or its policies in UniFi.
CREATE TABLE flare_unifi (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 tenant TEXT NOT NULL, created BIGINT NOT NULL, actor TEXT NOT NULL,
 sum TEXT NOT NULL, items BIGINT NOT NULL, places BIGINT NOT NULL, written BIGINT NOT NULL,
 tried BIGINT NOT NULL, asked BIGINT, error TEXT, stopped SMALLINT NOT NULL DEFAULT 0
)
