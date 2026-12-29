-- UniFi sites whose gateway blocks Stratum Flare's list (flare_unifi.py).
-- The Network app reads a list from an address once a day at most, so an administrator lets
-- Stratum write the addresses into a list of its own through the UniFi API.
-- One console can hold UniFi sites of several Stratum sites, and one confirmation is for one
-- of them. place, label: the UniFi site, its id and name. site: the Stratum site whose
-- addresses it gets. sum: which addresses it has, "off" while Flare is off at the site and
-- nothing of it is in UniFi. asked: the poll that renews it is under way. stopped: UniFi
-- refused, or somebody deleted the list or its policies there.
CREATE TABLE flare_unifi (
 device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 place TEXT NOT NULL, label TEXT NOT NULL,
 tenant TEXT NOT NULL, site TEXT NOT NULL, created BIGINT NOT NULL, actor TEXT NOT NULL,
 sum TEXT NOT NULL, items BIGINT NOT NULL, written BIGINT NOT NULL,
 tried BIGINT NOT NULL, asked BIGINT, error TEXT, stopped SMALLINT NOT NULL DEFAULT 0,
 PRIMARY KEY(device,place),
 FOREIGN KEY(tenant,site) REFERENCES sites(tenant,name) ON UPDATE CASCADE
)
