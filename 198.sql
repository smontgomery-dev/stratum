-- The VXLAN fabric (fabric.py). One row for each Nexus that is part of one. state is what
-- its last fabric reading said (tunnel endpoint, peers, VNIs, EVPN neighbors) and config
-- its networks and tenants, both as JSON of normalized fields, never device text. found:
-- since when each problem of this switch is seen, so a difference between two switches
-- becomes an issue only when it lasts.
CREATE TABLE fabric_state (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 stamp BIGINT NOT NULL, state TEXT NOT NULL,
 config TEXT, config_at BIGINT, found TEXT NOT NULL
)
