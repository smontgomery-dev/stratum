-- Putting a failed switch's ports back on its replacement (replacement.py), one row per
-- device: the newest swap. work holds the VLANs and ports to put back with their
-- outcome, and the links the old unit had. old_unit is its model, serial and address.
CREATE TABLE replacements (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 id TEXT NOT NULL, state TEXT NOT NULL, actor TEXT NOT NULL,
 created BIGINT NOT NULL, updated BIGINT NOT NULL, started BIGINT, finished BIGINT,
 version TEXT, backup BIGINT, platform TEXT NOT NULL, old_unit TEXT NOT NULL,
 work TEXT NOT NULL, job TEXT, note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX replacements_job ON replacements(job);
CREATE INDEX replacements_state ON replacements(state)
