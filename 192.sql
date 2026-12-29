-- Stratum Flare's trial at a site (flare_known.py): until then its firewall gets an empty
-- list, and the page shows what would have been blocked. Sites that block today go on.
ALTER TABLE flare_sites ADD COLUMN trial BIGINT NOT NULL DEFAULT 0
