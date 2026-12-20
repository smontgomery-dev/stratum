-- External database with an onboard fallback (dbfailover.py, docs/database.md).
-- One row naming this installation, so a database prepared for one installation
-- is never taken over by another.
CREATE TABLE installation (
    id TEXT PRIMARY KEY,
    created BIGINT NOT NULL
);
-- History copied back from the onboard fallback after an outage, one row per
-- batch, so a batch interrupted after its commit is never copied twice.
CREATE TABLE fallback_replays (
    id TEXT PRIMARY KEY,
    stamp BIGINT NOT NULL
)
