-- A device that an administrator marked as offline (offline.py): not polled, no issues,
-- no alerts and left out of health counts until it is turned on again.
ALTER TABLE devices ADD COLUMN offline_at BIGINT;
ALTER TABLE devices ADD COLUMN offline_by TEXT;
ALTER TABLE devices ADD COLUMN offline_note TEXT;
