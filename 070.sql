ALTER TABLE console_access ADD COLUMN expires BIGINT;
UPDATE console_access SET expires = stamp + 2592000 WHERE expires IS NULL
