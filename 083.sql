-- Where a site is on the site map (places.py) when an administrator placed it by
-- hand. Empty means its position comes from the location text.
ALTER TABLE sites ADD COLUMN latitude DOUBLE PRECISION;
ALTER TABLE sites ADD COLUMN longitude DOUBLE PRECISION
