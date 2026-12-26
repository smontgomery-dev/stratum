-- Security, Intrusion detection: a ready-made choice of rules per site and findings in
-- plain words (intrusion.py, intrusion_words.py).
-- preset: 1 only clear threats, 2 recommended, 3 everything.
ALTER TABLE intrusion_sites ADD COLUMN preset INTEGER NOT NULL DEFAULT 2;
-- grade: the first preset that shows this match. topic: what it means (intrusion_words).
-- handled: an administrator dealt with everything up to this time.
ALTER TABLE intrusion_matches ADD COLUMN grade INTEGER NOT NULL DEFAULT 2;
ALTER TABLE intrusion_matches ADD COLUMN topic TEXT NOT NULL DEFAULT 'other';
ALTER TABLE intrusion_matches ADD COLUMN handled BIGINT NOT NULL DEFAULT 0;
UPDATE intrusion_matches SET grade=3 WHERE severity='low';
UPDATE intrusion_matches SET grade=1,topic='test' WHERE sid=999998;
UPDATE intrusion_matches SET grade=1,topic='own:'||sid WHERE sid BETWEEN 1000000 AND 1999999
