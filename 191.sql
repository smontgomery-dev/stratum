-- The threat level of each address in Stratum Flare's database (flare_known.py), worked
-- out with every round. grade: 1 low, 2 medium, 3 high. lists: the other threat lists that
-- name it, a line each.
CREATE TABLE flare_grades (
 address TEXT PRIMARY KEY, grade BIGINT NOT NULL CHECK(grade BETWEEN 1 AND 3),
 lists TEXT NOT NULL DEFAULT ''
);
INSERT INTO flare_grades(address,grade)
SELECT address,CASE WHEN MAX(seen)>=3 THEN 3 WHEN MAX(seen)=2 THEN 2 ELSE 1 END
FROM flare_reports GROUP BY address
