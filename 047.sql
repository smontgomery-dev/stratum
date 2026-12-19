CREATE TABLE config_saves (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 state TEXT NOT NULL, actor TEXT NOT NULL, requested BIGINT NOT NULL,
 finished BIGINT, reason TEXT
)
