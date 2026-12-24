-- Whether administrators may change the Wi-Fi of a wireless controller from Stratum
-- (wireless_config.py). Without a row Stratum only reads it.
CREATE TABLE wifi_access (
 device TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 config INTEGER NOT NULL DEFAULT 0,
 actor TEXT NOT NULL, stamp BIGINT NOT NULL
)
