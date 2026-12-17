CREATE TABLE ha_epoch (
    id INTEGER PRIMARY KEY CHECK(id=1),
    holder TEXT,
    identity_data TEXT
);
CREATE TABLE ha_lease (
    id INTEGER PRIMARY KEY CHECK(id=1),
    node TEXT,
    holder TEXT,
    expires BIGINT NOT NULL
);
INSERT INTO ha_epoch(id) VALUES(1);
INSERT INTO ha_lease(id,expires) VALUES(1,0);
