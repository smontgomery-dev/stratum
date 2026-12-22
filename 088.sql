CREATE TABLE user_pictures (
 username TEXT PRIMARY KEY REFERENCES users(name) ON DELETE CASCADE,
 mime TEXT NOT NULL CHECK(mime IN ('image/jpeg','image/png')),
 image TEXT NOT NULL,
 revision TEXT NOT NULL,
 updated BIGINT NOT NULL
);
