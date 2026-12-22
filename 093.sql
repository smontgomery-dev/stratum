-- Getting started guide (setup_guide.py): what an organization's administrators
-- skipped or hid. Which steps are done is read from the organization itself.
CREATE TABLE setup_guides (
 tenant TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
 skipped TEXT NOT NULL DEFAULT '[]',
 hidden INTEGER NOT NULL DEFAULT 0,
 updated BIGINT NOT NULL,
 actor TEXT NOT NULL
)
