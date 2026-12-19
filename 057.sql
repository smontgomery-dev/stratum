CREATE TABLE lan_ai (
 id INTEGER PRIMARY KEY CHECK (id=1),
 url TEXT NOT NULL,
 api TEXT NOT NULL CHECK (api IN ('ollama','openai','openwebui')),
 model TEXT NOT NULL,
 secret TEXT,
 ca TEXT,
 timeout INTEGER NOT NULL,
 enabled INTEGER NOT NULL,
 revision TEXT NOT NULL,
 updated BIGINT NOT NULL,
 actor TEXT NOT NULL
);
ALTER TABLE ai_reports ADD COLUMN task TEXT NOT NULL DEFAULT 'review';
ALTER TABLE ai_reports ADD COLUMN lan_revision TEXT
