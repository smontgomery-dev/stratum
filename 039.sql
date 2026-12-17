CREATE TABLE unifi_actions (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    site TEXT NOT NULL,
    plan TEXT NOT NULL REFERENCES change_plans(id) ON DELETE CASCADE,
    console TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    device TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    port INTEGER,
    state TEXT NOT NULL,
    reason TEXT,
    actor TEXT NOT NULL,
    stamp BIGINT NOT NULL,
    finished BIGINT,
    lease TEXT,
    until_at BIGINT NOT NULL DEFAULT 0,
    remote_owner TEXT
);
CREATE INDEX unifi_action_queue ON unifi_actions(state,until_at);
CREATE INDEX unifi_action_plan ON unifi_actions(plan);
