-- 維護時段第一期：時間規則、套用的群組，派送與遠端指令等時段
CREATE TABLE maintenance_windows (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    revision       INT NOT NULL DEFAULT 1,
    -- protocol::maintenance::Rule 的陣列
    rules          JSONB NOT NULL,
    -- 軟體派送要等時段
    applies_deploy BOOLEAN NOT NULL DEFAULT true,
    -- 等了這麼多天都沒在時段內開機就不再等；NULL 是一直等
    give_up_days   INT CHECK (give_up_days BETWEEN 7 AND 90),
    created_by     TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 一個群組最多屬於一個維護時段（和更新原則相同）
CREATE TABLE maintenance_window_groups (
    group_id   BIGINT PRIMARY KEY REFERENCES device_groups(id) ON DELETE RESTRICT,
    window_id  BIGINT NOT NULL REFERENCES maintenance_windows(id) ON DELETE CASCADE
);
CREATE INDEX maintenance_window_groups_window_idx ON maintenance_window_groups (window_id);

CREATE TABLE maintenance_state (generation BIGINT NOT NULL);
INSERT INTO maintenance_state VALUES (0);

-- 緊急派送：不等維護時段
ALTER TABLE deployments ADD COLUMN ignore_maintenance BOOLEAN NOT NULL DEFAULT false;
-- 等到維護時段再執行（重新開機、關機、腳本）
ALTER TABLE command_runs ADD COLUMN wait_window BOOLEAN NOT NULL DEFAULT false;

-- Agent 回報的時區差（分鐘）；NULL：舊版 Agent，不認得維護時段，由伺服器把關
ALTER TABLE devices ADD COLUMN utc_offset_minutes INT;
-- 最後一次在維護時段內報到的時間
ALTER TABLE devices ADD COLUMN last_window_at TIMESTAMPTZ;
