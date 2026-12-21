-- Agent 回報的連線品質（據點流量規格 §5.3）。slowest_ms 取最大值，其他累加
ALTER TABLE site_link
    ADD COLUMN reports         BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN reports_trouble BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN ok              BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN connect_failed  BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN timed_out       BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN interrupted     BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN server_busy     BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN offline         BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN slowest_ms      INTEGER NOT NULL DEFAULT 0;
