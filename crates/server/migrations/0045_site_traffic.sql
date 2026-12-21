-- 每小時各據點、各類別的流量。site_id 0 代表未對應據點；不設外鍵，刪除據點後歷史仍在總計裡
CREATE TABLE site_traffic (
    hour      TIMESTAMPTZ NOT NULL,
    site_id   BIGINT NOT NULL,
    kind      TEXT NOT NULL,
    requests  BIGINT NOT NULL,
    bytes_in  BIGINT NOT NULL,
    bytes_out BIGINT NOT NULL,
    PRIMARY KEY (hour, site_id, kind)
);
CREATE INDEX site_traffic_site_idx ON site_traffic (site_id, hour);

-- 每小時各據點的尖峰：該小時內流量最大的 5 分鐘的位元組數。report 不含套件與快取通訊
CREATE TABLE site_link (
    hour            TIMESTAMPTZ NOT NULL,
    site_id         BIGINT NOT NULL,
    peak_in         BIGINT NOT NULL DEFAULT 0,
    peak_out        BIGINT NOT NULL DEFAULT 0,
    peak_report_in  BIGINT NOT NULL DEFAULT 0,
    peak_report_out BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, site_id)
);
CREATE INDEX site_link_site_idx ON site_link (site_id, hour);

-- 分點對總部的線路頻寬（選填，只用來計算使用率）
ALTER TABLE sites
    ADD COLUMN link_up_mbps   INTEGER CHECK (link_up_mbps > 0),
    ADD COLUMN link_down_mbps INTEGER CHECK (link_down_mbps > 0);
