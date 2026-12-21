-- 據點覆寫的間隔與請求逾時（秒）；沒有列代表沿用全域設定。key 與 settings 的鍵相同，另有 request_timeout_secs
CREATE TABLE site_overrides (
    site_id BIGINT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    key     TEXT NOT NULL,
    secs    INTEGER NOT NULL CHECK (secs > 0),
    PRIMARY KEY (site_id, key)
);

-- 最近一次報到下發的間隔：各據點可以不同，離線要依每台自己的間隔判斷
ALTER TABLE devices ADD COLUMN checkin_secs INTEGER NOT NULL DEFAULT 60;
UPDATE devices SET checkin_secs = LEAST(604800, GREATEST(30, (s.value #>> '{}')::numeric))::int
FROM settings s
WHERE s.key = 'checkin_interval_secs' AND s.value #>> '{}' ~ '^[0-9]{1,9}$';

-- 在線：最近 3 個報到間隔內報到過。所有頁面與指標都用這個判斷
CREATE FUNCTION device_online(last_seen TIMESTAMPTZ, checkin_secs INTEGER) RETURNS BOOLEAN
    LANGUAGE sql STABLE AS $$
    SELECT coalesce(last_seen > now() - make_interval(secs => 3 * checkin_secs), false)
$$;
