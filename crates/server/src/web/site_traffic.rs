//! 據點流量頁（據點流量規格 §6）。只限平台管理員。

use std::collections::BTreeMap;

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use serde::Deserialize;
use time::{Duration, OffsetDateTime, UtcOffset};

use super::auth::{AdminSession, Nav, platform};
use super::chart::{self, LineChart};
use super::devices::db_error;
use super::packages::human_size;
use super::{fmt_time, not_found, render};
use crate::AppState;
use crate::traffic::{Kind, SLOT_SECS, UNMAPPED};

/// 可選的期間（小時, 顯示文字）
const RANGES: [(i64, &str); 4] = [
    (24, "24 小時"),
    (7 * 24, "7 天"),
    (30 * 24, "30 天"),
    (90 * 24, "90 天"),
];
/// 到這個期間為止每小時一點，更長的每天一點
const HOURLY_UP_TO: i64 = 7 * 24;

/// 回報流量尖峰佔線路頻寬的比例（%）：低於它不需要分點中繼。
/// 兩個門檻都是起始值，累積現場數據後再調整
const RELAY_NOT_NEEDED: f64 = 5.0;
/// 高於它才值得評估分點中繼
const RELAY_WORTH: f64 = 20.0;
/// 至少要有幾天的資料才下結論
const RELAY_MIN_DAYS: i64 = 7;

/// 5 分鐘的位元組數換算成 Mbps
pub fn peak_mbps(bytes: i64) -> f64 {
    bytes as f64 * 8.0 / SLOT_SECS as f64 / 1e6
}

/// bps 換成易讀的速率（十進位，和線路頻寬的標示一致）
pub fn human_rate(bps: f64) -> String {
    match bps {
        b if b >= 1e9 => format!("{:.1} Gbps", b / 1e9),
        b if b >= 1e6 => format!("{:.1} Mbps", b / 1e6),
        b if b >= 1e3 => format!("{:.1} kbps", b / 1e3),
        b => format!("{b:.0} bps"),
    }
}

/// 尖峰的顯示文字；有線路頻寬時附上使用率
pub fn peak_text(bytes: i64, link_mbps: Option<i32>) -> String {
    let mbps = peak_mbps(bytes);
    let rate = human_rate(mbps * 1e6);
    match link_mbps {
        Some(l) => format!("{rate}（{:.1}%）", mbps / f64::from(l) * 100.0),
        None => rate,
    }
}

#[derive(Debug, PartialEq)]
pub enum Advice {
    /// 沒填線路頻寬
    NoLink,
    /// 資料不滿 [`RELAY_MIN_DAYS`] 天
    TooEarly,
    NotNeeded(f64),
    TuneFirst(f64),
    WorthEvaluating(f64),
}

/// 分點中繼評估：只看回報流量的尖峰，上行與下行取佔比較高的
pub fn relay_advice(
    report_in: i64,
    report_out: i64,
    up: Option<i32>,
    down: Option<i32>,
    days: i64,
) -> Advice {
    let (Some(up), Some(down)) = (up, down) else {
        return Advice::NoLink;
    };
    if days < RELAY_MIN_DAYS {
        return Advice::TooEarly;
    }
    let pct = |b: i64, l: i32| peak_mbps(b) / f64::from(l) * 100.0;
    let p = pct(report_in, up).max(pct(report_out, down));
    if p < RELAY_NOT_NEEDED {
        Advice::NotNeeded(p)
    } else if p <= RELAY_WORTH {
        Advice::TuneFirst(p)
    } else {
        Advice::WorthEvaluating(p)
    }
}

impl Advice {
    fn text(&self) -> String {
        match self {
            Advice::NoLink => "填寫這個據點的線路頻寬（上行與下行）後才能評估。".into(),
            Advice::TooEarly => format!("資料還不滿 {RELAY_MIN_DAYS} 天，暫時不下結論。"),
            Advice::NotNeeded(p) => {
                format!("不需要分點中繼：回報流量的尖峰只佔線路頻寬的 {p:.1}%。")
            }
            Advice::TuneFirst(p) => {
                format!("回報流量的尖峰佔線路頻寬的 {p:.1}%。先拉長報到間隔，還不需要分點中繼。")
            }
            Advice::WorthEvaluating(p) => {
                format!("回報流量的尖峰佔線路頻寬的 {p:.1}%，值得評估分點中繼。")
            }
        }
    }
}

/// 請求失敗的比例達到多少（%）標示「注意」與「差」
const TROUBLE_WARN: f64 = 1.0;
const TROUBLE_BAD: f64 = 5.0;
/// 最慢的請求超過這個時間就提示：接近 Agent 的請求逾時
const SLOW_MS: i32 = 30_000;

/// 失敗的請求比例（%）；沒有資料時回 None
pub fn trouble_pct(failed: i64, ok: i64) -> Option<f64> {
    let total = failed + ok;
    (total > 0).then(|| failed as f64 / total as f64 * 100.0)
}

/// (標籤的 class, 文字)
pub fn trouble_tag(pct: f64) -> (&'static str, &'static str) {
    if pct >= TROUBLE_BAD {
        ("bad", "差")
    } else if pct >= TROUBLE_WARN {
        ("warn", "注意")
    } else {
        ("ok", "正常")
    }
}

#[derive(sqlx::FromRow)]
struct QualityRow {
    reports: i64,
    reports_trouble: i64,
    ok: i64,
    connect_failed: i64,
    timed_out: i64,
    interrupted: i64,
    server_busy: i64,
    offline: i64,
    slowest_ms: i32,
}

struct QualityView {
    r: QualityRow,
    pct: String,
    tag: (&'static str, &'static str),
    /// 有問題的回報佔全部回報
    trouble_pct: String,
    slowest: String,
    slow: bool,
    /// 有附上品質資料的報到佔全部報到（舊版 Agent 不會附）
    coverage: String,
}

impl QualityView {
    fn new(r: QualityRow, checkins: i64) -> Option<Self> {
        if r.reports == 0 {
            return None;
        }
        let pct = trouble_pct(r.connect_failed + r.timed_out + r.interrupted, r.ok).unwrap_or(0.0);
        let of = |n: i64, d: i64| format!("{:.1}%", n as f64 / d.max(1) as f64 * 100.0);
        Some(Self {
            pct: format!("{pct:.1}%"),
            tag: trouble_tag(pct),
            trouble_pct: of(r.reports_trouble, r.reports),
            slowest: format!("{:.1} 秒", f64::from(r.slowest_ms) / 1000.0),
            slow: r.slowest_ms > SLOW_MS,
            // 報到與品質可能分在相鄰的兩個小時，比例不超過 100%
            coverage: of(r.reports, checkins.max(r.reports)),
            r,
        })
    }
}

struct HourRow {
    hour: OffsetDateTime,
    bytes_in: i64,
    bytes_out: i64,
}

/// [(Unix 秒, bps)]
type Line = Vec<(i64, i64)>;

/// 每小時的量彙整成一點一格的平均速率（bps）。沒有資料的小時算 0；不畫還沒結束的那一格
fn points(
    rows: &[HourRow],
    start: OffsetDateTime,
    now: OffsetDateTime,
    step: Duration,
    offset: UtcOffset,
) -> (Line, Line) {
    let secs = step.whole_seconds();
    let off = i64::from(offset.whole_seconds());
    let bucket = |t: OffsetDateTime| (t.unix_timestamp() + off).div_euclid(secs);
    let mut sums: BTreeMap<i64, (i64, i64)> = BTreeMap::new();
    for r in rows {
        let s = sums.entry(bucket(r.hour)).or_default();
        s.0 += r.bytes_in;
        s.1 += r.bytes_out;
    }
    // 從有資料的第一格開始：功能剛上線時不畫一大段 0
    let Some(first) = sums.keys().next().copied() else {
        return (vec![], vec![]);
    };
    let first = first.max(bucket(start));
    let line = |f: fn(&(i64, i64)) -> i64| {
        (first..bucket(now))
            .map(|b| (b * secs - off, sums.get(&b).map_or(0, f) * 8 / secs))
            .collect()
    };
    (line(|s| s.0), line(|s| s.1))
}

struct KindRow {
    label: &'static str,
    requests: i64,
    bytes_in: String,
    bytes_out: String,
    pct: String,
}

struct RangeLink {
    hours: i64,
    label: &'static str,
    on: bool,
}

#[derive(Template)]
#[template(path = "site_traffic.html")]
struct TrafficPage {
    nav: Nav,
    id: i64,
    mapped: bool,
    name: String,
    ranges: Vec<RangeLink>,
    total_in: String,
    total_out: String,
    peak_in: String,
    peak_in_at: String,
    peak_out: String,
    peak_out_at: String,
    per_device: String,
    kinds: Vec<KindRow>,
    chart: Option<LineChart>,
    quality: Option<QualityView>,
    advice: String,
    cache_hint: bool,
}

#[derive(Deserialize)]
pub struct RangeQuery {
    hours: Option<i64>,
}

/// (名稱, 上行頻寬, 下行頻寬, 有使用中的快取, 裝置數)
type SiteInfo = (String, Option<i32>, Option<i32>, bool, i64);

pub async fn page(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
    Query(q): Query<RangeQuery>,
) -> Result<Response, Response> {
    platform(&s)?;
    let hours = q
        .hours
        .filter(|h| RANGES.iter().any(|r| r.0 == *h))
        .unwrap_or(RANGES[1].0);
    let (name, up, down, has_cache, devices) = if id == UNMAPPED {
        ("未對應據點".to_string(), None, None, false, 0)
    } else {
        let info: Option<SiteInfo> = sqlx::query_as(
            "SELECT s.name, s.link_up_mbps, s.link_down_mbps, \
                    EXISTS (SELECT 1 FROM caches c WHERE c.site_id = s.id AND c.status = 'active'), \
                    (SELECT count(*) FROM devices d WHERE d.status = 'active' \
                       AND d.last_ip IS NOT NULL AND try_inet(d.last_ip) <<= ANY(s.cidrs)) \
             FROM sites s WHERE s.id = $1",
        )
        .bind(id)
        .fetch_optional(&st.pool)
        .await
        .map_err(db_error)?;
        info.ok_or_else(not_found)?
    };

    let now = OffsetDateTime::now_utc();
    let start = now - Duration::hours(hours);
    let by_kind: Vec<(String, i64, i64, i64)> = sqlx::query_as(
        "SELECT kind, sum(requests)::bigint, sum(bytes_in)::bigint, sum(bytes_out)::bigint \
         FROM site_traffic WHERE site_id = $1 AND hour > $2 GROUP BY kind",
    )
    .bind(id)
    .bind(start)
    .fetch_all(&st.pool)
    .await
    .map_err(db_error)?;
    let hourly: Vec<(OffsetDateTime, i64, i64)> = sqlx::query_as(
        "SELECT hour, sum(bytes_in)::bigint, sum(bytes_out)::bigint \
         FROM site_traffic WHERE site_id = $1 AND hour > $2 GROUP BY hour ORDER BY hour",
    )
    .bind(id)
    .bind(start)
    .fetch_all(&st.pool)
    .await
    .map_err(db_error)?;
    let peaks: Vec<(OffsetDateTime, i64, i64)> = sqlx::query_as(
        "SELECT hour, peak_in, peak_out FROM site_link WHERE site_id = $1 AND hour > $2 ORDER BY hour",
    )
    .bind(id)
    .bind(start)
    .fetch_all(&st.pool)
    .await
    .map_err(db_error)?;
    // 評估固定看最近 7 天，與選擇的期間無關
    let (report_in, report_out, first): (i64, i64, Option<OffsetDateTime>) = sqlx::query_as(
        "SELECT COALESCE(max(peak_report_in) FILTER (WHERE hour > now() - interval '7 days'), 0), \
                COALESCE(max(peak_report_out) FILTER (WHERE hour > now() - interval '7 days'), 0), \
                min(hour) \
         FROM site_link WHERE site_id = $1",
    )
    .bind(id)
    .fetch_one(&st.pool)
    .await
    .map_err(db_error)?;

    let quality: QualityRow = sqlx::query_as(
        "SELECT COALESCE(sum(reports), 0)::bigint AS reports, \
                COALESCE(sum(reports_trouble), 0)::bigint AS reports_trouble, \
                COALESCE(sum(ok), 0)::bigint AS ok, \
                COALESCE(sum(connect_failed), 0)::bigint AS connect_failed, \
                COALESCE(sum(timed_out), 0)::bigint AS timed_out, \
                COALESCE(sum(interrupted), 0)::bigint AS interrupted, \
                COALESCE(sum(server_busy), 0)::bigint AS server_busy, \
                COALESCE(sum(offline), 0)::bigint AS offline, \
                COALESCE(max(slowest_ms), 0) AS slowest_ms \
         FROM site_link WHERE site_id = $1 AND hour > $2",
    )
    .bind(id)
    .bind(start)
    .fetch_one(&st.pool)
    .await
    .map_err(db_error)?;

    let total_in: i64 = by_kind.iter().map(|r| r.2).sum();
    let total_out: i64 = by_kind.iter().map(|r| r.3).sum();
    let get = |k: Kind| by_kind.iter().find(|r| r.0 == k.as_str());
    let checkins = get(Kind::Checkin).map_or(0, |r| r.1);
    let bytes = |k: Kind| get(k).map_or(0, |r| r.2 + r.3);
    let report: i64 = Kind::ALL
        .into_iter()
        .filter(|k| k.is_report())
        .map(bytes)
        .sum();
    let all = (total_in + total_out).max(1) as f64;
    let kinds = Kind::ALL
        .into_iter()
        .filter_map(|k| {
            get(k).map(|r| KindRow {
                label: k.label(),
                requests: r.1,
                bytes_in: human_size(r.2),
                bytes_out: human_size(r.3),
                pct: format!("{:.1}%", (r.2 + r.3) as f64 / all * 100.0),
            })
        })
        .collect();

    let rows: Vec<HourRow> = hourly
        .into_iter()
        .map(|(hour, bytes_in, bytes_out)| HourRow {
            hour,
            bytes_in,
            bytes_out,
        })
        .collect();
    let step = if hours <= HOURLY_UP_TO {
        Duration::HOUR
    } else {
        Duration::DAY
    };
    let (line_in, line_out) = points(&rows, start, now, step, st.display_offset);
    let chart = chart::rate_chart(
        &[("line-a", line_in), ("line-b", line_out)],
        st.display_offset,
        hours == 24,
    );
    let peak = |f: fn(&(OffsetDateTime, i64, i64)) -> i64| {
        peaks
            .iter()
            .max_by_key(|r| f(r))
            .map_or((0, None), |r| (f(r), Some(r.0)))
    };
    let (peak_in, in_at) = peak(|r| r.1);
    let (peak_out, out_at) = peak(|r| r.2);
    // 剛上線時資料不滿整段期間，用實際有資料的天數平均
    let span = rows.first().map_or(1.0, |r| {
        ((now - r.hour).whole_minutes() as f64 / 1440.0).max(1.0 / 24.0)
    });
    let days = first.map_or(0, |f| (now - f).whole_days());
    Ok(render(&TrafficPage {
        nav: Nav::new(&s, "sites"),
        id,
        mapped: id != UNMAPPED,
        name,
        ranges: RANGES
            .iter()
            .map(|(h, label)| RangeLink {
                hours: *h,
                label,
                on: *h == hours,
            })
            .collect(),
        total_in: human_size(total_in),
        total_out: human_size(total_out),
        peak_in: peak_text(peak_in, up),
        peak_in_at: fmt_time(&st, in_at),
        peak_out: peak_text(peak_out, down),
        peak_out_at: fmt_time(&st, out_at),
        per_device: if devices > 0 {
            human_size((report as f64 / span / devices as f64) as i64)
        } else {
            "—".into()
        },
        kinds,
        chart,
        quality: QualityView::new(quality, checkins),
        advice: relay_advice(report_in, report_out, up, down, days).text(),
        cache_hint: id != UNMAPPED && !has_cache && bytes(Kind::Package) > report,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{datetime, offset};

    /// Mbps 換回 5 分鐘的位元組數
    fn b(mbps: f64) -> i64 {
        (mbps * 1e6 * SLOT_SECS as f64 / 8.0) as i64
    }

    #[test]
    fn advice_thresholds() {
        let a = |i, o| relay_advice(b(i), b(o), Some(10), Some(100), 7);
        assert!(matches!(a(0.49, 0.0), Advice::NotNeeded(_)));
        assert!(matches!(a(0.5, 0.0), Advice::TuneFirst(_)));
        assert!(matches!(a(2.0, 0.0), Advice::TuneFirst(_)));
        assert!(matches!(a(2.1, 0.0), Advice::WorthEvaluating(_)));
        // 下行依下行的頻寬算
        assert!(matches!(a(0.0, 21.0), Advice::WorthEvaluating(_)));
        assert_eq!(relay_advice(1, 1, Some(10), None, 30), Advice::NoLink);
        assert_eq!(relay_advice(1, 1, Some(10), Some(10), 6), Advice::TooEarly);
    }

    #[test]
    fn trouble_levels() {
        assert_eq!(trouble_pct(0, 0), None);
        assert_eq!(trouble_tag(trouble_pct(1, 199).unwrap()).0, "ok");
        assert_eq!(trouble_tag(trouble_pct(1, 99).unwrap()).0, "warn");
        assert_eq!(trouble_tag(trouble_pct(5, 95).unwrap()).0, "bad");
    }

    #[test]
    fn rates_and_peaks() {
        assert_eq!(human_rate(999.0), "999 bps");
        assert_eq!(human_rate(36_000.0), "36.0 kbps");
        assert_eq!(peak_text(b(5.0), Some(50)), "5.0 Mbps（10.0%）");
        assert_eq!(peak_text(b(5.0), None), "5.0 Mbps");
    }

    #[test]
    fn points_fill_gaps_and_use_local_days() {
        let row = |hour, n| HourRow {
            hour,
            bytes_in: n,
            bytes_out: 0,
        };
        // 台灣時間 12/1 23:00 與 12/3 00:00：中間的 12/2 補 0，今天（12/4）不畫
        let rows = [
            row(datetime!(2026-12-01 15:00 UTC), 86_400),
            row(datetime!(2026-12-02 16:00 UTC), 172_800),
        ];
        let (up, _) = points(
            &rows,
            datetime!(2026-11-20 00:00 UTC),
            datetime!(2026-12-04 03:00 UTC),
            Duration::DAY,
            offset!(+8),
        );
        let start = datetime!(2026-12-01 00:00 +8).unix_timestamp();
        assert_eq!(up, [(start, 8), (start + 86_400, 0), (start + 172_800, 16)]);
        assert!(
            points(&[], rows[0].hour, rows[1].hour, Duration::HOUR, offset!(+8))
                .0
                .is_empty()
        );
    }
}
