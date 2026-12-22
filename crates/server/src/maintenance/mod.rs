//! 維護時段（規格 `2026-12-22-maintenance-windows-design.md`）。
//!
//! 報到時用「群組 → 時段」的記憶體快取，不額外查資料庫。派送由 Agent 自己判斷時段；
//! 舊版 Agent（沒回報時區差）與「等到維護時段再執行」的遠端指令由伺服器把關。

pub mod admin;
pub mod schedule;

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;

use protocol::maintenance::{LAST, Maintenance, Repeat, Rule, current_end, is_open, upcoming};
use protocol::update::UpdatePolicy;
use sqlx::PgPool;
use time::{OffsetDateTime, PrimitiveDateTime, UtcOffset};

use crate::gencache::{GenerationCache, Snapshot};

#[derive(Debug, Clone)]
pub struct Window {
    pub id: i64,
    pub name: String,
    pub spec: Maintenance,
}

impl Window {
    /// 現在可不可以開始新的工作（剩餘時間太短也不行）
    pub fn is_open(&self, local: PrimitiveDateTime) -> bool {
        is_open(&self.spec.rules, local)
    }

    /// 到 `until` 為止有沒有機會執行：現在就在時段內，或之後有時段開始
    pub fn opens_before(&self, local: PrimitiveDateTime, until: PrimitiveDateTime) -> bool {
        self.is_open(local)
            || upcoming(&self.spec.rules, local, 1)
                .first()
                .is_some_and(|(start, _)| *start < until)
    }
}

#[derive(Debug, Default)]
pub struct WindowSet {
    pub generation: i64,
    pub by_group: HashMap<i64, Arc<Window>>,
}

impl WindowSet {
    pub fn window_for(&self, group: Option<i64>) -> Option<&Arc<Window>> {
        self.by_group.get(&group?)
    }
}

pub type MaintenanceCache = GenerationCache<WindowSet>;

/// 裝置的當地時間；沒回報時區差（舊版 Agent）用伺服器設定的時區
pub fn local_time(
    now: OffsetDateTime,
    offset_minutes: Option<i32>,
    fallback: UtcOffset,
) -> PrimitiveDateTime {
    let offset = offset_minutes
        .and_then(|m| UtcOffset::from_whole_seconds(m.checked_mul(60)?).ok())
        .unwrap_or(fallback);
    let t = now.to_offset(offset);
    PrimitiveDateTime::new(t.date(), t.time())
}

/// Agent 回報的時區差：超出實際存在的範圍（UTC−12 到 UTC+14）就夾在範圍內
pub fn valid_offset(minutes: Option<i32>) -> Option<i32> {
    minutes.map(|m| m.clamp(-12 * 60, 14 * 60))
}

/// 規則被手動改壞時當成沒有任何時段（永遠不在時段內），不會變成隨時可以安裝
fn parse_rules(id: i64, json: &str) -> Vec<Rule> {
    serde_json::from_str(json).unwrap_or_else(|e| {
        tracing::error!(window_id = id, error = %e, "維護時段的規則無法解析，當成沒有任何時段");
        vec![]
    })
}

pub const WEEKDAYS: [&str; 7] = ["一", "二", "三", "四", "五", "六", "日"];

fn weekday(day: u8) -> &'static str {
    WEEKDAYS
        .get(usize::from(day).wrapping_sub(1))
        .unwrap_or(&"？")
}

fn clock(minutes: u16) -> String {
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// 規則的文字，例如「每週二、四 23:00–隔天 02:00」
pub fn describe(r: &Rule) -> String {
    let when = match &r.repeat {
        Repeat::Week { days } if (1..=7).all(|d| days.contains(&d)) => "每天".to_string(),
        Repeat::Week { days } => {
            let mut days = days.clone();
            days.sort_unstable();
            let names: Vec<_> = days.iter().map(|d| weekday(*d)).collect();
            format!("每週{}", names.join("、"))
        }
        Repeat::Month { nth: LAST, day } => format!("每月最後一個週{}", weekday(*day)),
        Repeat::Month { nth, day } => format!("每月第 {nth} 個週{}", weekday(*day)),
        Repeat::Unknown => return "無法解析".into(),
    };
    let end = r.start + r.minutes;
    let next_day = if end > 24 * 60 { "隔天 " } else { "" };
    let end = if end == 24 * 60 { end } else { end % (24 * 60) };
    format!("{when} {}–{next_day}{}", clock(r.start), clock(end))
}

/// 一個時段的起訖，例如「2026-12-27（日）02:00–06:00」
pub fn span(start: PrimitiveDateTime, end: PrimitiveDateTime) -> String {
    let next_day = if start.date() == end.date() {
        ""
    } else {
        "隔天 "
    };
    format!(
        "{}（{}）{:02}:{:02}–{next_day}{:02}:{:02}",
        start.date(),
        weekday(start.weekday().number_from_monday()),
        start.hour(),
        start.minute(),
        end.hour(),
        end.minute()
    )
}

/// 「現在是維護時段，到 06:00」或「下一次 …」
pub fn next_text(rules: &[Rule], local: PrimitiveDateTime) -> String {
    if let Some(end) = current_end(rules, local) {
        return format!("現在是維護時段，到 {:02}:{:02}", end.hour(), end.minute());
    }
    match upcoming(rules, local, 1).first() {
        Some((s, e)) => format!("下一次 {}", span(*s, *e)),
        None => "沒有可用的時段".into(),
    }
}

type WindowDbRow = (i64, String, String, bool, Option<i32>, bool, bool, i32);

pub async fn load(pool: &PgPool) -> Result<WindowSet, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let generation: i64 = sqlx::query_scalar(WindowSet::GENERATION_SQL)
        .fetch_one(&mut *tx)
        .await?;
    let rows: Vec<WindowDbRow> = sqlx::query_as(
        "SELECT id, name, rules::text, applies_deploy, give_up_days, auto_reboot, \
                applies_updates, revision \
         FROM maintenance_windows",
    )
    .fetch_all(&mut *tx)
    .await?;
    let groups: Vec<(i64, i64)> =
        sqlx::query_as("SELECT group_id, window_id FROM maintenance_window_groups")
            .fetch_all(&mut *tx)
            .await?;
    tx.commit().await?;
    let windows: HashMap<i64, Arc<Window>> = rows
        .into_iter()
        .map(
            |(id, name, rules, deploy, give_up, auto_reboot, updates, revision)| {
                let rules = parse_rules(id, &rules);
                let update_schedule = updates
                    .then(|| schedule::values(&rules).ok())
                    .flatten()
                    .map(|values| UpdatePolicy {
                        id,
                        revision,
                        values,
                    });
                let spec = Maintenance {
                    rules,
                    update_schedule,
                    deploy,
                    auto_reboot,
                    give_up_days: give_up.and_then(|d| u32::try_from(d).ok()),
                };
                (id, Arc::new(Window { id, name, spec }))
            },
        )
        .collect();
    Ok(WindowSet {
        generation,
        by_group: groups
            .into_iter()
            .filter_map(|(g, w)| Some((g, windows.get(&w)?.clone())))
            .collect(),
    })
}

impl Snapshot for WindowSet {
    const GENERATION_SQL: &'static str = "SELECT generation FROM maintenance_state";
    fn generation(&self) -> i64 {
        self.generation
    }
    fn empty() -> Self {
        WindowSet {
            generation: -1,
            by_group: HashMap::new(),
        }
    }
    fn load(pool: &PgPool) -> impl Future<Output = Result<Self, sqlx::Error>> + Send {
        load(pool)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{datetime, offset};

    #[test]
    fn local_time_uses_device_offset_or_server_zone() {
        let now = datetime!(2026-12-22 20:30 UTC);
        assert_eq!(
            local_time(now, Some(-300), offset!(+8)),
            datetime!(2026-12-22 15:30)
        );
        assert_eq!(
            local_time(now, None, offset!(+8)),
            datetime!(2026-12-23 04:30)
        );
        assert_eq!(valid_offset(Some(i32::MAX)), Some(840));
        assert_eq!(valid_offset(None), None);
    }

    #[test]
    fn texts() {
        let w = |days: &[u8], start, minutes| Rule {
            repeat: Repeat::Week {
                days: days.to_vec(),
            },
            start,
            minutes,
        };
        assert_eq!(
            describe(&w(&[4, 2], 23 * 60, 180)),
            "每週二、四 23:00–隔天 02:00"
        );
        assert_eq!(
            describe(&w(&[1, 2, 3, 4, 5, 6, 7], 21 * 60, 180)),
            "每天 21:00–24:00"
        );
        let m = Rule {
            repeat: Repeat::Month { nth: LAST, day: 7 },
            start: 120,
            minutes: 240,
        };
        assert_eq!(describe(&m), "每月最後一個週日 02:00–06:00");
        let rules = [m];
        assert_eq!(
            next_text(&rules, datetime!(2026-12-22 12:00)),
            "下一次 2026-12-27（日）02:00–06:00"
        );
        assert_eq!(
            next_text(&rules, datetime!(2026-12-27 03:00)),
            "現在是維護時段，到 06:00"
        );
    }

    #[test]
    fn broken_rules_never_open() {
        assert!(parse_rules(1, "{\"x\":1}").is_empty());
        assert!(!is_open(&[], datetime!(2026-12-22 02:00)));
    }
}
