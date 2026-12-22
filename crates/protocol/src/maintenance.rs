//! 維護時段（規格 `2026-12-22-maintenance-windows-design.md`）：時間規則與「現在是不是在時段內」。
//! 伺服器與 Agent 用同一份判斷。
//!
//! 全部以裝置的**當地牆上時間**計算（沒有時區的日期時間）。日光節約時間切換當天，
//! 時段可能長或短一小時；開始時間剛好被跳過時，跳過後仍在時段內就算開始了。

use crate::update::UpdatePolicy;
use serde::{Deserialize, Serialize};
use time::{Date, Duration, PrimitiveDateTime, Time, Weekday};

/// 剩餘時間至少這麼多才開始新的工作
pub const MIN_REMAINING: Duration = Duration::minutes(15);
pub const MAX_RULES: usize = 10;
pub const MIN_DURATION_MINUTES: u16 = 60;
pub const MAX_DURATION_MINUTES: u16 = 12 * 60;
/// [`Repeat::Monthly`] 的 `nth`：最後一個
pub const LAST: u8 = 5;
/// 找下一次時段時往後看幾天（每月規則最長間隔 35 天）
const LOOKAHEAD_DAYS: i64 = 63;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "every", rename_all = "snake_case")]
pub enum Repeat {
    /// 星期幾：1（一）–7（日）
    Week { days: Vec<u8> },
    /// 每月第 `nth` 個（1–4，[`LAST`] 是最後一個）星期 `day`
    Month { nth: u8, day: u8 },
    /// 較新伺服器的規則：舊 Agent 不認得，當成永遠不在這條時段內
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(flatten)]
    pub repeat: Repeat,
    /// 從午夜起算的分鐘
    pub start: u16,
    /// 長度（分鐘）；可以跨過午夜
    pub minutes: u16,
}

impl Rule {
    /// 這一天有沒有時段開始
    fn starts_on(&self, d: Date) -> bool {
        let weekday = |w: Weekday| w.number_from_monday();
        match &self.repeat {
            Repeat::Week { days } => days.contains(&weekday(d.weekday())),
            Repeat::Month { nth, day } => {
                weekday(d.weekday()) == *day
                    && if *nth == LAST {
                        (d + Duration::days(7)).month() != d.month()
                    } else {
                        (d.day() - 1) / 7 + 1 == *nth
                    }
            }
            Repeat::Unknown => false,
        }
    }

    fn occurrence(&self, d: Date) -> Option<(PrimitiveDateTime, PrimitiveDateTime)> {
        if !self.starts_on(d) {
            return None;
        }
        let start =
            PrimitiveDateTime::new(d, Time::MIDNIGHT) + Duration::minutes(self.start.into());
        Some((start, start + Duration::minutes(self.minutes.into())))
    }

    pub fn valid(&self) -> bool {
        let days_ok = match &self.repeat {
            Repeat::Week { days } => {
                !days.is_empty() && days.len() <= 7 && days.iter().all(|d| (1..=7).contains(d))
            }
            Repeat::Month { nth, day } => (1..=LAST).contains(nth) && (1..=7).contains(day),
            Repeat::Unknown => false,
        };
        days_ok
            && self.start < 24 * 60
            && self.start.is_multiple_of(15)
            && (MIN_DURATION_MINUTES..=MAX_DURATION_MINUTES).contains(&self.minutes)
    }
}

/// 伺服器隨報到下發給這台的維護時段
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Maintenance {
    pub rules: Vec<Rule>,
    /// 軟體派送要等時段
    #[serde(default)]
    pub deploy: bool,
    /// 等了這麼多天都沒遇到時段就不再等
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub give_up_days: Option<u32>,
    /// 時段內需要重新開機時自動重新開機
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_reboot: bool,
    /// Windows Update 的排程安裝（id、revision 是維護時段的）；沒勾選時為 None
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_schedule: Option<UpdatePolicy>,
}

/// 目前所在時段的起訖。重疊或相連的時段合併成一個
pub fn current(
    rules: &[Rule],
    now: PrimitiveDateTime,
) -> Option<(PrimitiveDateTime, PrimitiveDateTime)> {
    let today = now.date();
    // 最長 12 小時：從昨天到明天開始的就夠了
    let near: Vec<_> = [today.previous_day(), Some(today), today.next_day()]
        .into_iter()
        .flatten()
        .flat_map(|d| rules.iter().filter_map(move |r| r.occurrence(d)))
        .collect();
    let mut span = *near.iter().find(|(s, e)| *s <= now && now < *e)?;
    loop {
        let merged = near
            .iter()
            .filter(|(s, e)| *s <= span.1 && span.0 <= *e)
            .fold(span, |a, b| (a.0.min(b.0), a.1.max(b.1)));
        if merged == span {
            return Some(span);
        }
        span = merged;
    }
}

/// 目前所在時段的結束時間
pub fn current_end(rules: &[Rule], now: PrimitiveDateTime) -> Option<PrimitiveDateTime> {
    current(rules, now).map(|(_, end)| end)
}

/// 現在可以開始新的工作：在時段內，而且剩餘時間夠
pub fn is_open(rules: &[Rule], now: PrimitiveDateTime) -> bool {
    current_end(rules, now).is_some_and(|end| end - now >= MIN_REMAINING)
}

/// 之後的時段，依開始時間排序，最多 `n` 個（不含目前這個）
pub fn upcoming(
    rules: &[Rule],
    now: PrimitiveDateTime,
    n: usize,
) -> Vec<(PrimitiveDateTime, PrimitiveDateTime)> {
    let mut out = vec![];
    let mut d = now.date();
    for _ in 0..LOOKAHEAD_DAYS {
        let mut day: Vec<_> = rules
            .iter()
            .filter_map(|r| r.occurrence(d))
            .filter(|(start, _)| *start > now)
            .collect();
        day.sort();
        day.dedup();
        out.extend(day);
        if out.len() >= n {
            break;
        }
        let Some(next) = d.next_day() else { break };
        d = next;
    }
    out.truncate(n);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn week(days: &[u8], start: u16, minutes: u16) -> Rule {
        Rule {
            repeat: Repeat::Week {
                days: days.to_vec(),
            },
            start,
            minutes,
        }
    }

    fn month(nth: u8, day: u8) -> Rule {
        Rule {
            repeat: Repeat::Month { nth, day },
            start: 120,
            minutes: 120,
        }
    }

    /// 2026-12-22 是星期二
    #[test]
    fn weekly_boundaries_and_midnight() {
        let r = [week(&[2], 23 * 60, 180)];
        assert_eq!(current_end(&r, datetime!(2026-12-22 22:59)), None);
        let end = Some(datetime!(2026-12-23 02:00));
        assert_eq!(current_end(&r, datetime!(2026-12-22 23:00)), end);
        assert_eq!(
            current_end(&r, datetime!(2026-12-23 01:59)),
            end,
            "跨過午夜"
        );
        assert_eq!(current_end(&r, datetime!(2026-12-23 02:00)), None);
        assert!(is_open(&r, datetime!(2026-12-23 01:45)));
        assert!(!is_open(&r, datetime!(2026-12-23 01:46)), "剩不到 15 分鐘");
        // 星期三晚上不是時段
        assert_eq!(current_end(&r, datetime!(2026-12-23 23:30)), None);
    }

    #[test]
    fn monthly_nth_and_last() {
        let starts = |r: Rule, n| {
            upcoming(&[r], datetime!(2026-12-22 12:00), n)
                .iter()
                .map(|(s, _)| *s)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            starts(month(3, 7), 2),
            [datetime!(2027-01-17 02:00), datetime!(2027-02-21 02:00)]
        );
        // 12 月的最後一個星期日是 27 日；1 月有五個星期日，最後一個是 31 日
        assert_eq!(
            starts(month(LAST, 7), 2),
            [datetime!(2026-12-27 02:00), datetime!(2027-01-31 02:00)]
        );
        assert_eq!(starts(month(1, 5), 1), [datetime!(2027-01-01 02:00)]);
    }

    #[test]
    fn upcoming_merges_rules_in_order() {
        let r = [
            week(&[2, 4], 120, 60),
            week(&[3], 60, 60),
            week(&[4], 120, 60),
        ];
        let u = upcoming(&r, datetime!(2026-12-22 02:00), 3);
        assert_eq!(
            u.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            [
                datetime!(2026-12-23 01:00),
                datetime!(2026-12-24 02:00),
                datetime!(2026-12-29 02:00)
            ],
            "目前這個不算、重複的只列一次"
        );
        assert!(upcoming(&[], datetime!(2026-12-22 02:00), 3).is_empty());
        // 重疊時取最晚的結束
        let r = [week(&[2], 0, 120), week(&[2], 60, 240)];
        assert_eq!(
            current_end(&r, datetime!(2026-12-22 01:30)),
            Some(datetime!(2026-12-22 05:00))
        );
    }

    #[test]
    fn current_merges_touching_windows() {
        // 00:00–01:00、01:00–03:00、02:00–04:00 是同一段；22:00–23:00 不相連
        let r = [
            week(&[2], 60, 120),
            week(&[2], 0, 60),
            week(&[2], 120, 120),
            week(&[2], 22 * 60, 60),
        ];
        let all = (datetime!(2026-12-22 00:00), datetime!(2026-12-22 04:00));
        assert_eq!(current(&r, datetime!(2026-12-22 00:50)), Some(all));
        assert_eq!(current(&r, datetime!(2026-12-22 03:59)), Some(all));
        assert_eq!(current(&r, datetime!(2026-12-22 04:00)), None);
        assert!(is_open(&r, datetime!(2026-12-22 00:55)));
    }

    #[test]
    fn validation() {
        assert!(week(&[1, 7], 0, 60).valid() && month(LAST, 1).valid());
        for bad in [
            week(&[], 0, 60),
            week(&[0], 0, 60),
            week(&[8], 0, 60),
            week(&[1], 1440, 60),
            week(&[1], 7, 60),
            week(&[1], 0, 45),
            week(&[1], 0, 735),
            month(0, 1),
            month(6, 1),
            month(1, 9),
        ] {
            assert!(!bad.valid(), "{bad:?}");
        }
    }

    #[test]
    fn wire_format_and_unknown_rules() {
        let r = week(&[2], 120, 60);
        let j = serde_json::json!({"every": "week", "days": [2], "start": 120, "minutes": 60});
        assert_eq!(serde_json::to_value(&r).unwrap(), j);
        assert_eq!(serde_json::from_value::<Rule>(j).unwrap(), r);
        let new = serde_json::json!({"every": "quarter", "x": 1, "start": 0, "minutes": 60});
        let new: Rule = serde_json::from_value(new).unwrap();
        assert_eq!(new.repeat, Repeat::Unknown);
        assert!(!new.valid());
        assert_eq!(current_end(&[new], datetime!(2026-12-22 00:30)), None);
    }
}
