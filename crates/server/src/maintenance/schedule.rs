//! 維護時段轉成 Windows Update 的排程安裝（`...\WindowsUpdate\AU`，規格 §5）。
//!
//! Windows 只接受一組「星期幾＋第幾週＋整點」，沒有結束時間；做不到的組合回傳原因。

use protocol::maintenance::{LAST, Repeat, Rule};
use protocol::update::{PolicyData, PolicyValue};

/// Windows 以日期分週：第 4 週是 22–31 日，會連第 5 個也算進去
const WEEKS: [&str; 3] = [
    "ScheduledInstallFirstWeek",
    "ScheduledInstallSecondWeek",
    "ScheduledInstallThirdWeek",
];

/// ScheduledInstallDay：1（日）–7（六）；規則是 1（一）–7（日）
fn windows_day(day: u8) -> u32 {
    u32::from(day % 7) + 1
}

/// Agent 要寫入的值；`Err` 是不能勾選「Windows 更新」的原因
pub fn values(rules: &[Rule]) -> Result<Vec<PolicyValue>, &'static str> {
    let [rule] = rules else {
        return Err("Windows 更新只接受一條時間，請只留一條");
    };
    if !rule.start.is_multiple_of(60) {
        return Err("Windows 更新只能從整點開始");
    }
    let (day, week) = match &rule.repeat {
        Repeat::Week { days } if (1..=7).all(|d| days.contains(&d)) => (0, None),
        Repeat::Week { days } => match days[..] {
            [d] => (windows_day(d), None),
            _ => return Err("Windows 更新每週只能選一天，或七天全選"),
        },
        Repeat::Month { nth: LAST, .. } => {
            return Err("Windows 更新不支援「最後一個」，請選第 1–3 個");
        }
        Repeat::Month { nth, day } => {
            let week = usize::from(*nth)
                .checked_sub(1)
                .and_then(|i| WEEKS.get(i))
                .ok_or("Windows 把 22 日到月底都算第 4 週，有第 5 個時會多裝一次，請選第 1–3 個")?;
            (windows_day(*day), Some(*week))
        }
        Repeat::Unknown => return Err("時間規則無法解析"),
    };
    let mut v = vec![
        ("NoAutoUpdate", 0),
        // 自動下載，依排程安裝
        ("AUOptions", 4),
        ("ScheduledInstallDay", day),
        ("ScheduledInstallTime", u32::from(rule.start / 60)),
        ("ScheduledInstallEveryWeek", u32::from(week.is_none())),
    ];
    v.extend(week.map(|w| (w, 1)));
    Ok(v.into_iter()
        .map(|(name, d)| PolicyValue {
            name: name.into(),
            data: PolicyData::Dword(d),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::update::SCHEDULE_VALUE_NAMES;

    fn rule(repeat: Repeat, start: u16) -> Rule {
        Rule {
            repeat,
            start,
            minutes: 240,
        }
    }

    fn week(days: &[u8]) -> Rule {
        rule(
            Repeat::Week {
                days: days.to_vec(),
            },
            120,
        )
    }

    fn month(nth: u8, day: u8) -> Rule {
        rule(Repeat::Month { nth, day }, 23 * 60)
    }

    fn get(r: Rule) -> Vec<(String, u32)> {
        values(&[r])
            .unwrap()
            .into_iter()
            .map(|v| {
                assert!(SCHEDULE_VALUE_NAMES.contains(&v.name.as_str()));
                match v.data {
                    PolicyData::Dword(d) => (v.name, d),
                    d => panic!("{d:?}"),
                }
            })
            .collect()
    }

    fn expect(list: &[(&str, u32)]) -> Vec<(String, u32)> {
        [("NoAutoUpdate", 0), ("AUOptions", 4)]
            .iter()
            .chain(list)
            .map(|(n, v)| (n.to_string(), *v))
            .collect()
    }

    #[test]
    fn supported_schedules() {
        for (rule_day, windows) in [(1, 2), (6, 7), (7, 1)] {
            assert_eq!(
                get(week(&[rule_day])),
                expect(&[
                    ("ScheduledInstallDay", windows),
                    ("ScheduledInstallTime", 2),
                    ("ScheduledInstallEveryWeek", 1)
                ])
            );
        }
        assert_eq!(get(week(&[7, 1, 2, 3, 4, 5, 6]))[2].1, 0, "每天");
        assert_eq!(
            get(month(3, 7)),
            expect(&[
                ("ScheduledInstallDay", 1),
                ("ScheduledInstallTime", 23),
                ("ScheduledInstallEveryWeek", 0),
                ("ScheduledInstallThirdWeek", 1)
            ])
        );
    }

    #[test]
    fn unsupported_schedules() {
        let half = rule(Repeat::Week { days: vec![1] }, 150);
        for (rules, why) in [
            (vec![], "一條"),
            (vec![week(&[1]), week(&[2])], "一條"),
            (vec![half], "整點"),
            (vec![week(&[1, 2])], "每週只能選一天"),
            (vec![month(LAST, 7)], "最後一個"),
            (vec![month(4, 7)], "第 4 週"),
            (vec![month(0, 7)], "第 1–3 個"),
            (vec![rule(Repeat::Unknown, 0)], "無法解析"),
        ] {
            let e = values(&rules).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
    }
}
