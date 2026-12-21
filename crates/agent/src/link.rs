//! 與中央的連線品質計數（據點流量規格 §5）：報到時附上，送到後扣掉。
//!
//! 只放在記憶體。重新啟動就歸零，不值得為統計數字寫磁碟。

use std::sync::Mutex;
use std::time::Duration;

use protocol::LinkStats;

/// 連續這麼多次連不上就視為離線（例如筆電帶離公司），整段只記一次
pub const OFFLINE_AFTER: u32 = 3;

/// 一次請求的結果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// 收到回應（包含 4xx）；時間只有一般請求有，下載套件沒有
    Answered(Option<Duration>),
    /// 429 或 5xx
    Busy,
    ConnectFailed,
    TimedOut,
    Interrupted,
}

impl Outcome {
    /// 連線逾時同時是 connect 與 timeout：算連不上
    pub fn of_error(e: &reqwest::Error) -> Self {
        if e.is_connect() {
            Outcome::ConnectFailed
        } else if e.is_timeout() {
            Outcome::TimedOut
        } else {
            Outcome::Interrupted
        }
    }
}

#[derive(Default)]
struct Inner {
    stats: LinkStats,
    /// 目前連續連不上的次數，還沒決定是線路問題還是離線
    streak: u32,
}

#[derive(Default)]
pub struct LinkCounters(Mutex<Inner>);

impl LinkCounters {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn record(&self, o: Outcome) {
        let mut i = self.lock();
        if o == Outcome::ConnectFailed {
            i.streak = i.streak.saturating_add(1);
            return;
        }
        // 連得上了：前面連續連不上的次數有定論
        let streak = std::mem::take(&mut i.streak);
        let s = &mut i.stats;
        if streak >= OFFLINE_AFTER {
            s.offline = s.offline.saturating_add(1);
        } else {
            s.connect_failed = s.connect_failed.saturating_add(streak);
        }
        let n = match o {
            Outcome::Answered(took) => {
                let ms = took.map_or(0, |t| u32::try_from(t.as_millis()).unwrap_or(u32::MAX));
                s.slowest_ms = s.slowest_ms.max(ms);
                &mut s.ok
            }
            Outcome::Busy => &mut s.server_busy,
            Outcome::TimedOut => &mut s.timed_out,
            Outcome::Interrupted => &mut s.interrupted,
            Outcome::ConnectFailed => unreachable!("handled above"),
        };
        *n = n.saturating_add(1);
    }

    /// 報到要附上的數字；沒有任何紀錄時回 None
    pub fn snapshot(&self) -> Option<LinkStats> {
        let i = self.lock();
        (i.stats != LinkStats::default()).then(|| i.stats.clone())
    }

    /// 報到成功：扣掉已經送出的，保留期間新增的
    pub fn sent(&self, sent: &LinkStats) {
        let mut i = self.lock();
        let s = &mut i.stats;
        for (n, d) in [
            (&mut s.ok, sent.ok),
            (&mut s.connect_failed, sent.connect_failed),
            (&mut s.timed_out, sent.timed_out),
            (&mut s.interrupted, sent.interrupted),
            (&mut s.server_busy, sent.server_busy),
            (&mut s.offline, sent.offline),
        ] {
            *n = n.saturating_sub(d);
        }
        // 期間出現更慢的就留到下次
        if s.slowest_ms <= sent.slowest_ms {
            s.slowest_ms = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(outcomes: &[Outcome]) -> LinkStats {
        let c = LinkCounters::default();
        for o in outcomes {
            c.record(*o);
        }
        c.snapshot().unwrap_or_default()
    }

    const OK: Outcome = Outcome::Answered(None);
    const NO: Outcome = Outcome::ConnectFailed;

    #[test]
    fn long_streak_is_one_offline_period() {
        let s = run(&[NO, NO, OK]);
        assert_eq!((s.connect_failed, s.offline, s.ok), (2, 0, 1));
        let s = run(&[NO, NO, NO, OK]);
        assert_eq!((s.connect_failed, s.offline, s.ok), (0, 1, 1));
        // 逾時代表曾經連上：照算，也結束前面的一段
        let s = run(&[NO, NO, Outcome::TimedOut, NO, OK]);
        assert_eq!((s.connect_failed, s.offline, s.timed_out), (3, 0, 1));
        let s = run(&[OK, NO, NO, NO, OK, NO, OK]);
        assert_eq!((s.connect_failed, s.offline, s.ok), (1, 1, 3));
    }

    #[test]
    fn unresolved_streak_is_not_sent_yet() {
        let c = LinkCounters::default();
        assert!(c.snapshot().is_none());
        c.record(NO);
        assert!(c.snapshot().is_none());
    }

    #[test]
    fn counts_added_during_a_checkin_are_kept() {
        let c = LinkCounters::default();
        c.record(Outcome::Answered(Some(Duration::from_millis(900))));
        c.record(Outcome::Interrupted);
        let sent = c.snapshot().unwrap();
        c.record(Outcome::Interrupted);
        c.record(Outcome::Answered(Some(Duration::from_millis(40))));
        c.sent(&sent);
        let left = c.snapshot().unwrap();
        assert_eq!((left.ok, left.interrupted, left.slowest_ms), (1, 1, 0));
        c.record(Outcome::Answered(Some(Duration::from_secs(2))));
        c.sent(&left);
        assert_eq!(c.snapshot().unwrap().slowest_ms, 2000);
    }
}
