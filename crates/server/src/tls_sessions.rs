//! Agent 恢復 TLS 工作階段用的伺服器端儲存。
//!
//! 不用加密票證（ticketer）：TLS 1.3 的票證會包含裝置的整條憑證鏈，每次連線都要來回傳，
//! 省不到流量。存在伺服器時，票證只是 32 位元組的編號。
//! 也不用 rustls 內建的記憶體儲存：它取出時要線性搜尋，裝置多時會拖慢每次握手。
//!
//! 伺服器重新啟動後全部消失，Agent 會自動改做一次完整握手。

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rustls::server::StoresServerSessions;

/// 每一代的筆數。總數最多是兩倍，每筆約 1–2 KB（主要是裝置的憑證鏈）
const PER_GENERATION: usize = 32_768;
/// 每一代的時間。票證最多可用兩倍（24 小時，與 rustls 發出的有效期相同）
const GENERATION_AGE: Duration = Duration::from_secs(12 * 60 * 60);

type Map = HashMap<Vec<u8>, Vec<u8>>;

struct Generations {
    current: Map,
    previous: Map,
    since: Instant,
}

/// 分成新舊兩代：新的一代滿了或太久，就丟掉舊的一代。所有操作都是 O(1)
pub struct SessionStore {
    inner: Mutex<Generations>,
    per_generation: usize,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new(PER_GENERATION)
    }
}

impl SessionStore {
    fn new(per_generation: usize) -> Self {
        Self {
            inner: Mutex::new(Generations {
                current: Map::new(),
                previous: Map::new(),
                since: Instant::now(),
            }),
            per_generation,
        }
    }

    /// 需要時換代；丟掉的那一代交給呼叫端，放開鎖之後才釋放記憶體
    fn rotated(&self, now: Instant) -> (MutexGuard<'_, Generations>, [Map; 2]) {
        let mut g = self.inner.lock().expect("session lock");
        let mut old = [Map::new(), Map::new()];
        let age = now.saturating_duration_since(g.since);
        if g.current.len() >= self.per_generation || age >= GENERATION_AGE {
            let current = std::mem::take(&mut g.current);
            old[0] = std::mem::replace(&mut g.previous, current);
            // 很久沒有連線：連剛換下來的那一代也過期了
            if age >= GENERATION_AGE * 2 {
                old[1] = std::mem::take(&mut g.previous);
            }
            g.since = now;
        }
        (g, old)
    }

    fn put_at(&self, key: Vec<u8>, value: Vec<u8>, now: Instant) {
        let (mut g, _old) = self.rotated(now);
        g.current.insert(key, value);
    }

    fn take_at(&self, key: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (mut g, _old) = self.rotated(now);
        g.current.remove(key).or_else(|| g.previous.remove(key))
    }

    fn get_at(&self, key: &[u8], now: Instant) -> Option<Vec<u8>> {
        let (g, _old) = self.rotated(now);
        g.current.get(key).or_else(|| g.previous.get(key)).cloned()
    }
}

/// 內容含工作階段金鑰，不印出來
impl std::fmt::Debug for SessionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionStore").finish_non_exhaustive()
    }
}

impl StoresServerSessions for SessionStore {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.put_at(key, value, Instant::now());
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.get_at(key, Instant::now())
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.take_at(key, Instant::now())
    }

    fn can_cache(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_works_once() {
        let s = SessionStore::default();
        assert!(s.can_cache() && s.put(vec![1], vec![10]));
        assert_eq!(s.get(&[1]), Some(vec![10]));
        assert_eq!(s.take(&[1]), Some(vec![10]));
        assert_eq!(s.take(&[1]), None);
        assert!(!format!("{s:?}").contains("10"), "金鑰不能進記錄");
    }

    #[test]
    fn size_is_bounded_and_recent_entries_survive() {
        let s = SessionStore::new(4);
        for i in 0..100 {
            s.put(vec![i], vec![i]);
        }
        let g = s.inner.lock().unwrap();
        assert!(g.current.len() + g.previous.len() <= 8);
        drop(g);
        assert_eq!(s.take(&[0]), None);
        for i in 96..100 {
            assert_eq!(s.take(&[i]), Some(vec![i]));
        }
    }

    #[test]
    fn entries_expire() {
        let s = SessionStore::default();
        let t = Instant::now();
        let hours = |h: u64| t + Duration::from_secs(h * 3600);
        s.put_at(vec![1], vec![1], t);
        s.put_at(vec![2], vec![2], hours(13));
        assert_eq!(s.get_at(&[1], hours(14)), Some(vec![1]), "還在舊的一代");
        assert_eq!(s.get_at(&[1], hours(26)), None);
        assert_eq!(s.get_at(&[2], hours(26)), Some(vec![2]));
        assert_eq!(s.take_at(&[2], hours(60)), None, "很久沒有連線");
    }
}
