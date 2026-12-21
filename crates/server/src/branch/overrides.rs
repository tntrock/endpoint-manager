//! 據點覆寫的報到、收集間隔與請求逾時（據點間隔規格）。沒有覆寫的項目沿用全域設定。

use std::collections::HashMap;

use anyhow::ensure;
use protocol::{MAX_REQUEST_TIMEOUT_SECS, MIN_REQUEST_TIMEOUT_SECS};
use sqlx::{PgConnection, PgPool};

use crate::audit;
use crate::commands::{Actor, CmdError};
use crate::db::{INTERVALS, MAX_INTERVAL_SECS, Settings, validate_interval};

const TIMEOUT_KEY: &str = "request_timeout_secs";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Overrides {
    /// 依 [`INTERVALS`] 的順序，秒
    pub intervals: [Option<u32>; 7],
    pub request_timeout: Option<u32>,
}

impl Overrides {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// 套用到全域設定上
    pub fn apply(&self, global: Settings) -> Settings {
        let v = global.values();
        Settings::from_values(std::array::from_fn(|i| self.intervals[i].unwrap_or(v[i])))
    }

    fn entries(&self) -> impl Iterator<Item = (&'static str, Option<u32>)> {
        INTERVALS
            .iter()
            .map(|i| i.0)
            .zip(self.intervals)
            .chain([(TIMEOUT_KEY, self.request_timeout)])
    }

    /// 超出範圍的值夾限：資料庫被改壞也不能讓整個據點不停報到
    fn set(&mut self, key: &str, secs: i32) {
        let secs = u32::try_from(secs).unwrap_or(0);
        if key == TIMEOUT_KEY {
            self.request_timeout =
                Some(secs.clamp(MIN_REQUEST_TIMEOUT_SECS, MAX_REQUEST_TIMEOUT_SECS));
        } else if let Some(i) = INTERVALS.iter().position(|f| f.0 == key) {
            self.intervals[i] = Some(secs.clamp(INTERVALS[i].3, MAX_INTERVAL_SECS));
        }
    }

    /// 超出範圍時回給使用者看的訊息
    pub fn validate(&self) -> Result<(), String> {
        for (i, v) in self.intervals.iter().enumerate() {
            if let Some(v) = v {
                validate_interval(i, *v)?;
            }
        }
        match self.request_timeout {
            Some(t) if !(MIN_REQUEST_TIMEOUT_SECS..=MAX_REQUEST_TIMEOUT_SECS).contains(&t) => {
                Err(format!(
                    "請求逾時必須介於 {MIN_REQUEST_TIMEOUT_SECS} 到 {MAX_REQUEST_TIMEOUT_SECS} 秒"
                ))
            }
            _ => Ok(()),
        }
    }
}

/// 全部據點的覆寫；沒有覆寫的據點不在裡面
pub async fn load_all(conn: &mut PgConnection) -> Result<HashMap<i64, Overrides>, sqlx::Error> {
    let rows: Vec<(i64, String, i32)> =
        sqlx::query_as("SELECT site_id, key, secs FROM site_overrides")
            .fetch_all(conn)
            .await?;
    let mut out: HashMap<i64, Overrides> = HashMap::new();
    for (site, key, secs) in rows {
        out.entry(site).or_default().set(&key, secs);
    }
    Ok(out)
}

pub async fn load(conn: &mut PgConnection, site: i64) -> Result<Overrides, sqlx::Error> {
    let rows: Vec<(String, i32)> =
        sqlx::query_as("SELECT key, secs FROM site_overrides WHERE site_id = $1")
            .bind(site)
            .fetch_all(conn)
            .await?;
    let mut o = Overrides::default();
    for (key, secs) in rows {
        o.set(&key, secs);
    }
    Ok(o)
}

/// 平台管理員修改據點的覆寫，寫稽核記錄（含舊值；null 代表沿用全域）
pub async fn save(pool: &PgPool, site: i64, new: &Overrides, actor: &Actor) -> anyhow::Result<()> {
    ensure!(actor.platform, "只有平台管理員可以修改");
    new.validate().map_err(anyhow::Error::msg)?;
    let mut tx = pool.begin().await?;
    // 鎖住據點再讀舊值：兩人同時修改時，稽核記錄的舊值才正確
    let name: String = sqlx::query_scalar("SELECT name FROM sites WHERE id = $1 FOR UPDATE")
        .bind(site)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| CmdError::NotFound("據點不存在".into()))?;
    let old = load(&mut tx, site).await?;
    let mut detail = serde_json::Map::new();
    for ((key, new), (_, old)) in new.entries().zip(old.entries()) {
        if new == old {
            continue;
        }
        detail.insert(key.into(), serde_json::json!({ "old": old, "new": new }));
        let q = match new {
            Some(secs) => sqlx::query(
                "INSERT INTO site_overrides (site_id, key, secs) VALUES ($1, $2, $3) \
                 ON CONFLICT (site_id, key) DO UPDATE SET secs = EXCLUDED.secs",
            )
            .bind(site)
            .bind(key)
            .bind(i32::try_from(secs)?),
            None => sqlx::query("DELETE FROM site_overrides WHERE site_id = $1 AND key = $2")
                .bind(site)
                .bind(key),
        };
        q.execute(&mut *tx).await?;
    }
    if detail.is_empty() {
        return Ok(());
    }
    sqlx::query("UPDATE branch_state SET generation = generation + 1")
        .execute(&mut *tx)
        .await?;
    let detail = serde_json::Value::Object(detail);
    audit::record(
        &mut tx,
        &actor.username,
        "site_intervals",
        Some(&name),
        detail,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overrides_replace_only_what_is_set() {
        let global = Settings::from_values([60, 3600, 3600, 3600, 86400, 3600, 3600]);
        let mut o = Overrides::default();
        assert!(o.is_empty());
        assert_eq!(o.apply(global.clone()), global);
        o.set("checkin_interval_secs", 600);
        o.set("request_timeout_secs", 5);
        o.set("software_interval_secs", 1);
        o.set("unknown", 9);
        assert_eq!(o.request_timeout, Some(60), "壞值夾限");
        assert_eq!(
            o.apply(global).values(),
            [600, 300, 3600, 3600, 86400, 3600, 3600]
        );
    }

    #[test]
    fn validation_names_the_field() {
        let mut o = Overrides::default();
        o.intervals[0] = Some(29);
        assert!(o.validate().unwrap_err().starts_with("報到的間隔"));
        o.intervals[0] = None;
        o.request_timeout = Some(601);
        assert!(o.validate().unwrap_err().contains("請求逾時"));
        o.request_timeout = Some(600);
        assert_eq!(o.validate(), Ok(()));
    }
}
