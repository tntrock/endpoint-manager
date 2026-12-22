//! 漏洞資料的匯入、設定與記憶體快取。

use std::collections::HashMap;
use std::io::Read;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use super::kev::KevItem;
use super::msrc::Doc;
use super::{Fix, KEEP_DAYS, Product, Severity, Vuln, VulnSet, valid_cve};

/// 匯入檔的格式版本
const FORMAT: u32 = 1;
/// 匯入檔壓縮後與解壓縮後的上限（24 個月實際約 0.2 MB／5 MB）
pub const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUNDLE_JSON: u64 = 128 * 1024 * 1024;

/// 一次匯入的資料。自動更新只帶有改變的部分，離線匯入檔帶全部
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bundle {
    pub format: u32,
    /// 資料的時間
    #[serde(with = "protocol::timefmt::rfc3339")]
    pub created: OffsetDateTime,
    pub docs: Vec<Doc>,
    pub kev: Vec<KevItem>,
}

impl Bundle {
    pub fn new(created: OffsetDateTime, docs: Vec<Doc>, kev: Vec<KevItem>) -> Self {
        Self {
            format: FORMAT,
            created,
            docs,
            kev,
        }
    }

    pub fn to_gz(&self) -> anyhow::Result<Vec<u8>> {
        let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        serde_json::to_writer(&mut gz, self)?;
        Ok(gz.finish()?)
    }

    /// 讀取管理員上傳的匯入檔。內容要當成不可信：限制大小並重新檢查每個欄位
    pub fn from_gz(raw: &[u8], now: OffsetDateTime) -> anyhow::Result<Self> {
        let gz = flate2::read::GzDecoder::new(raw).take(MAX_BUNDLE_JSON);
        let b: Bundle = serde_json::from_reader(std::io::BufReader::new(gz))
            .map_err(|_| anyhow::anyhow!("檔案不是 vuln-fetch 產生的匯入檔，或已經損壞"))?;
        anyhow::ensure!(b.format == FORMAT, "不支援這個版本的匯入檔");
        anyhow::ensure!(
            b.created <= now + time::Duration::days(1),
            "匯入檔的時間在未來"
        );
        anyhow::ensure!(!b.docs.is_empty(), "匯入檔沒有微軟的資料");
        super::kev::check(&b.kev).map_err(|_| anyhow::anyhow!("匯入檔的 KEV 清單不完整"))?;
        anyhow::ensure!(b.fields_ok(), "匯入檔的內容不正確");
        Ok(b)
    }

    fn fields_ok(&self) -> bool {
        let max = i32::MAX as u32;
        self.kev.iter().all(|k| valid_cve(&k.cve))
            && self.docs.iter().all(|d| {
                d.id.len() <= 40
                    && d.modified.len() <= 40
                    && d.vulns.iter().all(|v| {
                        valid_cve(&v.cve)
                            && v.title.len() <= 2000
                            && v.cvss.is_none_or(|c| (0.0..=10.0).contains(&c))
                            && v.fixes.iter().all(|f| {
                                f.build <= max
                                    && f.ubr <= max
                                    && f.hotpatch.is_none_or(|h| h <= max)
                                    && f.kb.len() <= 8
                                    && f.kb.bytes().all(|b| b.is_ascii_digit())
                            })
                    })
            })
    }
}

/// 寫入一批資料；整批在同一個交易，失敗就保留原本的資料。
/// `docs` 只取代同編號的文件；`kev` 有內容才取代。全部寫完後由呼叫端呼叫 [`changed`]
pub async fn import(pool: &PgPool, b: &Bundle) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    lock(&mut tx).await?;
    for d in &b.docs {
        import_doc(&mut tx, d).await?;
    }
    let oldest = b.created.date() - time::Duration::days(KEEP_DAYS);
    sqlx::query("DELETE FROM vuln_docs WHERE released < $1")
        .bind(oldest)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM vulns v WHERE NOT EXISTS (SELECT 1 FROM vuln_windows w WHERE w.cve = v.cve)",
    )
    .execute(&mut *tx)
    .await?;
    if !b.kev.is_empty() {
        sqlx::query("DELETE FROM vuln_kev")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO vuln_kev (cve, added, due, ransomware) \
             SELECT * FROM UNNEST($1::text[], $2::date[], $3::date[], $4::bool[]) \
             ON CONFLICT (cve) DO NOTHING",
        )
        .bind(b.kev.iter().map(|k| k.cve.as_str()).collect::<Vec<_>>())
        .bind(b.kev.iter().map(|k| k.added).collect::<Vec<_>>())
        .bind(b.kev.iter().map(|k| k.due).collect::<Vec<_>>())
        .bind(b.kev.iter().map(|k| k.ransomware).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// 匯入檔：連同資料時間一起更新。比現有資料舊的檔案不匯入
pub async fn import_file(pool: &PgPool, b: &Bundle, actor: &str) -> anyhow::Result<()> {
    let newest: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT ok_at FROM vuln_feeds WHERE source = 'msrc'")
            .fetch_one(pool)
            .await?;
    anyhow::ensure!(
        newest.is_none_or(|t| b.created >= t),
        "匯入檔比現有的資料舊"
    );
    import(pool, b).await?;
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE vuln_feeds SET ok_at = $1, checked_at = now(), error = ''")
        .bind(b.created)
        .execute(&mut *tx)
        .await?;
    let created = protocol::timefmt::format_rfc3339(b.created)?;
    let detail = serde_json::json!({ "created": created, "docs": b.docs.len() });
    crate::audit::record(&mut tx, actor, "vulns_import", None, detail).await?;
    changed(&mut tx).await?;
    tx.commit().await?;
    Ok(())
}

async fn lock(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('vulns'))")
        .execute(conn)
        .await?;
    Ok(())
}

/// 記憶體快取作廢；有啟用「已知漏洞」規則時觸發合規重算
pub async fn changed(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE vuln_state SET version = gen_random_uuid()")
        .execute(&mut *conn)
        .await?;
    reevaluate(conn).await
}

async fn reevaluate(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE compliance_state SET generation = generation + 1 \
         WHERE EXISTS (SELECT 1 FROM compliance_rules WHERE kind = 'known_vulns' AND enabled)",
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// 每天重算一次「已知漏洞」規則：寬限天數與資料過舊都跟日期有關，沒有新資料也會改變
pub async fn daily(pool: &PgPool, today: Date) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let new_day = sqlx::query(
        "UPDATE vuln_state SET evaluated_on = $1 WHERE evaluated_on IS DISTINCT FROM $1",
    )
    .bind(today)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    if new_day {
        reevaluate(&mut tx).await?;
    }
    tx.commit().await?;
    Ok(new_day)
}

async fn import_doc(conn: &mut PgConnection, d: &Doc) -> Result<(), sqlx::Error> {
    // 連帶刪除這份文件原本的修正
    sqlx::query("DELETE FROM vuln_docs WHERE id = $1")
        .bind(&d.id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("INSERT INTO vuln_docs (id, released, modified) VALUES ($1, $2, $3)")
        .bind(&d.id)
        .bind(d.released)
        .bind(&d.modified)
        .execute(&mut *conn)
        .await?;
    // 同一個 CVE 在文件裡重複時以最後一筆為準（UPSERT 不能在同一個語句碰同一列兩次）
    let vulns: Vec<_> = d
        .vulns
        .iter()
        .map(|v| (v.cve.as_str(), v))
        .collect::<HashMap<_, _>>()
        .into_values()
        .collect();
    sqlx::query(
        "INSERT INTO vulns (cve, title, severity, cvss, exploited, released) \
         SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::real[], $5::bool[], $6::date[]) \
         ON CONFLICT (cve) DO UPDATE SET title = EXCLUDED.title, severity = EXCLUDED.severity, \
           cvss = EXCLUDED.cvss, exploited = EXCLUDED.exploited, \
           released = LEAST(vulns.released, EXCLUDED.released)",
    )
    .bind(vulns.iter().map(|v| v.cve.as_str()).collect::<Vec<_>>())
    .bind(vulns.iter().map(|v| v.title.as_str()).collect::<Vec<_>>())
    .bind(vulns.iter().map(|v| v.severity.as_str()).collect::<Vec<_>>())
    .bind(vulns.iter().map(|v| v.cvss).collect::<Vec<_>>())
    .bind(vulns.iter().map(|v| v.exploited).collect::<Vec<_>>())
    .bind(vulns.iter().map(|v| v.released).collect::<Vec<_>>())
    .execute(&mut *conn)
    .await?;
    let fixes: Vec<_> = vulns
        .iter()
        .flat_map(|v| v.fixes.iter().map(move |f| (v.cve.as_str(), f)))
        .collect();
    let int = |n: u32| i32::try_from(n).unwrap_or(i32::MAX);
    sqlx::query(
        "INSERT INTO vuln_windows (doc, cve, server, build, fixed_ubr, hotpatch_ubr, kb) \
         SELECT $1, * FROM UNNEST($2::text[], $3::bool[], $4::int[], $5::int[], $6::int[], $7::text[]) \
         ON CONFLICT DO NOTHING",
    )
    .bind(&d.id)
    .bind(fixes.iter().map(|f| f.0).collect::<Vec<_>>())
    .bind(fixes.iter().map(|f| f.1.server).collect::<Vec<_>>())
    .bind(fixes.iter().map(|f| int(f.1.build)).collect::<Vec<_>>())
    .bind(fixes.iter().map(|f| int(f.1.ubr)).collect::<Vec<_>>())
    .bind(fixes.iter().map(|f| f.1.hotpatch.map(int)).collect::<Vec<_>>())
    .bind(fixes.iter().map(|f| f.1.kb.as_str()).collect::<Vec<_>>())
    .execute(conn)
    .await?;
    Ok(())
}

/// 整個程序共用。version 是隨機的，不同資料庫（測試）不會互相誤用
static CACHE: Mutex<Option<Arc<VulnSet>>> = Mutex::new(None);
/// 同時只有一個在載入
static LOADING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn cached(version: Uuid) -> Option<Arc<VulnSet>> {
    let c = CACHE.lock().expect("vuln cache");
    c.as_ref().filter(|s| s.version == version).cloned()
}

/// 目前的漏洞資料；沒有改變就用記憶體裡的
pub async fn snapshot(conn: &mut PgConnection) -> Result<Arc<VulnSet>, sqlx::Error> {
    const VERSION: &str = "SELECT version FROM vuln_state";
    let version: Uuid = sqlx::query_scalar(VERSION).fetch_one(&mut *conn).await?;
    if let Some(s) = cached(version) {
        return Ok(s);
    }
    let _loading = LOADING.lock().await;
    if let Some(s) = cached(version) {
        return Ok(s);
    }
    let fresh = Arc::new(load(conn, version).await?);
    *CACHE.lock().expect("vuln cache") = Some(fresh.clone());
    Ok(fresh)
}

type VulnRow = (
    String,
    String,
    String,
    Option<f32>,
    bool,
    Date,
    bool,
    Option<Date>,
    Option<bool>,
);
type FixRow = (String, bool, i32, i32, Option<i32>, String);

async fn load(conn: &mut PgConnection, version: Uuid) -> Result<VulnSet, sqlx::Error> {
    let updated: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT ok_at FROM vuln_feeds WHERE source = 'msrc'")
            .fetch_one(&mut *conn)
            .await?;
    let rows: Vec<VulnRow> = sqlx::query_as(
        "SELECT v.cve, v.title, v.severity, v.cvss, v.exploited, v.released, \
                k.cve IS NOT NULL, k.due, k.ransomware \
         FROM vulns v LEFT JOIN vuln_kev k ON k.cve = v.cve ORDER BY v.cve",
    )
    .fetch_all(&mut *conn)
    .await?;
    let vulns: Vec<Vuln> = rows
        .into_iter()
        .map(
            |(cve, title, severity, cvss, exploited, released, kev, due, ransomware)| Vuln {
                cve,
                title,
                severity: Severity::parse(&severity),
                cvss,
                exploited: exploited || kev,
                released,
                due,
                ransomware: ransomware.unwrap_or(false),
            },
        )
        .collect();
    let index: HashMap<String, usize> = vulns
        .iter()
        .enumerate()
        .map(|(i, v)| (v.cve.clone(), i))
        .collect();
    let mut set = VulnSet::new(version, vulns, updated);
    // 同一個 CVE 出現在兩份文件：先修好的就算
    let rows: Vec<FixRow> = sqlx::query_as(
        "SELECT cve, server, build, min(fixed_ubr), min(hotpatch_ubr), \
                (array_agg(kb ORDER BY fixed_ubr))[1] \
         FROM vuln_windows GROUP BY cve, server, build",
    )
    .fetch_all(conn)
    .await?;
    let uint = |n: i32| u32::try_from(n).unwrap_or(0);
    for (cve, server, build, ubr, hotpatch, kb) in rows {
        let Some(vuln) = index.get(&cve).copied() else {
            continue;
        };
        let p = Product {
            server,
            build: uint(build),
        };
        set.add(
            p,
            Fix {
                vuln,
                ubr: uint(ubr),
                hotpatch: hotpatch.map(uint),
                kb,
            },
        );
    }
    Ok(set)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Feed {
    pub source: String,
    pub checked_at: Option<OffsetDateTime>,
    pub ok_at: Option<OffsetDateTime>,
    pub error: String,
}

pub async fn feeds(pool: &PgPool) -> Result<Vec<Feed>, sqlx::Error> {
    sqlx::query_as("SELECT source, checked_at, ok_at, error FROM vuln_feeds ORDER BY source DESC")
        .fetch_all(pool)
        .await
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Schedule {
    pub auto_update: bool,
    pub requested_at: Option<OffsetDateTime>,
    pub next_at: OffsetDateTime,
}

pub async fn schedule(pool: &PgPool) -> Result<Schedule, sqlx::Error> {
    sqlx::query_as("SELECT auto_update, requested_at, next_at FROM vuln_state")
        .fetch_one(pool)
        .await
}

pub async fn set_auto(pool: &PgPool, on: bool, actor: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    // 開啟後馬上更新一次
    let changed = sqlx::query(
        "UPDATE vuln_state SET auto_update = $1, \
           next_at = CASE WHEN $1 THEN now() ELSE next_at END WHERE auto_update <> $1",
    )
    .bind(on)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed > 0 {
        let detail = serde_json::json!({ "auto_update": on });
        crate::audit::record(&mut tx, actor, "vulns_settings", None, detail).await?;
    }
    tx.commit().await
}

/// 管理員要求現在更新一次（自動更新關閉時也可以）
pub async fn request(pool: &PgPool, actor: &str) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE vuln_state SET requested_at = now()")
        .execute(&mut *tx)
        .await?;
    crate::audit::record(&mut tx, actor, "vulns_fetch", None, serde_json::json!({})).await?;
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulns::msrc;
    use time::macros::{date, datetime};

    fn bundle() -> Bundle {
        let doc = msrc::parse_doc(
            &msrc::tests::info("2026-Dec"),
            msrc::tests::sample().to_string().as_bytes(),
        )
        .unwrap();
        let kev = (0..500)
            .map(|i| KevItem {
                cve: format!("CVE-2020-{}", 1000 + i),
                added: date!(2022 - 01 - 01),
                due: None,
                ransomware: false,
            })
            .collect();
        Bundle::new(datetime!(2026-12-22 0:00 UTC), vec![doc], kev)
    }

    #[test]
    fn bundle_files_round_trip_and_reject_bad_content() {
        let now = datetime!(2026-12-22 1:00 UTC);
        let b = bundle();
        assert_eq!(Bundle::from_gz(&b.to_gz().unwrap(), now).unwrap(), b);
        assert!(Bundle::from_gz(b"not gzip", now).is_err());
        let bad = |f: fn(&mut Bundle)| {
            let mut b = bundle();
            f(&mut b);
            Bundle::from_gz(&b.to_gz().unwrap(), now)
                .unwrap_err()
                .to_string()
        };
        assert!(bad(|b| b.format = 9).contains("版本"));
        assert!(bad(|b| b.created = datetime!(2027-01-22 0:00 UTC)).contains("未來"));
        assert!(bad(|b| b.docs.clear()).contains("微軟"));
        assert!(bad(|b| b.kev.truncate(3)).contains("KEV"));
        assert!(bad(|b| b.docs[0].vulns[0].cve = "x".into()).contains("內容"));
        assert!(bad(|b| b.docs[0].vulns[0].fixes[0].kb = "<b>".into()).contains("內容"));
        assert!(bad(|b| b.docs[0].vulns[0].cvss = Some(99.0)).contains("內容"));
    }
}
