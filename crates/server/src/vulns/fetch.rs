//! 下載漏洞資料。只連固定的官方網址，不送出任何裝置或軟體資訊。

use std::time::Duration;

use anyhow::{Context, ensure};
use sqlx::PgPool;
use time::OffsetDateTime;

use super::msrc::{self, Doc, DocInfo};
use super::store::{self, Bundle};
use super::{KEEP_DAYS, kev};

/// 單一檔案的上限（微軟最大的一份約 50 MB）
const MAX_BYTES: usize = 128 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// 背景工作多久看一次該不該更新
const POLL: Duration = Duration::from_secs(30);
/// 失敗後多久再試
const RETRY: time::Duration = time::Duration::hours(1);
/// 這麼近的文件每次都檢查，更早的一週一次：
/// 微軟幾乎每天都改版舊文件，每次全部重抓約 300 MB
const RECENT_DAYS: i64 = 92;
const OLD_EVERY: time::Duration = time::Duration::days(7);

#[derive(Debug, Clone)]
pub struct Sources {
    /// MSRC API 的根網址
    pub msrc: String,
    pub kev: String,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            msrc: "https://api.msrc.microsoft.com/cvrf/v3.0".into(),
            kev: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
                .into(),
        }
    }
}

/// 使用系統信任的根憑證；依環境變數 `HTTPS_PROXY` 使用公司 Proxy
pub fn client() -> anyhow::Result<reqwest::Client> {
    let native = rustls_native_certs::load_native_certs();
    let roots = native
        .certs
        .iter()
        .filter_map(|c| reqwest::Certificate::from_der(c.as_ref()).ok());
    Ok(reqwest::Client::builder()
        .tls_certs_only(roots)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent("endpoint-manager")
        .build()?)
}

async fn get(http: &reqwest::Client, url: &str) -> anyhow::Result<Vec<u8>> {
    let mut resp = http
        .get(url)
        .header("accept", "application/json")
        .send()
        .await?;
    ensure!(resp.status().is_success(), "{} from {url}", resp.status());
    let mut out = vec![];
    while let Some(c) = resp.chunk().await? {
        ensure!(out.len() + c.len() <= MAX_BYTES, "{url} is too large");
        out.extend_from_slice(&c);
    }
    Ok(out)
}

/// 解析放到 blocking 執行緒：一份文件二十幾 MB
async fn parse<T: Send + 'static>(
    f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    tokio::task::spawn_blocking(f).await?
}

async fn doc(http: &reqwest::Client, s: &Sources, info: DocInfo) -> anyhow::Result<Doc> {
    let raw = get(http, &format!("{}/cvrf/{}", s.msrc, info.id)).await?;
    let id = info.id.clone();
    parse(move || msrc::parse_doc(&info, &raw))
        .await
        .with_context(|| format!("parsing {id}"))
}

/// 最近 24 個月的文件，新的在前
async fn list(
    http: &reqwest::Client,
    s: &Sources,
    now: OffsetDateTime,
) -> anyhow::Result<Vec<DocInfo>> {
    let raw = get(http, &format!("{}/updates", s.msrc)).await?;
    let oldest = now.date() - time::Duration::days(KEEP_DAYS);
    let mut docs = msrc::parse_list(&raw).context("parsing the document list")?;
    docs.retain(|d| d.released().is_some_and(|r| r >= oldest));
    docs.sort_by_key(|d| std::cmp::Reverse(d.released()));
    ensure!(!docs.is_empty(), "no recent documents");
    Ok(docs)
}

async fn kev(http: &reqwest::Client, s: &Sources) -> anyhow::Result<Vec<kev::KevItem>> {
    let raw = get(http, &s.kev).await?;
    parse(move || kev::parse(&raw)).await.context("parsing KEV")
}

/// `vuln-fetch`：下載全部資料，給不能上網的伺服器匯入
pub async fn bundle(
    http: &reqwest::Client,
    s: &Sources,
    now: OffsetDateTime,
) -> anyhow::Result<Bundle> {
    let kev = kev(http, s).await?;
    let mut docs = vec![];
    for info in list(http, s, now).await? {
        tracing::info!(id = %info.id, "downloading");
        docs.push(doc(http, s, info).await?);
    }
    Ok(Bundle::new(now, docs, kev))
}

/// 下載有改變的微軟文件，每份各自寫入：中斷後不必從頭來。
async fn update_msrc(
    pool: &PgPool,
    http: &reqwest::Client,
    s: &Sources,
    now: OffsetDateTime,
) -> anyhow::Result<()> {
    let known: Vec<(String, String, OffsetDateTime)> =
        sqlx::query_as("SELECT id, modified, fetched_at FROM vuln_docs")
            .fetch_all(pool)
            .await?;
    let recent = now.date() - time::Duration::days(RECENT_DAYS);
    for info in list(http, s, now).await? {
        let skip = known.iter().any(|(id, modified, fetched)| {
            *id == info.id
                && (*modified == info.modified
                    || (info.released().is_some_and(|r| r < recent) && now - *fetched < OLD_EVERY))
        });
        if skip {
            continue;
        }
        let d = doc(http, s, info).await?;
        store::import(pool, &Bundle::new(now, vec![d], vec![])).await?;
    }
    Ok(())
}

async fn update_kev(
    pool: &PgPool,
    http: &reqwest::Client,
    s: &Sources,
    now: OffsetDateTime,
) -> anyhow::Result<()> {
    let items = kev(http, s).await?;
    Ok(store::import(pool, &Bundle::new(now, vec![], items)).await?)
}

/// 更新全部來源；一個失敗不影響另一個，失敗時保留原本的資料。回傳是否全部成功
pub async fn update(pool: &PgPool, http: &reqwest::Client, s: &Sources) -> anyhow::Result<bool> {
    let now = OffsetDateTime::now_utc();
    let results = [
        ("msrc", update_msrc(pool, http, s, now).await),
        ("kev", update_kev(pool, http, s, now).await),
    ];
    let mut all = true;
    for (source, r) in results {
        let error = r.err().map(|e| format!("{e:#}"));
        if let Some(e) = &error {
            all = false;
            tracing::warn!(source, error = %e, "vulnerability feed update failed");
        }
        sqlx::query(
            "UPDATE vuln_feeds SET checked_at = $2, error = $3, \
               ok_at = CASE WHEN $3 = '' THEN $2 ELSE ok_at END WHERE source = $1",
        )
        .bind(source)
        .bind(now)
        .bind(
            error
                .unwrap_or_default()
                .chars()
                .take(500)
                .collect::<String>(),
        )
        .execute(pool)
        .await?;
    }
    // 沒有新資料也要：資料時間是快取的一部分
    store::changed(&mut *pool.acquire().await?).await?;
    Ok(all)
}

/// 時間到了或管理員要求時更新一次；回傳有沒有執行
pub async fn tick(pool: &PgPool, http: &reqwest::Client, s: &Sources) -> anyhow::Result<bool> {
    let st = store::schedule(pool).await?;
    let due = st.auto_update && st.next_at <= OffsetDateTime::now_utc();
    if !due && st.requested_at.is_none() {
        return Ok(false);
    }
    let ok = update(pool, http, s).await?;
    // 隨機延遲：避免所有安裝都在同一時間下載
    let jitter = i64::from(uuid::Uuid::new_v4().as_bytes()[0]) * 60 / 2;
    let wait = if ok {
        time::Duration::days(1) + time::Duration::seconds(jitter)
    } else {
        RETRY
    };
    // 更新期間又按了一次「立即更新」：保留，下一輪再做
    sqlx::query(
        "UPDATE vuln_state SET next_at = $1, \
           requested_at = CASE WHEN requested_at = $2 THEN NULL ELSE requested_at END",
    )
    .bind(OffsetDateTime::now_utc() + wait)
    .bind(st.requested_at)
    .execute(pool)
    .await?;
    Ok(true)
}

pub fn spawn(pool: PgPool) -> anyhow::Result<()> {
    let http = client()?;
    tokio::spawn(async move {
        let sources = Sources::default();
        let mut every = tokio::time::interval(POLL);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            every.tick().await;
            if let Err(e) = tick(&pool, &http, &sources).await {
                tracing::error!(error = %format!("{e:#}"), "vulnerability update failed");
            }
        }
    });
    Ok(())
}
