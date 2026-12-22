//! 弱點頁（弱點比對規格 §7）：清單、CVE 頁、裝置分頁與資料來源。
//!
//! 結果只跟 Windows 版本有關：先把範圍內的裝置依版本分組，再比對一次，不必逐台計算。

use std::collections::HashMap;

use askama::Template;
use axum::body::Body;
use axum::extract::{Path, Query, RawForm, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

use super::auth::{AdminSession, Nav, Session, check_csrf, platform};
use super::devices::{SelectOption, db_error, group_options};
use super::{fmt_time, not_found, render};
use crate::AppState;
use crate::error::AppError;
use crate::vulns::{
    Product, Severity, State as VulnState, VulnSet, device_version, product_label, store,
};

/// 清單最多列幾個 CVE
const LIMIT: usize = 500;
/// CVE 頁最多列幾台
const DEVICE_LIMIT: i64 = 2000;

/// $1 全部裝置、$2 範圍內的群組、$3 群組篩選（NULL＝全部、-1＝未分組）
const SCOPED: &str = "d.os_family = 'windows' AND d.status NOT IN ('retired', 'pending_approval') \
     AND ($1::bool OR d.group_id = ANY($2::bigint[])) \
     AND ($3::bigint IS NULL OR d.group_id = $3 OR ($3 = -1 AND d.group_id IS NULL))";
const SERVER: &str = "coalesce(d.os_caption ILIKE '%server%', false)";

/// 版本相同的裝置
struct Cohort {
    server: bool,
    build: Option<String>,
    ubr: Option<i32>,
    devices: i64,
}

impl Cohort {
    fn version(&self) -> Option<(Product, u32)> {
        let ubr = self.ubr.and_then(|u| u32::try_from(u).ok());
        device_version(self.server, self.build.as_deref(), ubr)
    }
}

async fn cohorts(
    pool: &PgPool,
    s: &Session,
    group: Option<i64>,
) -> Result<Vec<Cohort>, sqlx::Error> {
    let rows: Vec<(bool, Option<String>, Option<i32>, i64)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SERVER}, d.os_build, d.os_ubr, count(*) FROM devices d WHERE {SCOPED} \
             GROUP BY 1, 2, 3"
        )))
        .bind(s.all_devices())
        .bind(&s.groups)
        .bind(group)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(server, build, ubr, devices)| Cohort {
            server,
            build,
            ubr,
            devices,
        })
        .collect())
}

async fn snapshot(pool: &PgPool) -> Result<std::sync::Arc<VulnSet>, sqlx::Error> {
    store::snapshot(&mut *pool.acquire().await?).await
}

/// 有已遭利用漏洞沒修的裝置數（總覽用）
pub async fn exploited_devices(pool: &PgPool, s: &Session) -> Result<i64, sqlx::Error> {
    let set = snapshot(pool).await?;
    if set.is_empty() {
        return Ok(0);
    }
    Ok(cohorts(pool, s, None)
        .await?
        .iter()
        .filter(|c| {
            let a = set.assess(c.version());
            a.open.iter().any(|f| set.vulns[f.vuln].exploited)
        })
        .map(|c| c.devices)
        .sum())
}

fn severity_tone(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "bad",
        Severity::Important => "warn",
        _ => "off",
    }
}

#[derive(Deserialize)]
pub struct ListQuery {
    /// CVE 編號或標題
    #[serde(default)]
    q: String,
    #[serde(default)]
    group: String,
    /// 最低的嚴重程度
    #[serde(default)]
    severity: String,
    #[serde(default)]
    exploited: bool,
}

pub struct VulnRow {
    pub cve: String,
    pub title: String,
    pub severity: &'static str,
    pub tone: &'static str,
    pub cvss: String,
    pub exploited: bool,
    pub ransomware: bool,
    pub due: String,
    pub released: String,
    /// 清單：裝置數
    pub devices: i64,
    /// 裝置分頁：修正版號與 KB
    pub fixed: String,
    pub kb: String,
}

fn row(v: &crate::vulns::Vuln) -> VulnRow {
    let date = protocol::timefmt::format_date;
    VulnRow {
        cve: v.cve.clone(),
        title: v.title.clone(),
        severity: v.severity.label(),
        tone: severity_tone(v.severity),
        cvss: v.cvss.map(|c| format!("{c:.1}")).unwrap_or_default(),
        exploited: v.exploited,
        ransomware: v.ransomware,
        due: v.due.map(date).unwrap_or_default(),
        released: date(v.released),
        devices: 0,
        fixed: String::new(),
        kb: String::new(),
    }
}

/// 資料狀態：沒有資料或過舊時頁面上方的提醒
fn feed_notice(set: &VulnSet, now: OffsetDateTime) -> &'static str {
    if set.is_empty() {
        "還沒有漏洞資料，下面不代表沒有漏洞。"
    } else if set.is_stale(now) {
        "漏洞資料超過 7 天沒有更新，可能少列最近的漏洞。"
    } else {
        ""
    }
}

#[derive(Template)]
#[template(path = "vulns.html")]
struct ListPage {
    nav: Nav,
    q: String,
    exploited: bool,
    severities: Vec<SelectOption>,
    groups: Vec<SelectOption>,
    rows: Vec<VulnRow>,
    truncated: bool,
    notice: &'static str,
    updated: String,
    /// 有漏洞沒修的裝置、其中有已遭利用漏洞的
    affected: i64,
    affected_exploited: i64,
    total: i64,
    /// 判斷不完整的裝置：(原因, 台數)
    unknown: Vec<(&'static str, i64)>,
}

pub async fn list(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Query(q): Query<ListQuery>,
) -> Result<Response, AppError> {
    let group: Option<i64> = if q.group == "none" {
        Some(-1)
    } else {
        q.group.parse().ok()
    };
    let set = snapshot(&st.pool).await?;
    let mut counts = vec![0i64; set.vulns.len()];
    let (mut affected, mut affected_exploited, mut total) = (0, 0, 0);
    let mut unknown: HashMap<VulnState, i64> = HashMap::new();
    for c in cohorts(&st.pool, &s, group).await? {
        total += c.devices;
        let a = set.assess(c.version());
        for f in &a.open {
            counts[f.vuln] += c.devices;
        }
        if !a.open.is_empty() {
            affected += c.devices;
        }
        if a.open.iter().any(|f| set.vulns[f.vuln].exploited) {
            affected_exploited += c.devices;
        }
        if !matches!(a.state, VulnState::Known | VulnState::NoFeed) {
            *unknown.entry(a.state).or_default() += c.devices;
        }
    }
    let text = q.q.trim().to_lowercase();
    let min = Severity::parse(&q.severity);
    let mut hits: Vec<(usize, i64)> = counts
        .into_iter()
        .enumerate()
        .filter(|(i, n)| {
            let v = &set.vulns[*i];
            *n > 0
                && (!q.exploited || v.exploited)
                && v.severity >= min
                && (v.cve.to_lowercase().contains(&text) || v.title.to_lowercase().contains(&text))
        })
        .collect();
    hits.sort_by_key(|(i, n)| {
        let v = &set.vulns[*i];
        std::cmp::Reverse((v.exploited, v.severity, *n, v.released, *i))
    });
    let truncated = hits.len() > LIMIT;
    let mut unknown: Vec<(&'static str, i64)> =
        unknown.into_iter().map(|(k, n)| (k.label(), n)).collect();
    unknown.sort();
    let mut severities = vec![SelectOption {
        value: String::new(),
        label: "所有嚴重程度".into(),
        selected: min == Severity::Unrated,
    }];
    severities.extend(Severity::RATED.map(|x| SelectOption {
        value: x.as_str().into(),
        label: match x {
            Severity::Critical => x.label().into(),
            _ => format!("{}以上", x.label()),
        },
        selected: x == min,
    }));
    Ok(render(&ListPage {
        nav: Nav::new(&s, "vulns"),
        exploited: q.exploited,
        severities,
        groups: group_options(&st, &s, &q.group, true).await?,
        rows: hits
            .iter()
            .take(LIMIT)
            .map(|(i, n)| VulnRow {
                devices: *n,
                ..row(&set.vulns[*i])
            })
            .collect(),
        truncated,
        notice: feed_notice(&set, OffsetDateTime::now_utc()),
        updated: fmt_time(&st, set.updated),
        affected,
        affected_exploited,
        total,
        unknown,
        q: q.q,
    }))
}

pub struct FixRow {
    pub product: String,
    pub version: String,
    pub hotpatch: String,
    pub kb: String,
}

pub struct DeviceRow {
    pub id: Uuid,
    pub hostname: String,
    pub group: String,
    pub version: String,
    pub fixed: String,
}

#[derive(Template)]
#[template(path = "vuln_detail.html")]
struct DetailPage {
    nav: Nav,
    v: VulnRow,
    fixes: Vec<FixRow>,
    rows: Vec<DeviceRow>,
    affected: i64,
    truncated: bool,
}

type DeviceDbRow = (Uuid, String, Option<String>, bool, String, i32);

pub async fn detail(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(cve): Path<String>,
) -> Result<Response, AppError> {
    let set = snapshot(&st.pool).await?;
    let Some(vuln) = set.vulns.iter().position(|v| v.cve == cve) else {
        return Ok(not_found());
    };
    let (mut servers, mut builds, mut ubrs, mut affected) = (vec![], vec![], vec![], 0);
    for c in cohorts(&st.pool, &s, None).await? {
        let a = set.assess(c.version());
        if a.open.iter().any(|f| f.vuln == vuln)
            && let (Some(build), Some(ubr)) = (c.build, c.ubr)
        {
            affected += c.devices;
            servers.push(c.server);
            builds.push(build);
            ubrs.push(ubr);
        }
    }
    let rows: Vec<DeviceDbRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT d.id, d.hostname, g.name, {SERVER}, d.os_build, d.os_ubr \
         FROM devices d LEFT JOIN device_groups g ON g.id = d.group_id \
         JOIN UNNEST($4::bool[], $5::text[], $6::int[]) AS a(server, build, ubr) \
           ON a.server = {SERVER} AND a.build = d.os_build AND a.ubr = d.os_ubr \
         WHERE {SCOPED} ORDER BY lower(d.hostname), d.id LIMIT $7"
    )))
    .bind(s.all_devices())
    .bind(&s.groups)
    .bind(None::<i64>)
    .bind(&servers)
    .bind(&builds)
    .bind(&ubrs)
    .bind(DEVICE_LIMIT)
    .fetch_all(&st.pool)
    .await?;
    let fixes = set.fixed_in(vuln);
    Ok(render(&DetailPage {
        nav: Nav::new(&s, "vulns"),
        v: row(&set.vulns[vuln]),
        truncated: affected > rows.len() as i64,
        affected,
        rows: rows
            .into_iter()
            .map(|(id, hostname, group, server, build, ubr)| {
                let fixed = fixes
                    .iter()
                    .find(|(p, _)| p.server == server && p.build.to_string() == build.trim())
                    .map(|(p, f)| format!("{}.{}", p.build, f.ubr));
                DeviceRow {
                    id,
                    hostname,
                    group: group.unwrap_or_else(|| "未分組".into()),
                    version: format!("{build}.{ubr}"),
                    fixed: fixed.unwrap_or_default(),
                }
            })
            .collect(),
        fixes: fixes
            .iter()
            .map(|(p, f)| FixRow {
                product: product_label(*p),
                version: format!("{}.{}", p.build, f.ubr),
                hotpatch: f
                    .hotpatch
                    .map(|h| format!("{}.{h}", p.build))
                    .unwrap_or_default(),
                kb: f.kb.clone(),
            })
            .collect(),
    }))
}

/// 這台還沒修正的漏洞：(總數, 重大, 已遭利用)；裝置頁的問題清單用
pub async fn device_summary(
    pool: &PgPool,
    id: Uuid,
) -> Result<Option<(usize, usize, usize)>, sqlx::Error> {
    let set = snapshot(pool).await?;
    let version = version_of(pool, id).await?;
    let a = set.assess(version);
    if a.open.is_empty() {
        return Ok(None);
    }
    let n = |f: fn(&crate::vulns::Vuln) -> bool| {
        a.open.iter().filter(|x| f(&set.vulns[x.vuln])).count()
    };
    Ok(Some((
        a.open.len(),
        n(|v| v.severity == Severity::Critical),
        n(|v| v.exploited),
    )))
}

async fn version_of(pool: &PgPool, id: Uuid) -> Result<Option<(Product, u32)>, sqlx::Error> {
    let (server, build, ubr): (bool, Option<String>, Option<i32>) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {SERVER}, d.os_build, d.os_ubr FROM devices d WHERE d.id = $1"
        )))
        .bind(id)
        .fetch_one(pool)
        .await?;
    let ubr = ubr.and_then(|u| u32::try_from(u).ok());
    Ok(device_version(server, build.as_deref(), ubr))
}

#[derive(Template)]
#[template(path = "vulns_tab.html")]
struct DeviceTab {
    notice: &'static str,
    /// 判斷不完整的原因
    state: &'static str,
    /// 資料只有 24 個月：可能有更早的漏洞沒列出來
    at_least: bool,
    unsupported: bool,
    current: String,
    total: usize,
    critical: usize,
    exploited: usize,
    target: String,
    target_kb: String,
    updated: String,
    rows: Vec<VulnRow>,
    truncated: bool,
}

pub async fn device_tab(st: &AppState, id: Uuid) -> Result<Response, AppError> {
    let set = snapshot(&st.pool).await?;
    let version = version_of(&st.pool, id).await?;
    let mut a = set.assess(version);
    a.open
        .sort_by_key(|f| std::cmp::Reverse((set.vulns[f.vuln].rank(), f.vuln)));
    let count = |f: fn(&crate::vulns::Vuln) -> bool| {
        a.open.iter().filter(|x| f(&set.vulns[x.vuln])).count()
    };
    let build = version.map(|(p, _)| p.build).unwrap_or_default();
    let known = version.and_then(|(p, _)| set.build(p));
    let target = a.open.iter().max_by_key(|f| f.ubr);
    Ok(render(&DeviceTab {
        notice: feed_notice(&set, OffsetDateTime::now_utc()),
        state: match a.state {
            VulnState::NoFeed => "",
            other => other.label(),
        },
        unsupported: a.state == VulnState::Unsupported,
        // 資料裡這個版本的每一個修正都還沒裝，或停止支援後就沒有資料
        at_least: a.state == VulnState::Unsupported
            || known.is_some_and(|b| b.fixes.len() == a.open.len()),
        current: version
            .map(|(p, u)| format!("{}（{}.{u}）", product_label(p), p.build))
            .unwrap_or_default(),
        total: a.open.len(),
        critical: count(|v| v.severity == Severity::Critical),
        exploited: count(|v| v.exploited),
        target: target
            .map(|f| format!("{build}.{}", f.ubr))
            .unwrap_or_default(),
        target_kb: target.map(|f| f.kb.clone()).unwrap_or_default(),
        updated: fmt_time(st, set.updated),
        truncated: a.open.len() > LIMIT,
        rows: a
            .open
            .iter()
            .take(LIMIT)
            .map(|f| VulnRow {
                fixed: format!("{build}.{}", f.ubr),
                kb: f.kb.clone(),
                ..row(&set.vulns[f.vuln])
            })
            .collect(),
    }))
}

pub struct FeedRow {
    pub name: &'static str,
    pub url: &'static str,
    pub ok_at: String,
    pub checked_at: String,
    pub error: String,
    pub stale: bool,
}

#[derive(Template)]
#[template(path = "vuln_sources.html")]
struct SourcesPage {
    nav: Nav,
    feeds: Vec<FeedRow>,
    auto_update: bool,
    /// 已經要求更新，等背景工作執行
    pending: bool,
    next: String,
    cves: usize,
    saved: bool,
    imported: bool,
}

#[derive(Deserialize)]
pub struct SourcesQuery {
    #[serde(default)]
    saved: bool,
    #[serde(default)]
    imported: bool,
}

pub async fn sources(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Query(q): Query<SourcesQuery>,
) -> Result<Response, Response> {
    platform(&s)?;
    let feeds = store::feeds(&st.pool).await.map_err(db_error)?;
    let sch = store::schedule(&st.pool).await.map_err(db_error)?;
    let set = snapshot(&st.pool).await.map_err(db_error)?;
    let now = OffsetDateTime::now_utc();
    Ok(render(&SourcesPage {
        nav: Nav::new(&s, "vulns"),
        feeds: feeds
            .into_iter()
            .map(|f| {
                let (name, url) = if f.source == "msrc" {
                    (
                        "微軟安全性更新（MSRC）",
                        "https://msrc.microsoft.com/update-guide",
                    )
                } else {
                    (
                        "CISA 已遭利用漏洞清單（KEV）",
                        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                    )
                };
                FeedRow {
                    name,
                    url,
                    stale: f.ok_at.is_none_or(|t| now - t > crate::vulns::STALE),
                    ok_at: fmt_time(&st, f.ok_at),
                    checked_at: fmt_time(&st, f.checked_at),
                    error: f.error,
                }
            })
            .collect(),
        next: if sch.auto_update {
            fmt_time(&st, Some(sch.next_at.max(now)))
        } else {
            String::new()
        },
        auto_update: sch.auto_update,
        pending: sch.requested_at.is_some(),
        cves: set.vulns.len(),
        saved: q.saved,
        imported: q.imported,
    }))
}

fn field(raw: &[u8], key: &str) -> String {
    form_urlencoded::parse(raw)
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

pub async fn save_sources(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    check_csrf(&s, &field(&raw, "csrf"))?;
    platform(&s)?;
    store::set_auto(&st.pool, field(&raw, "auto") == "1", &s.username)
        .await
        .map_err(db_error)?;
    Ok(Redirect::to("/vulnerabilities/sources?saved=true").into_response())
}

pub async fn fetch_now(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    check_csrf(&s, &field(&raw, "csrf"))?;
    platform(&s)?;
    store::request(&st.pool, &s.username)
        .await
        .map_err(db_error)?;
    Ok(Redirect::to("/vulnerabilities/sources").into_response())
}

/// 同時只處理一個匯入檔：解壓縮後上限 128 MB
static IMPORT_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// 匯入 `vuln-fetch` 產生的檔案（PUT 原始內容）
pub async fn import(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    let bad = |m: String| (StatusCode::BAD_REQUEST, m).into_response();
    let token = headers.get("x-csrf-token").and_then(|v| v.to_str().ok());
    check_csrf(&s, token.unwrap_or(""))?;
    platform(&s)?;
    let Ok(_slot) = IMPORT_SLOT.try_acquire() else {
        return Err(bad("另一個匯入正在執行，請稍後再試".into()));
    };
    let raw = axum::body::to_bytes(body, store::MAX_BUNDLE_BYTES)
        .await
        .map_err(|_| bad("檔案太大或上傳中斷".into()))?;
    let bundle = tokio::task::spawn_blocking(move || {
        store::Bundle::from_gz(&raw, OffsetDateTime::now_utc())
    })
    .await
    .map_err(|_| bad("讀取檔案失敗".into()))?
    .map_err(|e| bad(e.to_string()))?;
    store::import_file(&st.pool, &bundle, &s.username)
        .await
        .map_err(|e| match e.downcast::<sqlx::Error>() {
            Ok(e) => db_error(e),
            Err(e) => bad(e.to_string()),
        })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
