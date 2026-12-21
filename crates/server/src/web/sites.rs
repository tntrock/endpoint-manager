//! 據點（分點快取）：清單、新增、編輯、刪除。只限平台管理員。

use std::collections::HashMap;

use askama::Template;
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::auth::{AdminSession, Nav, Session, check_csrf, platform};
use super::devices::db_error;
use super::login::CsrfForm;
use super::packages::human_size;
use super::site_traffic::{peak_text, trouble_pct, trouble_tag};
use super::{not_found, render};
use crate::AppState;
use crate::branch::sites::{self, SiteInput};

/// 快取狀態的顯示文字
pub fn cache_status_label(status: &str) -> &'static str {
    match status {
        "active" => "使用中",
        "disabled" => "已停用",
        "pending" => "待核准",
        "rejected" => "已拒絕",
        _ => "未知",
    }
}

pub struct SiteRow {
    pub id: i64,
    pub name: String,
    pub cidrs: Vec<String>,
    pub cache: String,
    pub fallback: bool,
    pub bandwidth: String,
    pub disk_gb: i32,
    pub devices: i64,
    /// 最近 7 天（上行, 下行）
    pub traffic: Option<(String, String)>,
    pub peak: Option<(String, String)>,
    /// 失敗的請求比例與標籤（class, 文字）
    pub quality: Option<(String, &'static str, &'static str)>,
    /// 有自訂的間隔或逾時
    pub custom: bool,
}

#[derive(Template)]
#[template(path = "sites.html")]
struct SitesPage {
    nav: Nav,
    rows: Vec<SiteRow>,
    /// 最近 7 天有未對應據點的流量
    unmapped: String,
}

/// 據點最近 7 天的流量與連線品質
#[derive(sqlx::FromRow)]
struct Recent {
    site_id: i64,
    bytes_in: i64,
    bytes_out: i64,
    peak_in: i64,
    peak_out: i64,
    failed: i64,
    ok: i64,
}

async fn recent_traffic(st: &AppState) -> Result<HashMap<i64, Recent>, sqlx::Error> {
    let rows: Vec<Recent> = sqlx::query_as(
        "SELECT t.site_id, t.i AS bytes_in, t.o AS bytes_out, \
                COALESCE(l.i, 0) AS peak_in, COALESCE(l.o, 0) AS peak_out, \
                COALESCE(l.failed, 0) AS failed, COALESCE(l.ok, 0) AS ok FROM \
           (SELECT site_id, sum(bytes_in)::bigint AS i, sum(bytes_out)::bigint AS o \
            FROM site_traffic WHERE hour > now() - interval '7 days' GROUP BY site_id) t \
         LEFT JOIN (SELECT site_id, max(peak_in) AS i, max(peak_out) AS o, \
                   sum(connect_failed + timed_out + interrupted)::bigint AS failed, \
                   sum(ok)::bigint AS ok \
            FROM site_link WHERE hour > now() - interval '7 days' GROUP BY site_id) l \
           ON l.site_id = t.site_id",
    )
    .fetch_all(&st.pool)
    .await?;
    Ok(rows.into_iter().map(|r| (r.site_id, r)).collect())
}

type Row = (
    i64,
    String,
    Vec<String>,
    bool,
    Option<i32>,
    i32,
    Option<String>,
    Option<String>,
    i64,
    Option<i32>,
    Option<i32>,
    bool,
);

pub async fn list(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
) -> Result<Response, Response> {
    platform(&s)?;
    // 每台裝置只解析一次 IP（try_inet 有例外處理）。MATERIALIZED：否則 PostgreSQL 會把 CTE 內嵌到
    // 每個據點的子查詢，變成據點數 × 裝置數次（30k 台、50 個據點：1.26 秒 → 0.21 秒）
    let rows: Vec<Row> = sqlx::query_as(
        "WITH d AS MATERIALIZED (SELECT try_inet(last_ip) AS ip FROM devices \
                    WHERE status = 'active' AND last_ip IS NOT NULL) \
         SELECT s.id, s.name, s.cidrs::text[], s.fallback_to_central, s.bandwidth_limit_mbps, \
                s.disk_limit_gb, c.name, c.status, \
                (SELECT count(*) FROM d WHERE d.ip <<= ANY(s.cidrs)), \
                s.link_up_mbps, s.link_down_mbps, \
                EXISTS (SELECT 1 FROM site_overrides o WHERE o.site_id = s.id) \
         FROM sites s LEFT JOIN caches c ON c.site_id = s.id \
         ORDER BY lower(s.name), s.id",
    )
    .fetch_all(&st.pool)
    .await
    .map_err(db_error)?;
    let traffic = recent_traffic(&st).await.map_err(db_error)?;
    let unmapped = traffic
        .get(&crate::traffic::UNMAPPED)
        .map(|t| human_size(t.bytes_in + t.bytes_out))
        .unwrap_or_default();
    let rows = rows
        .into_iter()
        .map(
            |(id, name, cidrs, fallback, bw, disk_gb, cache, status, devices, up, down, custom)| {
                SiteRow {
                    id,
                    custom,
                    name,
                    cidrs,
                    cache: match (cache, status) {
                        (Some(c), Some(st)) => format!("{c}（{}）", cache_status_label(&st)),
                        _ => "—".into(),
                    },
                    fallback,
                    bandwidth: bw
                        .map(|b| format!("{b} Mbps"))
                        .unwrap_or_else(|| "不限".into()),
                    disk_gb,
                    devices,
                    traffic: traffic
                        .get(&id)
                        .map(|t| (human_size(t.bytes_in), human_size(t.bytes_out))),
                    peak: traffic
                        .get(&id)
                        .map(|t| (peak_text(t.peak_in, up), peak_text(t.peak_out, down))),
                    quality: traffic
                        .get(&id)
                        .and_then(|t| trouble_pct(t.failed, t.ok))
                        .map(|p| {
                            let (class, label) = trouble_tag(p);
                            (format!("{p:.1}%"), class, label)
                        }),
                }
            },
        )
        .collect();
    Ok(render(&SitesPage {
        nav: Nav::new(&s, "sites"),
        rows,
        unmapped,
    }))
}

#[derive(Deserialize, Default)]
pub struct SiteForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub cidrs: String,
    #[serde(default)]
    pub fallback: Option<String>,
    #[serde(default)]
    pub bandwidth: String,
    #[serde(default)]
    pub disk_gb: String,
    #[serde(default)]
    pub link_up: String,
    #[serde(default)]
    pub link_down: String,
}

/// 選填的整數欄位（Mbps）；空白是 None
fn optional_mbps(v: &str, name: &str) -> Result<Option<i32>, String> {
    match v.trim() {
        "" => Ok(None),
        b => b
            .parse()
            .map(Some)
            .map_err(|_| format!("{name}要是整數（Mbps）")),
    }
}

/// 表單重新顯示用的欄位
pub struct Fields {
    pub name: String,
    pub cidrs: String,
    pub fallback: bool,
    pub bandwidth: String,
    pub disk_gb: String,
    pub link_up: String,
    pub link_down: String,
}

impl SiteForm {
    fn fields(&self) -> Fields {
        Fields {
            name: self.name.clone(),
            cidrs: self.cidrs.clone(),
            fallback: self.fallback.is_some(),
            bandwidth: self.bandwidth.clone(),
            disk_gb: self.disk_gb.clone(),
            link_up: self.link_up.clone(),
            link_down: self.link_down.clone(),
        }
    }

    fn to_input(&self) -> Result<SiteInput, String> {
        let bandwidth_limit_mbps = optional_mbps(&self.bandwidth, "頻寬上限")?;
        let disk_limit_gb = self
            .disk_gb
            .trim()
            .parse()
            .map_err(|_| "磁碟上限要是整數（GB）".to_string())?;
        Ok(SiteInput {
            name: self.name.clone(),
            cidrs: self
                .cidrs
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect(),
            fallback_to_central: self.fallback.is_some(),
            bandwidth_limit_mbps,
            disk_limit_gb,
            link_up_mbps: optional_mbps(&self.link_up, "線路頻寬")?,
            link_down_mbps: optional_mbps(&self.link_down, "線路頻寬")?,
        })
    }
}

#[derive(Template)]
#[template(path = "site_form.html")]
struct FormPage {
    nav: Nav,
    /// None：新增
    id: Option<i64>,
    f: Fields,
    error: Option<String>,
}

fn form(s: &Session, id: Option<i64>, f: Fields, error: Option<String>) -> Response {
    let page = render(&FormPage {
        nav: Nav::new(s, "sites"),
        id,
        f,
        error: error.clone(),
    });
    if error.is_some() {
        (StatusCode::UNPROCESSABLE_ENTITY, page).into_response()
    } else {
        page
    }
}

pub async fn new_form(AdminSession(s): AdminSession) -> Result<Response, Response> {
    platform(&s)?;
    Ok(form(
        &s,
        None,
        Fields {
            name: String::new(),
            cidrs: String::new(),
            fallback: true,
            bandwidth: String::new(),
            disk_gb: "100".into(),
            link_up: String::new(),
            link_down: String::new(),
        },
        None,
    ))
}

pub async fn create(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Form(f): Form<SiteForm>,
) -> Result<Response, Response> {
    check_csrf(&s, &f.csrf)?;
    platform(&s)?;
    let result = match f.to_input() {
        Ok(i) => sites::create_site(&st.pool, &i, &s.username)
            .await
            .map_err(|e| format!("{e:#}")),
        Err(e) => Err(e),
    };
    match result {
        Ok(_) => Ok(Redirect::to("/sites").into_response()),
        Err(e) => Ok(form(&s, None, f.fields(), Some(e))),
    }
}

/// (名稱, 網段, 改向中央, 頻寬上限, 磁碟上限, 線路上行, 線路下行)
type EditRow = (
    String,
    Vec<String>,
    bool,
    Option<i32>,
    i32,
    Option<i32>,
    Option<i32>,
);

pub async fn edit_form(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
) -> Result<Response, Response> {
    platform(&s)?;
    let row: Option<EditRow> = sqlx::query_as(
        "SELECT name, cidrs::text[], fallback_to_central, bandwidth_limit_mbps, disk_limit_gb, \
                link_up_mbps, link_down_mbps \
         FROM sites WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_error)?;
    let Some((name, cidrs, fallback, bw, disk, up, down)) = row else {
        return Err(not_found());
    };
    Ok(form(
        &s,
        Some(id),
        Fields {
            name,
            cidrs: cidrs.join("\n"),
            fallback,
            bandwidth: bw.map(|b| b.to_string()).unwrap_or_default(),
            disk_gb: disk.to_string(),
            link_up: up.map(|b| b.to_string()).unwrap_or_default(),
            link_down: down.map(|b| b.to_string()).unwrap_or_default(),
        },
        None,
    ))
}

pub async fn update(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
    Form(f): Form<SiteForm>,
) -> Result<Response, Response> {
    check_csrf(&s, &f.csrf)?;
    platform(&s)?;
    let result = match f.to_input() {
        Ok(i) => sites::update_site(&st.pool, id, &i, &s.username)
            .await
            .map_err(|e| format!("{e:#}")),
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => Ok(Redirect::to("/sites").into_response()),
        Err(e) if e == "據點不存在" => Err(not_found()),
        Err(e) => Ok(form(&s, Some(id), f.fields(), Some(e))),
    }
}

pub async fn delete(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> Result<Response, Response> {
    check_csrf(&s, &f.csrf)?;
    platform(&s)?;
    match sites::delete_site(&st.pool, id, &s.username).await {
        Ok(()) => Ok(Redirect::to("/sites").into_response()),
        // 不存在 404；其他（資料庫錯誤）記錄後回 500
        Err(e) => Err(super::commands::command_error(e)),
    }
}

/// 裝置頁：依最後回報的 IP 對應的據點與該據點的快取（名稱, 快取顯示文字）
pub async fn site_of(st: &AppState, ip: Option<&str>) -> Result<(String, String), sqlx::Error> {
    let Some(ip) = ip.filter(|i| !i.trim().is_empty()) else {
        return Ok(("—".into(), "—".into()));
    };
    let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT s.name, c.name, c.status FROM sites s LEFT JOIN caches c ON c.site_id = s.id \
         WHERE try_inet($1) <<= ANY(s.cidrs) \
         ORDER BY (SELECT max(masklen(x)) FROM unnest(s.cidrs) x WHERE try_inet($1) <<= x) DESC, \
                  s.id \
         LIMIT 1",
    )
    .bind(ip)
    .fetch_optional(&st.pool)
    .await?;
    Ok(match row {
        None => ("—".into(), "—".into()),
        // 只有使用中的快取會下發給端點，其他狀態都向中央下載
        Some((site, Some(cache), Some(status))) if status == "active" => {
            (site, format!("{cache}（{}）", cache_status_label(&status)))
        }
        Some((site, Some(cache), Some(status))) => (
            site,
            format!("{cache}（{}，向中央下載）", cache_status_label(&status)),
        ),
        Some((site, _, _)) => (site, "無（向中央下載）".into()),
    })
}
