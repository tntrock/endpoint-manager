//! 據點覆寫的間隔與請求逾時（平台管理員）。空白代表沿用全域設定。

use askama::Template;
use axum::extract::{Path, RawForm, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};

use super::auth::{AdminSession, Nav, Session, check_csrf, platform};
use super::devices::db_error;
use super::settings::unit_secs;
use super::{not_found, render};
use crate::AppState;
use crate::branch::overrides::{self, Overrides};
use crate::db::{INTERVALS, MAX_INTERVAL_SECS, load_settings};

struct Field {
    key: &'static str,
    label: &'static str,
    /// 使用者輸入的原值；空白代表沿用全域
    value: String,
    unit: &'static str,
    min: u32,
    max: u32,
    global: String,
}

#[derive(Template)]
#[template(path = "site_intervals.html")]
struct IntervalsPage {
    nav: Nav,
    id: i64,
    name: String,
    fields: Vec<Field>,
    timeout: String,
    error: Option<String>,
}

async fn build(
    st: &AppState,
    s: &Session,
    id: i64,
    values: [String; 7],
    timeout: String,
    error: Option<String>,
) -> Result<IntervalsPage, Response> {
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM sites WHERE id = $1")
        .bind(id)
        .fetch_optional(&st.pool)
        .await
        .map_err(db_error)?;
    let global = load_settings(&st.pool).await.map_err(db_error)?.values();
    let fields = values.into_iter().enumerate().map(|(i, value)| {
        let u = unit_secs(i);
        let unit = if u == 1 { "秒" } else { "分鐘" };
        Field {
            key: INTERVALS[i].0,
            label: INTERVALS[i].1,
            value,
            unit,
            min: INTERVALS[i].3 / u,
            max: MAX_INTERVAL_SECS / u,
            global: format!("{} {unit}", global[i] / u),
        }
    });
    Ok(IntervalsPage {
        nav: Nav::new(s, "sites"),
        id,
        name: name.ok_or_else(not_found)?,
        fields: fields.collect(),
        timeout,
        error,
    })
}

pub async fn page(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
) -> Result<Response, Response> {
    platform(&s)?;
    let mut conn = st.pool.acquire().await.map_err(db_error)?;
    let o = overrides::load(&mut conn, id).await.map_err(db_error)?;
    drop(conn);
    let show = |v: Option<u32>, unit: u32| v.map(|v| (v / unit).to_string()).unwrap_or_default();
    let values = std::array::from_fn(|i| show(o.intervals[i], unit_secs(i)));
    let timeout = show(o.request_timeout, 1);
    Ok(render(&build(&st, &s, id, values, timeout, None).await?))
}

/// 空白是 None；其他要是正整數，轉成秒
fn parse(v: &str, unit: u32, label: &str) -> Result<Option<u32>, String> {
    if v.is_empty() {
        return Ok(None);
    }
    let n: u32 = v.parse().map_err(|_| format!("{label}必須是正整數"))?;
    Ok(Some(n.saturating_mul(unit)))
}

fn to_overrides(values: &[String; 7], timeout: &str) -> Result<Overrides, String> {
    let mut o = Overrides {
        request_timeout: parse(timeout, 1, "請求逾時")?,
        ..Overrides::default()
    };
    for (i, v) in values.iter().enumerate() {
        o.intervals[i] = parse(v, unit_secs(i), &format!("{}的間隔", INTERVALS[i].1))?;
    }
    o.validate()?;
    Ok(o)
}

pub async fn save(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    let (mut csrf, mut timeout) = (String::new(), String::new());
    let mut values: [String; 7] = Default::default();
    for (k, v) in form_urlencoded::parse(&raw) {
        let v = v.trim().to_string();
        match &*k {
            "csrf" => csrf = v,
            "request_timeout_secs" => timeout = v,
            _ => {
                if let Some(i) = INTERVALS.iter().position(|f| f.0 == k) {
                    values[i] = v;
                }
            }
        }
    }
    check_csrf(&s, &csrf)?;
    platform(&s)?;
    let o = match to_overrides(&values, &timeout) {
        Ok(o) => o,
        Err(e) => {
            let page = build(&st, &s, id, values, timeout, Some(e)).await?;
            return Err((StatusCode::UNPROCESSABLE_ENTITY, render(&page)).into_response());
        }
    };
    overrides::save(&st.pool, id, &o, &super::commands::actor(&s))
        .await
        .map_err(super::commands::command_error)?;
    Ok(Redirect::to("/sites").into_response())
}
