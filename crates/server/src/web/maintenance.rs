//! 維護時段：清單、新增、修改、刪除與預覽。寫入限平台管理員；
//! 群組管理員只看得到自己群組所屬的時段，台數與群組名稱也只含範圍內的。

use askama::Template;
use axum::extract::{Path, RawForm, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use protocol::maintenance::{LAST, MAX_RULES, Repeat, Rule, upcoming};

use super::auth::{AdminSession, Nav, Session, check_csrf, platform};
use super::commands::{command_error, form_error};
use super::devices::{SelectOption, db_error};
use super::{not_found, render};
use crate::AppState;
use crate::error::AppError;
use crate::maintenance::admin::{self, WindowInput};
use crate::maintenance::{WEEKDAYS, describe, local_time, next_text, span};

/// 預覽列出幾次
const PREVIEW: usize = 5;

/// 派送 d 在裝置 v 上正在等維護時段：這一輪還沒有結果、派送之後報到過（已經收到），
/// 而且所屬群組有套用到派送的維護時段。一定是 true／false（從沒報到過、未分組也不會是 NULL）。`ds` 是這一輪的狀態列（LEFT JOIN，含 revision 相同）
pub(super) const WAITING: &str = "((ds.device_id IS NULL AND d.stage IN ('pilot', 'all') \
     AND NOT d.ignore_maintenance AND v.last_seen_at > d.updated_at \
     AND v.group_id IN (SELECT mg.group_id FROM maintenance_window_groups mg \
                        JOIN maintenance_windows mw ON mw.id = mg.window_id \
                        WHERE mw.applies_deploy)) IS TRUE)";

/// 有派送在等、最近有開機、卻超過 30 天沒在時段內開機過的裝置（回傳 v.id）。
/// 每月一次的時段最長間隔 35 天，用 40 天。時段剛修改過也重新起算。$1 全部、$2 群組
pub(super) fn missed_sql() -> String {
    format!(
        "SELECT v.id FROM maintenance_windows mw \
         JOIN maintenance_window_groups mg ON mg.window_id = mw.id \
         JOIN devices v ON v.group_id = mg.group_id \
         JOIN deployments d ON {} \
         LEFT JOIN deployment_status ds ON ds.deployment_id = d.id AND ds.device_id = v.id \
           AND ds.revision = d.revision \
         WHERE {WAITING} AND v.last_seen_at > now() - interval '7 days' \
           AND GREATEST(mw.updated_at, d.updated_at, v.last_window_at) < now() - \
               CASE WHEN mw.rules @> '[{{\"every\": \"week\"}}]' THEN interval '30 days' \
                    ELSE interval '40 days' END",
        super::deployments::TARGET
    )
}

pub struct ListRow {
    pub id: i64,
    pub name: String,
    pub groups: String,
    pub times: Vec<String>,
    pub next: String,
    pub deploy: bool,
    pub give_up: Option<i32>,
    pub auto_reboot: bool,
    pub updates: bool,
    /// 更新原則設有期限的群組：超過期限後 Windows 不理會排程
    pub deadline_groups: Option<String>,
    /// 排程衝突或寫入失敗的裝置
    pub schedule_problems: i64,
    pub devices: i64,
    /// 還不認得維護時段的舊版 Agent
    pub old_agents: i64,
}

#[derive(Template)]
#[template(path = "maintenance.html")]
struct ListPage {
    nav: Nav,
    rows: Vec<ListRow>,
}

type ListDbRow = (
    i64,
    String,
    String,
    bool,
    Option<i32>,
    String,
    i64,
    i64,
    bool,
    bool,
    Option<String>,
    i64,
);

fn parse_rules(json: &str) -> Vec<Rule> {
    serde_json::from_str(json).unwrap_or_default()
}

fn now_local(st: &AppState) -> time::PrimitiveDateTime {
    local_time(time::OffsetDateTime::now_utc(), None, st.display_offset)
}

pub async fn list(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
) -> Result<Response, AppError> {
    let rows: Vec<ListDbRow> = sqlx::query_as(
        "SELECT w.id, w.name, w.rules::text, w.applies_deploy, w.give_up_days, \
                string_agg(g.name, '、' ORDER BY g.name), \
                coalesce(sum(c.devices), 0)::bigint, coalesce(sum(c.old), 0)::bigint, \
                w.auto_reboot, w.applies_updates, \
                string_agg(g.name, '、' ORDER BY g.name) \
                  FILTER (WHERE w.applies_updates AND dl.group_id IS NOT NULL), \
                CASE WHEN w.applies_updates THEN coalesce(sum(c.problems), 0) ELSE 0 END::bigint \
         FROM maintenance_windows w \
         JOIN maintenance_window_groups x ON x.window_id = w.id \
         JOIN device_groups g ON g.id = x.group_id \
         LEFT JOIN (SELECT group_id, count(*) AS devices, \
                           count(*) FILTER (WHERE utc_offset_minutes IS NULL) AS old, \
                           count(*) FILTER (WHERE u.schedule_state IN ('conflict', 'error')) \
                             AS problems \
                    FROM devices v LEFT JOIN update_policy_status u ON u.device_id = v.id \
                    WHERE status = 'active' GROUP BY group_id) c \
           ON c.group_id = g.id \
         LEFT JOIN (SELECT pg.group_id FROM update_policy_groups pg \
                    JOIN update_policies p ON p.id = pg.policy_id \
                    WHERE jsonb_typeof(p.settings->'quality_deadline') = 'object' \
                       OR jsonb_typeof(p.settings->'feature_deadline') = 'object') dl \
           ON dl.group_id = g.id \
         WHERE $1::bool OR g.id = ANY($2::bigint[]) \
         GROUP BY w.id ORDER BY lower(w.name), w.id",
    )
    .bind(s.all_devices())
    .bind(&s.groups)
    .fetch_all(&st.pool)
    .await?;
    let now = now_local(&st);
    Ok(render(&ListPage {
        nav: Nav::new(&s, "maintenance"),
        rows: rows
            .into_iter()
            .map(
                |(
                    id,
                    name,
                    rules,
                    deploy,
                    give_up,
                    groups,
                    devices,
                    old_agents,
                    auto_reboot,
                    updates,
                    deadline_groups,
                    schedule_problems,
                )| {
                    let rules = parse_rules(&rules);
                    ListRow {
                        id,
                        name,
                        groups,
                        times: rules.iter().map(describe).collect(),
                        next: next_text(&rules, now),
                        deploy,
                        give_up,
                        auto_reboot,
                        updates,
                        deadline_groups,
                        schedule_problems,
                        devices,
                        old_agents,
                    }
                },
            )
            .collect(),
    }))
}

/// 一條時間的表單原始值
#[derive(Debug, Clone, Default)]
pub struct RuleFields {
    /// `week`、`month`，空白是不使用
    pub kind: String,
    pub days: Vec<u8>,
    pub nth: String,
    pub day: String,
    pub start: String,
    pub hours: String,
}

impl RuleFields {
    fn blank() -> Self {
        RuleFields {
            nth: "1".into(),
            day: "7".into(),
            start: "02:00".into(),
            hours: "4".into(),
            ..Default::default()
        }
    }

    fn from_rule(r: &Rule) -> Self {
        let mut f = RuleFields {
            start: format!("{:02}:{:02}", r.start / 60, r.start % 60),
            hours: (r.minutes / 60).to_string(),
            ..RuleFields::blank()
        };
        match &r.repeat {
            Repeat::Week { days } => {
                f.kind = "week".into();
                f.days = days.clone();
            }
            Repeat::Month { nth, day } => {
                f.kind = "month".into();
                f.nth = nth.to_string();
                f.day = day.to_string();
            }
            Repeat::Unknown => {}
        }
        f
    }

    fn has(&self, day: &u8) -> bool {
        self.days.contains(day)
    }

    /// 沒有使用的回 None；`n` 是第幾條（錯誤訊息用）
    fn to_rule(&self, n: usize) -> Result<Option<Rule>, String> {
        let repeat = match self.kind.as_str() {
            "week" if self.days.is_empty() => {
                return Err(format!("第 {n} 條時間：每週至少選一天"));
            }
            "week" => {
                let mut days = self.days.clone();
                days.sort_unstable();
                days.dedup();
                Repeat::Week { days }
            }
            "month" => Repeat::Month {
                nth: self.nth.parse().unwrap_or(0),
                day: self.day.parse().unwrap_or(0),
            },
            _ => return Ok(None),
        };
        // 有些瀏覽器會送出秒（02:00:00）
        let mut parts = self.start.split(':').map(|p| p.parse::<u16>().ok());
        let start = match (parts.next().flatten(), parts.next().flatten()) {
            (Some(h @ 0..=23), Some(m @ (0 | 15 | 30 | 45))) => h * 60 + m,
            _ => return Err(format!("第 {n} 條時間：開始時間以 15 分鐘為單位")),
        };
        let hours: u16 = self.hours.trim().parse().unwrap_or(0);
        if !(1..=12).contains(&hours) {
            return Err(format!("第 {n} 條時間：長度是 1–12 小時"));
        }
        let rule = Rule {
            repeat,
            start,
            minutes: hours * 60,
        };
        if !rule.valid() {
            return Err(format!("第 {n} 條時間不正確"));
        }
        Ok(Some(rule))
    }
}

/// 表單原始值（驗證失敗時原樣顯示）
#[derive(Debug, Clone)]
pub struct FormFields {
    pub name: String,
    pub groups: Vec<i64>,
    pub rules: Vec<RuleFields>,
    pub deploy: bool,
    pub give_up_days: String,
    pub auto_reboot: bool,
    pub updates: bool,
    /// 編輯表單開啟時的 revision（同時編輯時後送出的回 409）
    pub revision: String,
}

#[derive(Default)]
struct Submitted {
    csrf: String,
    /// 按了「再加一條時間」
    add: bool,
}

fn parse_form(raw: &[u8]) -> (Submitted, FormFields) {
    let mut sub = Submitted::default();
    let mut f = FormFields {
        name: String::new(),
        groups: vec![],
        rules: vec![RuleFields::default(); MAX_RULES],
        deploy: false,
        give_up_days: String::new(),
        auto_reboot: false,
        updates: false,
        revision: String::new(),
    };
    for (k, v) in form_urlencoded::parse(raw) {
        let v = v.into_owned();
        match k.as_ref() {
            "csrf" => sub.csrf = v,
            "op" => sub.add = v == "add",
            "name" => f.name = v,
            "groups" => f.groups.extend(v.parse::<i64>().ok()),
            "deploy" => f.deploy = v == "1",
            "updates" => f.updates = v == "1",
            "auto_reboot" => f.auto_reboot = v == "1",
            "give_up_days" => f.give_up_days = v,
            "revision" => f.revision = v,
            // r{第幾條}_{欄位}
            other => {
                let Some((i, field)) = other.strip_prefix('r').and_then(|x| x.split_once('_'))
                else {
                    continue;
                };
                let Some(r) = i.parse().ok().and_then(|i: usize| f.rules.get_mut(i)) else {
                    continue;
                };
                match field {
                    "kind" => r.kind = v,
                    "days" => r.days.extend(v.parse::<u8>().ok()),
                    "nth" => r.nth = v,
                    "day" => r.day = v,
                    "start" => r.start = v,
                    "hours" => r.hours = v,
                    _ => {}
                }
            }
        }
    }
    f.rules.retain(|r| !r.kind.is_empty());
    (sub, f)
}

impl FormFields {
    fn parsed_rules(&self) -> Result<Vec<Rule>, String> {
        let mut out = vec![];
        for (i, r) in self.rules.iter().enumerate() {
            out.extend(r.to_rule(i + 1)?);
        }
        Ok(out)
    }

    fn to_input(&self) -> Result<WindowInput, String> {
        let give_up = self.give_up_days.trim();
        Ok(WindowInput {
            name: self.name.clone(),
            rules: self.parsed_rules()?,
            applies_deploy: self.deploy,
            give_up_days: if give_up.is_empty() {
                None
            } else {
                Some(give_up.parse().map_err(|_| "等待天數必須是 7–90 天")?)
            },
            auto_reboot: self.auto_reboot,
            applies_updates: self.updates,
            groups: self.groups.clone(),
        })
    }
}

#[derive(Template)]
#[template(path = "maintenance_form.html")]
struct FormPage {
    nav: Nav,
    /// None：新增
    id: Option<i64>,
    f: FormFields,
    groups: Vec<SelectOption>,
    weekdays: Vec<(u8, &'static str)>,
    nths: Vec<(u8, String)>,
    can_add: bool,
    error: Option<String>,
}

async fn form_page(
    st: &AppState,
    s: &Session,
    id: Option<i64>,
    mut f: FormFields,
    add: bool,
    error: Option<String>,
) -> Result<FormPage, sqlx::Error> {
    if f.rules.len() < MAX_RULES && (add || f.rules.is_empty()) {
        f.rules.push(RuleFields {
            kind: "week".into(),
            ..RuleFields::blank()
        });
    }
    Ok(FormPage {
        nav: Nav::new(s, "maintenance"),
        id,
        groups: super::rules::group_checks(st, &f.groups).await?,
        can_add: f.rules.len() < MAX_RULES,
        f,
        weekdays: (1..).zip(WEEKDAYS).collect(),
        nths: (1..LAST)
            .map(|n| (n, format!("第 {n} 個")))
            .chain([(LAST, "最後一個".to_string())])
            .collect(),
        error,
    })
}

pub async fn new_form(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
) -> Result<Response, Response> {
    platform(&s)?;
    let f = FormFields {
        name: String::new(),
        groups: vec![],
        rules: vec![],
        deploy: true,
        give_up_days: String::new(),
        auto_reboot: false,
        updates: false,
        revision: String::new(),
    };
    let page = form_page(&st, &s, None, f, false, None)
        .await
        .map_err(db_error)?;
    Ok(render(&page))
}

async fn show(
    st: &AppState,
    s: &Session,
    id: Option<i64>,
    f: FormFields,
    status: StatusCode,
    error: Option<String>,
) -> Result<Response, Response> {
    let add = error.is_none();
    let page = form_page(st, s, id, f, add, error)
        .await
        .map_err(db_error)?;
    Ok((status, render(&page)).into_response())
}

async fn save(
    st: &AppState,
    s: &Session,
    id: Option<i64>,
    raw: &[u8],
) -> Result<Response, Response> {
    let (sub, f) = parse_form(raw);
    check_csrf(s, &sub.csrf)?;
    platform(s)?;
    if sub.add {
        return show(st, s, id, f, StatusCode::OK, None).await;
    }
    let input = match f.to_input() {
        Ok(i) => i,
        Err(e) => return show(st, s, id, f, StatusCode::UNPROCESSABLE_ENTITY, Some(e)).await,
    };
    let r = match id {
        None => admin::create(&st.pool, &input, &s.username)
            .await
            .map(|_| ()),
        Some(id) => {
            // 沒帶或格式不對的 revision 當成過期，不默默覆蓋別人的修改
            let revision = f.revision.parse().unwrap_or(-1);
            admin::update(&st.pool, id, &input, Some(revision), &s.username).await
        }
    };
    match r {
        Ok(()) => {
            st.maintenance.invalidate();
            Ok(Redirect::to("/maintenance").into_response())
        }
        Err(e) => match form_error(&e) {
            Some((StatusCode::NOT_FOUND, _)) => Err(not_found()),
            Some((status, m)) => show(st, s, id, f, status, Some(m)).await,
            None => Err(command_error(e)),
        },
    }
}

pub async fn create(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    save(&st, &s, None, &raw).await
}

pub async fn update(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    save(&st, &s, Some(id), &raw).await
}

type EditDbRow = (String, String, bool, Option<i32>, i32, bool, bool);

pub async fn edit_form(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
) -> Result<Response, Response> {
    platform(&s)?;
    let row: Option<EditDbRow> = sqlx::query_as(
        "SELECT name, rules::text, applies_deploy, give_up_days, revision, auto_reboot, \
                applies_updates \
         FROM maintenance_windows WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_error)?;
    let Some((name, rules, deploy, give_up, revision, auto_reboot, updates)) = row else {
        return Err(not_found());
    };
    let groups: Vec<i64> =
        sqlx::query_scalar("SELECT group_id FROM maintenance_window_groups WHERE window_id = $1")
            .bind(id)
            .fetch_all(&st.pool)
            .await
            .map_err(db_error)?;
    let f = FormFields {
        name,
        groups,
        rules: parse_rules(&rules)
            .iter()
            .map(RuleFields::from_rule)
            .collect(),
        deploy,
        give_up_days: give_up.map(|d| d.to_string()).unwrap_or_default(),
        auto_reboot,
        updates,
        revision: revision.to_string(),
    };
    let page = form_page(&st, &s, Some(id), f, false, None)
        .await
        .map_err(db_error)?;
    Ok(render(&page))
}

pub async fn delete(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    let (sub, _) = parse_form(&raw);
    check_csrf(&s, &sub.csrf)?;
    platform(&s)?;
    admin::delete(&st.pool, id, &s.username)
        .await
        .map_err(command_error)?;
    st.maintenance.invalidate();
    Ok(Redirect::to("/maintenance").into_response())
}

#[derive(Template)]
#[template(path = "maintenance_preview.html")]
struct Preview {
    times: Vec<String>,
    error: Option<String>,
}

/// 編輯時預覽接下來幾次（htmx 片段）；只計算，不寫入
pub async fn preview(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    let (sub, f) = parse_form(&raw);
    check_csrf(&s, &sub.csrf)?;
    platform(&s)?;
    let (times, error) = match f.parsed_rules() {
        Ok(rules) => (
            upcoming(&rules, now_local(&st), PREVIEW)
                .into_iter()
                .map(|(a, b)| span(a, b))
                .collect(),
            None,
        ),
        Err(e) => (vec![], Some(e)),
    };
    Ok(render(&Preview { times, error }))
}

/// 裝置頁的維護時段資訊
pub struct DeviceWindow {
    pub name: String,
    pub next: String,
    /// 等待中的項目，例如「2 個派送、1 個遠端指令」；沒有時為空
    pub waiting: String,
    /// 舊版 Agent：時間以伺服器的時區計算
    pub old_agent: bool,
}

pub async fn device_window(
    st: &AppState,
    device: uuid::Uuid,
    group: Option<i64>,
) -> Result<Option<DeviceWindow>, sqlx::Error> {
    let set = st.maintenance.get(&st.pool).await?;
    let Some(w) = set.window_for(group) else {
        return Ok(None);
    };
    let sql = format!(
        "SELECT (SELECT utc_offset_minutes FROM devices WHERE id = $3), \
           (SELECT count(*) FROM deployments d JOIN devices v ON v.id = $3 AND {} \
            LEFT JOIN deployment_status ds ON ds.deployment_id = d.id AND ds.device_id = v.id \
              AND ds.revision = d.revision WHERE {WAITING}), \
           (SELECT count(*) FROM command_targets t JOIN command_runs r ON r.id = t.run_id \
            WHERE t.device_id = $3 AND t.status = 'pending' AND r.wait_window \
              AND r.canceled_at IS NULL AND r.expires_at > now())",
        super::deployments::TARGET
    );
    let (offset, deploys, commands): (Option<i32>, i64, i64) =
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(true)
            .bind(Vec::<i64>::new())
            .bind(device)
            .fetch_one(&st.pool)
            .await?;
    let local = local_time(time::OffsetDateTime::now_utc(), offset, st.display_offset);
    let waiting: Vec<String> = [(deploys, "個派送"), (commands, "個遠端指令")]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
    Ok(Some(DeviceWindow {
        name: w.name.clone(),
        next: next_text(&w.spec.rules, local),
        waiting: waiting.join("、"),
        old_agent: offset.is_none(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_roundtrip_and_errors() {
        let raw = b"name=x&groups=3&deploy=1&r0_kind=week&r0_days=2&r0_days=4&r0_start=23:00:00\
            &r0_hours=3&r3_kind=month&r3_nth=5&r3_day=7&r3_start=02:15&r3_hours=1&r9_kind=&r99_kind=week";
        let (_, f) = parse_form(raw);
        let i = f.to_input().unwrap();
        assert_eq!(i.rules.len(), 2);
        assert_eq!(describe(&i.rules[0]), "每週二、四 23:00–隔天 02:00");
        assert_eq!(describe(&i.rules[1]), "每月最後一個週日 02:15–03:15");
        for r in &i.rules {
            assert_eq!(
                RuleFields::from_rule(r).to_rule(1).unwrap().as_ref(),
                Some(r)
            );
        }
        for (raw, msg) in [
            ("r0_kind=week&r0_start=02:00&r0_hours=1", "至少選一天"),
            (
                "r0_kind=week&r0_days=1&r0_start=02:07&r0_hours=1",
                "15 分鐘",
            ),
            (
                "r0_kind=week&r0_days=1&r0_start=02:00&r0_hours=13",
                "1–12 小時",
            ),
            (
                "r0_kind=month&r0_nth=9&r0_day=1&r0_start=02:00&r0_hours=1",
                "不正確",
            ),
        ] {
            let e = parse_form(raw.as_bytes()).1.parsed_rules().unwrap_err();
            assert!(e.contains(msg), "{e}");
        }
    }
}
