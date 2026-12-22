//! 合規規則：清單（所有人可看）、新增／編輯／刪除與預覽（平台管理員）。

use std::time::Duration;

use askama::Template;
use axum::extract::{Path, Query, RawForm, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::auth::{AdminSession, Nav, Session, check_csrf, platform};
use super::devices::{SelectOption, db_error};
use super::{not_found, render};
use crate::AppState;
use crate::compliance::admin::{self, RuleInput};
use crate::compliance::rules::{KINDS, Params, Rule, Severity, kind_label, kind_platform};
use crate::error::AppError;

/// 表單原始欄位（include／exclude 可重複）。
#[derive(Debug, Default)]
pub struct RuleForm {
    pub csrf: String,
    pub name: String,
    pub description: String,
    pub kind: String,
    pub severity: String,
    pub enabled: bool,
    pub include: Vec<i64>,
    pub exclude: Vec<i64>,
    pub p: ParamFields,
}

/// 各類型參數在表單上的欄位（全部是字串，方便回填）。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ParamFields {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub entries: String,
    pub min_build: String,
    pub build: String,
    pub min_ubr: String,
    pub kb: String,
    pub reg_path: String,
    pub reg_name: String,
    pub reg_op: String,
    pub reg_expected: String,
    pub reg_absent_ok: bool,
    pub svc_name: String,
    pub svc_require: String,
    pub fw_domain: bool,
    pub fw_private: bool,
    pub fw_public: bool,
    pub bl_scope: String,
    pub df_realtime: bool,
    pub df_days: String,
    pub df_tamper: bool,
    pub pw_min_length: String,
    pub pw_max_age: String,
    pub pw_max_lockout: String,
    /// 每行一個
    pub admins_allowed: String,
    /// 太久沒更新／待重開機太久的天數
    pub max_days: String,
    /// 多重連線：回溯天數、最短持續秒數、例外網卡與網段（每行一個）、只看條件 2
    pub dh_lookback: String,
    pub dh_min_secs: String,
    pub dh_exclude_nics: String,
    pub dh_exclude_cidrs: String,
    pub dh_cross_only: bool,
    /// 禁止映像：映像樣式、只看執行中
    pub img_image: String,
    pub img_running_only: bool,
    /// 容器權限：檢查特權／主機網路／掛載容器 socket
    pub pv_privileged: bool,
    pub pv_host_network: bool,
    pub pv_socket: bool,
    /// 容器權限、映像未固定版本：例外映像（每行一個）
    pub img_except: String,
    /// 服務路徑沒加引號、多餘的 UID 0 帳號、開放的共用：例外名稱（每行一個）
    pub except_names: String,
    /// 開放的共用：匿名、所有使用者、可讀取也算、no_root_squash
    pub sh_anonymous: bool,
    pub sh_all_users: bool,
    pub sh_read: bool,
    pub sh_nrs: bool,
    /// 對外開放的服務：勾選的內建服務、自訂連接埠（每行一個）、只算所有介面
    pub ex_services: Vec<String>,
    pub ex_ports: String,
    pub ex_any: bool,
    /// sshd 設定
    pub ssh_root_pw: bool,
    pub ssh_root: bool,
    pub ssh_pw: bool,
    pub ssh_empty: bool,
    /// 帳號設定
    pub acc_no_password: bool,
    pub acc_guest: bool,
    pub acc_expires: bool,
    pub acc_sudo: bool,
    pub acc_autologon: bool,
    /// 已知漏洞：`exploited` 或最低的嚴重程度
    pub vu_scope: String,
    pub vu_grace: String,
}

impl ParamFields {
    /// 對外開放的服務：這個內建服務有沒有勾選
    pub fn has_service(&self, key: impl AsRef<str>) -> bool {
        self.ex_services.iter().any(|s| s == key.as_ref())
    }
}

fn lines(v: &str) -> Vec<&str> {
    v.lines().map(str::trim).filter(|l| !l.is_empty()).collect()
}

fn joined(v: &Value, k: &str) -> String {
    v[k].as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

pub fn parse_form(raw: &[u8]) -> RuleForm {
    let mut f = RuleForm::default();
    for (k, v) in form_urlencoded::parse(raw) {
        let v = v.into_owned();
        match k.as_ref() {
            "csrf" => f.csrf = v,
            "name" => f.name = v,
            "description" => f.description = v,
            "kind" => f.kind = v,
            "severity" => f.severity = v,
            "enabled" => f.enabled = v == "1",
            "include" => f.include.extend(v.parse::<i64>().ok()),
            "exclude" => f.exclude.extend(v.parse::<i64>().ok()),
            "p_name" => f.p.name = v,
            "p_publisher" => f.p.publisher = v,
            "p_version" => f.p.version = v,
            "p_entries" => f.p.entries = v,
            "p_min_build" => f.p.min_build = v,
            "p_build" => f.p.build = v,
            "p_min_ubr" => f.p.min_ubr = v,
            "p_kb" => f.p.kb = v,
            "p_reg_path" => f.p.reg_path = v,
            "p_reg_name" => f.p.reg_name = v,
            "p_reg_op" => f.p.reg_op = v,
            "p_reg_expected" => f.p.reg_expected = v,
            "p_reg_absent_ok" => f.p.reg_absent_ok = v == "1",
            "p_svc_name" => f.p.svc_name = v,
            "p_svc_require" => f.p.svc_require = v,
            "p_fw_domain" => f.p.fw_domain = v == "1",
            "p_fw_private" => f.p.fw_private = v == "1",
            "p_fw_public" => f.p.fw_public = v == "1",
            "p_bl_scope" => f.p.bl_scope = v,
            "p_df_realtime" => f.p.df_realtime = v == "1",
            "p_df_days" => f.p.df_days = v,
            "p_df_tamper" => f.p.df_tamper = v == "1",
            "p_pw_min_length" => f.p.pw_min_length = v,
            "p_pw_max_age" => f.p.pw_max_age = v,
            "p_pw_max_lockout" => f.p.pw_max_lockout = v,
            "p_admins_allowed" => f.p.admins_allowed = v,
            "p_max_days" => f.p.max_days = v,
            "p_dh_lookback" => f.p.dh_lookback = v,
            "p_dh_min_secs" => f.p.dh_min_secs = v,
            "p_dh_exclude_nics" => f.p.dh_exclude_nics = v,
            "p_dh_exclude_cidrs" => f.p.dh_exclude_cidrs = v,
            "p_dh_cross_only" => f.p.dh_cross_only = v == "1",
            "p_img_image" => f.p.img_image = v,
            "p_img_running" => f.p.img_running_only = v == "1",
            "p_pv_privileged" => f.p.pv_privileged = v == "1",
            "p_pv_host_network" => f.p.pv_host_network = v == "1",
            "p_pv_socket" => f.p.pv_socket = v == "1",
            "p_img_except" => f.p.img_except = v,
            "p_except_names" => f.p.except_names = v,
            "p_sh_anonymous" => f.p.sh_anonymous = v == "1",
            "p_sh_all_users" => f.p.sh_all_users = v == "1",
            "p_sh_read" => f.p.sh_read = v == "1",
            "p_sh_nrs" => f.p.sh_nrs = v == "1",
            "p_ex_service" => f.p.ex_services.push(v),
            "p_ex_ports" => f.p.ex_ports = v,
            "p_ex_any" => f.p.ex_any = v == "1",
            "p_ssh_root_pw" => f.p.ssh_root_pw = v == "1",
            "p_ssh_root" => f.p.ssh_root = v == "1",
            "p_ssh_pw" => f.p.ssh_pw = v == "1",
            "p_ssh_empty" => f.p.ssh_empty = v == "1",
            "p_acc_no_password" => f.p.acc_no_password = v == "1",
            "p_acc_guest" => f.p.acc_guest = v == "1",
            "p_acc_expires" => f.p.acc_expires = v == "1",
            "p_acc_sudo" => f.p.acc_sudo = v == "1",
            "p_vu_scope" => f.p.vu_scope = v,
            "p_vu_grace" => f.p.vu_grace = v,
            "p_acc_autologon" => f.p.acc_autologon = v == "1",
            _ => {}
        }
    }
    f
}

fn num(field: &str, v: &str) -> Result<Option<u32>, String> {
    let v = v.trim();
    if v.is_empty() {
        return Ok(None);
    }
    v.parse::<u32>()
        .map(Some)
        .map_err(|_| format!("{field}必須是正整數"))
}

/// 表單欄位轉成 admin 的輸入；驗證與正規化交給 Params::parse。
pub fn form_to_input(f: &RuleForm) -> Result<RuleInput, String> {
    let p = &f.p;
    let params = match f.kind.as_str() {
        "forbidden_software" => {
            json!({"name": p.name, "publisher": p.publisher, "below_version": p.version})
        }
        "required_software" => {
            json!({"name": p.name, "publisher": p.publisher, "min_version": p.version})
        }
        "software_allowlist" => {
            let entries: Vec<Value> = p
                .entries
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(|l| {
                    let (name, publisher) = l.split_once('|').unwrap_or((l, ""));
                    json!({"name": name.trim(), "publisher": publisher.trim()})
                })
                .collect();
            json!({ "entries": entries })
        }
        "os_build" => {
            let mut m = serde_json::Map::new();
            for (key, label, v) in [
                ("min_build", "最低組建主號", &p.min_build),
                ("build", "組建主號", &p.build),
                ("min_ubr", "最低 UBR", &p.min_ubr),
            ] {
                if let Some(n) = num(label, v)? {
                    m.insert(key.into(), json!(n));
                }
            }
            Value::Object(m)
        }
        "required_kb" => json!({ "kb": p.kb }),
        "registry_value" => {
            let mut m = serde_json::Map::new();
            m.insert("path".into(), json!(p.reg_path));
            m.insert("name".into(), json!(p.reg_name));
            m.insert("op".into(), json!(p.reg_op));
            if !matches!(p.reg_op.as_str(), "exists" | "not_exists") {
                m.insert("expected".into(), json!(p.reg_expected));
            }
            m.insert("absent_ok".into(), json!(p.reg_absent_ok));
            Value::Object(m)
        }
        "service_state" => json!({"name": p.svc_name, "require": p.svc_require}),
        "firewall" => {
            let profiles: Vec<&str> = [
                ("domain", p.fw_domain),
                ("private", p.fw_private),
                ("public", p.fw_public),
            ]
            .into_iter()
            .filter_map(|(n, on)| on.then_some(n))
            .collect();
            json!({ "profiles": profiles })
        }
        "bitlocker" => json!({ "scope": p.bl_scope }),
        "defender" => json!({
            "realtime": p.df_realtime,
            "tamper": p.df_tamper,
            "max_signature_age_days": num("病毒碼天數", &p.df_days)?,
        }),
        "password_policy" => json!({
            "min_length": num("最短長度", &p.pw_min_length)?,
            "max_age_days": num("最長使用天數", &p.pw_max_age)?,
            "max_lockout_threshold": num("鎖定門檻", &p.pw_max_lockout)?,
        }),
        "patch_age" | "reboot_pending" => json!({ "max_days": num("天數", &p.max_days)? }),
        "update_policy" => json!({}),
        "dual_homed" => {
            let mut m = serde_json::Map::new();
            if let Some(n) = num("回溯天數", &p.dh_lookback)? {
                m.insert("lookback_days".into(), json!(n));
            }
            if let Some(n) = num("最短持續秒數", &p.dh_min_secs)? {
                m.insert("min_duration_secs".into(), json!(n));
            }
            m.insert(
                "exclude_interfaces".into(),
                json!(lines(&p.dh_exclude_nics)),
            );
            m.insert("exclude_cidrs".into(), json!(lines(&p.dh_exclude_cidrs)));
            m.insert("only_cross_site".into(), json!(p.dh_cross_only));
            Value::Object(m)
        }
        "forbidden_image" => json!({"image": p.img_image, "running_only": p.img_running_only}),
        "container_privilege" => json!({
            "privileged": p.pv_privileged,
            "host_network": p.pv_host_network,
            "runtime_socket": p.pv_socket,
            "except_images": lines(&p.img_except),
        }),
        "unpinned_image" => json!({ "except_images": lines(&p.img_except) }),
        "unquoted_service_path" => json!({ "except_services": lines(&p.except_names) }),
        "extra_root_account" => json!({ "except_accounts": lines(&p.except_names) }),
        "exposed_service" => {
            let mut ports = vec![];
            for l in lines(&p.ex_ports) {
                ports.push(
                    l.parse::<u32>()
                        .map_err(|_| format!("連接埠必須是數字：{l}"))?,
                );
            }
            json!({
                "services": p.ex_services,
                "ports": ports,
                "any_interface_only": p.ex_any,
                "except_processes": lines(&p.except_names),
            })
        }
        "firewall_allow_all" => json!({ "except_rules": lines(&p.except_names) }),
        "ssh_config" => json!({
            "no_root_password": p.ssh_root_pw,
            "no_root_login": p.ssh_root,
            "no_password": p.ssh_pw,
            "no_empty_passwords": p.ssh_empty,
        }),
        "rdp_users" => json!({ "allowed": lines(&p.admins_allowed) }),
        "weak_permissions" => json!({ "except_paths": lines(&p.except_names) }),
        "known_vulns" => json!({
            "scope": p.vu_scope,
            "grace_days": num("寬限天數", &p.vu_grace)?.unwrap_or(0),
            "except_cves": lines(&p.except_names),
        }),
        "account_flags" => json!({
            "no_password": p.acc_no_password,
            "guest_disabled": p.acc_guest,
            "password_expires": p.acc_expires,
            "sudo_nopasswd": p.acc_sudo,
            "no_autologon_password": p.acc_autologon,
            "except_accounts": lines(&p.except_names),
        }),
        "open_share" => json!({
            "anonymous": p.sh_anonymous,
            "all_users": p.sh_all_users,
            "access": if p.sh_read { "read" } else { "write" },
            "no_root_squash": p.sh_nrs,
            "except_shares": lines(&p.except_names),
        }),
        "local_admins" => {
            let allowed: Vec<&str> = p
                .admins_allowed
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            json!({ "allowed": allowed })
        }
        other => return Err(format!("未知的規則類型：{other}")),
    };
    Ok(RuleInput {
        name: f.name.clone(),
        description: f.description.clone(),
        kind: f.kind.clone(),
        severity: f.severity.clone(),
        enabled: f.enabled,
        params,
        include: f.include.clone(),
        exclude: f.exclude.clone(),
        template_key: None,
    })
}

/// 資料庫裡的參數回填到表單欄位（編輯用）。
pub fn params_to_form(kind: &str, v: &Value) -> ParamFields {
    let s = |k: &str| match &v[k] {
        Value::String(x) => x.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    let b = |k: &str| v[k].as_bool().unwrap_or(false);
    let profile = |p: &str| {
        v["profiles"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == p))
    };
    ParamFields {
        reg_path: s("path"),
        reg_name: if kind == "registry_value" {
            s("name")
        } else {
            String::new()
        },
        reg_op: s("op"),
        reg_expected: s("expected"),
        reg_absent_ok: b("absent_ok"),
        svc_name: if kind == "service_state" {
            s("name")
        } else {
            String::new()
        },
        svc_require: s("require"),
        fw_domain: profile("domain"),
        fw_private: profile("private"),
        fw_public: profile("public"),
        bl_scope: s("scope"),
        df_realtime: b("realtime"),
        df_days: s("max_signature_age_days"),
        df_tamper: b("tamper"),
        pw_min_length: s("min_length"),
        pw_max_age: s("max_age_days"),
        pw_max_lockout: s("max_lockout_threshold"),
        max_days: s("max_days"),
        dh_lookback: s("lookback_days"),
        dh_min_secs: s("min_duration_secs"),
        dh_exclude_nics: joined(v, "exclude_interfaces"),
        dh_exclude_cidrs: joined(v, "exclude_cidrs"),
        dh_cross_only: b("only_cross_site"),
        img_image: s("image"),
        img_running_only: v["running_only"].as_bool().unwrap_or(true),
        pv_privileged: b("privileged"),
        pv_host_network: b("host_network"),
        pv_socket: b("runtime_socket"),
        img_except: joined(v, "except_images"),
        except_names: match kind {
            "unquoted_service_path" => joined(v, "except_services"),
            "open_share" => joined(v, "except_shares"),
            "exposed_service" => joined(v, "except_processes"),
            "firewall_allow_all" => joined(v, "except_rules"),
            "weak_permissions" => joined(v, "except_paths"),
            "known_vulns" => joined(v, "except_cves"),
            _ => joined(v, "except_accounts"),
        },
        sh_anonymous: b("anonymous"),
        sh_all_users: b("all_users"),
        sh_read: v["access"].as_str() == Some("read"),
        sh_nrs: b("no_root_squash"),
        ex_services: v["services"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        ex_ports: v["ports"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_u64().map(|n| n.to_string()))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default(),
        ex_any: b("any_interface_only"),
        ssh_root_pw: b("no_root_password"),
        ssh_root: b("no_root_login"),
        ssh_pw: b("no_password"),
        ssh_empty: b("no_empty_passwords"),
        acc_no_password: b("no_password") && kind == "account_flags",
        vu_scope: if kind == "known_vulns" {
            s("scope")
        } else {
            String::new()
        },
        vu_grace: s("grace_days"),
        acc_guest: b("guest_disabled"),
        acc_expires: b("password_expires"),
        acc_sudo: b("sudo_nopasswd"),
        acc_autologon: b("no_autologon_password"),
        admins_allowed: v["allowed"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default(),
        name: s("name"),
        publisher: s("publisher"),
        version: if kind == "required_software" {
            s("min_version")
        } else {
            s("below_version")
        },
        entries: v["entries"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|e| {
                        let n = e["name"].as_str().unwrap_or("");
                        match e["publisher"].as_str() {
                            Some(p) => format!("{n} | {p}"),
                            None => n.to_string(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default(),
        min_build: s("min_build"),
        build: s("build"),
        min_ubr: s("min_ubr"),
        kb: s("kb"),
    }
}

pub struct TemplateRow {
    pub key: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub severity: &'static str,
    pub severity_class: &'static str,
    pub source: &'static str,
    pub used: bool,
}

#[derive(Template)]
#[template(path = "rule_templates.html")]
struct TemplatesPage {
    nav: Nav,
    /// (分類, 範本)
    groups: Vec<(&'static str, Vec<TemplateRow>)>,
    message: Option<String>,
    failed: Vec<(String, String)>,
}

async fn render_templates(
    st: &AppState,
    s: &Session,
    message: Option<String>,
    failed: Vec<(String, String)>,
) -> Result<Response, Response> {
    let used = crate::compliance::templates::used_keys(&st.pool)
        .await
        .map_err(db_error)?;
    let mut groups: Vec<(&'static str, Vec<TemplateRow>)> = vec![];
    for t in crate::compliance::templates::all() {
        let sev = Severity::parse(&t.severity).unwrap_or(Severity::Medium);
        let row = TemplateRow {
            key: &t.key,
            name: &t.name,
            description: &t.description,
            severity: sev.label(),
            severity_class: sev.as_str(),
            source: &t.source,
            used: used.contains(&t.key),
        };
        match groups.iter_mut().find(|g| g.0 == t.category) {
            Some(g) => g.1.push(row),
            None => groups.push((&t.category, vec![row])),
        }
    }
    Ok(render(&TemplatesPage {
        nav: Nav::new(s, "compliance"),
        groups,
        message,
        failed,
    }))
}

pub async fn templates_page(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
) -> Result<Response, Response> {
    platform(&s)?;
    render_templates(&st, &s, None, vec![]).await
}

pub async fn create_from_templates(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    let mut csrf = String::new();
    let mut keys = vec![];
    for (k, v) in form_urlencoded::parse(&raw) {
        match k.as_ref() {
            "csrf" => csrf = v.into_owned(),
            "key" => keys.push(v.into_owned()),
            _ => {}
        }
    }
    check_csrf(&s, &csrf)?;
    platform(&s)?;
    let r = crate::compliance::templates::create(&st.pool, &keys, &s.username)
        .await
        .map_err(db_error)?;
    let mut msg = format!(
        "已建立 {} 條、略過 {} 條（已存在）",
        r.created.len(),
        r.skipped.len()
    );
    if !r.failed.is_empty() {
        msg.push_str(&format!("、失敗 {} 條", r.failed.len()));
    }
    render_templates(&st, &s, Some(msg), r.failed).await
}

fn conflict(e: impl std::fmt::Display) -> Response {
    (StatusCode::CONFLICT, e.to_string()).into_response()
}

pub struct RuleRow {
    pub id: i64,
    pub name: String,
    pub kind: &'static str,
    pub severity: &'static str,
    pub severity_class: &'static str,
    pub enabled: bool,
    pub scope: String,
    pub violating: i64,
    pub unknown: i64,
    pub exempt: i64,
}

#[derive(Template)]
#[template(path = "rules.html")]
struct RulesPage {
    nav: Nav,
    rows: Vec<RuleRow>,
    kinds: Vec<(&'static str, &'static str, &'static str)>,
}

type RuleListRow = (i64, String, String, String, bool, i64, i64, i64);

/// 違規數依管理員的群組範圍計算；平台管理員不需要範圍條件（省掉每列的 EXISTS 檢查）。
const RULE_COUNTS_ALL: &str = "SELECT r.id, r.name, r.kind, r.severity, r.enabled, \
       count(v.rule_id) FILTER (WHERE v.status = 'violating'), \
       count(v.rule_id) FILTER (WHERE v.status = 'unknown'), \
       count(v.rule_id) FILTER (WHERE v.status = 'exempt') \
     FROM compliance_rules r LEFT JOIN device_violations v ON v.rule_id = r.id \
     GROUP BY r.id ORDER BY r.name, r.id";
const RULE_COUNTS_SCOPED: &str = "SELECT r.id, r.name, r.kind, r.severity, r.enabled, \
       count(v.rule_id) FILTER (WHERE v.status = 'violating'), \
       count(v.rule_id) FILTER (WHERE v.status = 'unknown'), \
       count(v.rule_id) FILTER (WHERE v.status = 'exempt') \
     FROM compliance_rules r \
     LEFT JOIN device_violations v ON v.rule_id = r.id AND EXISTS ( \
          SELECT 1 FROM devices d WHERE d.id = v.device_id \
          AND d.group_id = ANY($1::bigint[])) \
     GROUP BY r.id ORDER BY r.name, r.id";

/// 規則的範圍文字；範圍外的群組只顯示數量，不顯示名稱。
fn scope_text(s: &Session, groups: &[(String, i64, String)]) -> String {
    let part = |mode: &str| {
        let all: Vec<&(String, i64, String)> = groups.iter().filter(|g| g.0 == mode).collect();
        let names: Vec<&str> = all
            .iter()
            .filter(|g| s.in_scope(Some(g.1)))
            .map(|g| g.2.as_str())
            .collect();
        let hidden = all.len() - names.len();
        let mut text = names.join("、");
        if hidden > 0 {
            if !text.is_empty() {
                text.push('、');
            }
            text.push_str(&format!("另 {hidden} 個群組"));
        }
        (all.is_empty(), text)
    };
    let (no_include, include) = part("include");
    let (no_exclude, exclude) = part("exclude");
    let mut scope = if no_include {
        "全部裝置".to_string()
    } else {
        format!("只套用：{include}")
    };
    if !no_exclude {
        scope.push_str(&format!("；排除：{exclude}"));
    }
    scope
}

pub async fn list(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
) -> Result<Response, AppError> {
    let rows: Vec<RuleListRow> = if s.all_devices() {
        sqlx::query_as(RULE_COUNTS_ALL).fetch_all(&st.pool).await?
    } else {
        sqlx::query_as(RULE_COUNTS_SCOPED)
            .bind(&s.groups)
            .fetch_all(&st.pool)
            .await?
    };
    let groups: Vec<(i64, String, i64, String)> = sqlx::query_as(
        "SELECT rg.rule_id, rg.mode, g.id, g.name FROM compliance_rule_groups rg \
         JOIN device_groups g ON g.id = rg.group_id ORDER BY g.name",
    )
    .fetch_all(&st.pool)
    .await?;
    let rows = rows
        .into_iter()
        .map(
            |(id, name, kind, severity, enabled, violating, unknown, exempt)| {
                let sev = Severity::parse(&severity).unwrap_or(Severity::Medium);
                let mine: Vec<(String, i64, String)> = groups
                    .iter()
                    .filter(|g| g.0 == id)
                    .map(|g| (g.1.clone(), g.2, g.3.clone()))
                    .collect();
                RuleRow {
                    id,
                    name,
                    kind: kind_label(&kind),
                    severity: sev.label(),
                    severity_class: sev.as_str(),
                    enabled,
                    scope: scope_text(&s, &mine),
                    violating,
                    unknown,
                    exempt,
                }
            },
        )
        .collect();
    Ok(render(&RulesPage {
        nav: Nav::new(&s, "compliance"),
        rows,
        kinds: KINDS
            .iter()
            .map(|k| (*k, kind_label(k), kind_platform(k).label()))
            .collect(),
    }))
}

#[derive(Template)]
#[template(path = "rule_form.html")]
struct RuleFormPage {
    nav: Nav,
    /// None 表示新增
    id: Option<i64>,
    kind: String,
    kind_label: &'static str,
    /// 適用的作業系統
    platform: &'static str,
    /// 對外開放的服務：(代號, 名稱, 連接埠)
    presets: Vec<(&'static str, &'static str, String)>,
    name: String,
    description: String,
    enabled: bool,
    severities: Vec<SelectOption>,
    include: Vec<SelectOption>,
    exclude: Vec<SelectOption>,
    p: ParamFields,
    /// 驗證失敗時顯示在表單上方
    error: Option<String>,
}

pub(super) async fn group_checks(
    st: &AppState,
    selected: &[i64],
) -> Result<Vec<SelectOption>, sqlx::Error> {
    let rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, name FROM device_groups ORDER BY name")
            .fetch_all(&st.pool)
            .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name)| SelectOption {
            selected: selected.contains(&id),
            value: id.to_string(),
            label: name,
        })
        .collect())
}

fn presets() -> Vec<(&'static str, &'static str, String)> {
    crate::compliance::rules::SERVICE_PRESETS
        .iter()
        .map(|(k, l, ps)| {
            (
                *k,
                *l,
                ps.iter().map(u16::to_string).collect::<Vec<_>>().join("、"),
            )
        })
        .collect()
}

fn severities(current: &str) -> Vec<SelectOption> {
    Severity::ALL
        .into_iter()
        .map(|x| SelectOption {
            value: x.as_str().into(),
            label: x.label().into(),
            selected: x.as_str() == current,
        })
        .collect()
}

#[derive(Deserialize)]
pub struct NewQuery {
    #[serde(default)]
    kind: String,
}

pub async fn new_form(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Query(q): Query<NewQuery>,
) -> Result<Response, Response> {
    platform(&s)?;
    if !KINDS.contains(&q.kind.as_str()) {
        return Err(not_found());
    }
    Ok(render(&RuleFormPage {
        nav: Nav::new(&s, "compliance"),
        id: None,
        kind_label: kind_label(&q.kind),
        presets: presets(),
        platform: kind_platform(&q.kind).label(),
        kind: q.kind,
        name: String::new(),
        description: String::new(),
        enabled: true,
        severities: severities("medium"),
        include: group_checks(&st, &[]).await.map_err(db_error)?,
        exclude: group_checks(&st, &[]).await.map_err(db_error)?,
        // 禁止映像預設只看執行中的容器
        p: ParamFields {
            img_running_only: true,
            vu_scope: "exploited".into(),
            vu_grace: "14".into(),
            ..Default::default()
        },
        error: None,
    }))
}

type RuleEditRow = (
    String,
    String,
    String,
    String,
    bool,
    String,
    Vec<i64>,
    Vec<i64>,
);

pub async fn edit_form(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
) -> Result<Response, Response> {
    platform(&s)?;
    let row: Option<RuleEditRow> = sqlx::query_as(
        "SELECT name, description, kind, severity, enabled, params::text, \
           ARRAY(SELECT group_id FROM compliance_rule_groups \
                 WHERE rule_id = r.id AND mode = 'include'), \
           ARRAY(SELECT group_id FROM compliance_rule_groups \
                 WHERE rule_id = r.id AND mode = 'exclude') \
         FROM compliance_rules r WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await
    .map_err(db_error)?;
    let Some((name, description, kind, severity, enabled, params, include, exclude)) = row else {
        return Err(not_found());
    };
    let params: Value = serde_json::from_str(&params).unwrap_or(Value::Null);
    Ok(render(&RuleFormPage {
        nav: Nav::new(&s, "compliance"),
        id: Some(id),
        kind_label: kind_label(&kind),
        presets: presets(),
        platform: kind_platform(&kind).label(),
        p: params_to_form(&kind, &params),
        kind,
        name,
        description,
        enabled,
        severities: severities(&severity),
        include: group_checks(&st, &include).await.map_err(db_error)?,
        exclude: group_checks(&st, &exclude).await.map_err(db_error)?,
        error: None,
    }))
}

pub async fn create(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    let f = parse_form(&raw);
    check_csrf(&s, &f.csrf)?;
    platform(&s)?;
    let result = match form_to_input(&f) {
        Ok(input) => admin::create_rule(&st.pool, &input, &s.username)
            .await
            .map(|_| ()),
        Err(e) => Err(anyhow::anyhow!(e)),
    };
    saved_or_form(&st, &s, None, f, result).await
}

pub async fn update(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    let f = parse_form(&raw);
    check_csrf(&s, &f.csrf)?;
    platform(&s)?;
    let result = match form_to_input(&f) {
        Ok(input) => admin::update_rule(&st.pool, id, &input, &s.username).await,
        Err(e) => Err(anyhow::anyhow!(e)),
    };
    saved_or_form(&st, &s, Some(id), f, result).await
}

pub async fn delete(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    Path(id): Path<i64>,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    let f = parse_form(&raw);
    check_csrf(&s, &f.csrf)?;
    platform(&s)?;
    admin::delete_rule(&st.pool, id, &s.username)
        .await
        .map_err(|e| conflict(format!("{e:#}")))?;
    Ok(Redirect::to("/compliance/rules").into_response())
}

/// 存檔成功回規則清單；驗證失敗重新顯示表單（保留已輸入的內容）；資料庫錯誤回 500。
async fn saved_or_form(
    st: &AppState,
    s: &Session,
    id: Option<i64>,
    f: RuleForm,
    result: anyhow::Result<()>,
) -> Result<Response, Response> {
    let err = match result {
        Ok(()) => return Ok(Redirect::to("/compliance/rules").into_response()),
        Err(e) => match e.downcast::<sqlx::Error>() {
            Ok(db) => return Err(db_error(db)),
            Err(e) => format!("{e:#}"),
        },
    };
    if !KINDS.contains(&f.kind.as_str()) {
        return Err(conflict(err));
    }
    let page = RuleFormPage {
        nav: Nav::new(s, "compliance"),
        id,
        kind_label: kind_label(&f.kind),
        presets: presets(),
        platform: kind_platform(&f.kind).label(),
        severities: severities(&f.severity),
        include: group_checks(st, &f.include).await.map_err(db_error)?,
        exclude: group_checks(st, &f.exclude).await.map_err(db_error)?,
        kind: f.kind,
        name: f.name,
        description: f.description,
        enabled: f.enabled,
        p: f.p,
        error: Some(err),
    };
    Ok((StatusCode::UNPROCESSABLE_ENTITY, render(&page)).into_response())
}

/// 同時只允許一個預覽：每次都會掃過全部裝置
static PREVIEW_SLOT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
pub const PREVIEW_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn preview(
    State(st): State<AppState>,
    AdminSession(s): AdminSession,
    RawForm(raw): RawForm,
) -> Result<Response, Response> {
    let f = parse_form(&raw);
    check_csrf(&s, &f.csrf)?;
    platform(&s)?;
    let parsed = form_to_input(&f).and_then(|i| Params::parse(&i.kind, &i.params).map(|p| (i, p)));
    let msg = match parsed {
        Err(e) => format!("參數有誤：{e}"),
        Ok((i, p)) => match PREVIEW_SLOT.try_acquire() {
            Err(_) => "另一個預覽正在執行，請稍後再試".into(),
            Ok(_slot) => {
                let rule = Rule {
                    id: 0,
                    name: i.name,
                    severity: Severity::Medium,
                    include: i.include,
                    exclude: i.exclude,
                    check: Ok(p.compile()),
                };
                let run = crate::compliance::preview::preview(&st.pool, rule);
                match tokio::time::timeout(PREVIEW_TIMEOUT, run).await {
                    Err(_) => "預覽逾時（超過 30 秒），請直接存檔，背景重算完成後再看結果".into(),
                    Ok(Err(e)) => return Err(db_error(e)),
                    Ok(Ok(c)) => format!(
                        "目前會命中 {} 台（另有 {} 台無法判斷），共評估 {} 台使用中裝置；未計入豁免。",
                        c.violating, c.unknown, c.devices
                    ),
                }
            }
        },
    };
    // askama 以外的輸出要自己跳脫
    Ok(Html(format!("<p class=\"notice\">{}</p>", html_escape(&msg))).into_response())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn form(kind: &str, pairs: &[(&str, &str)]) -> RuleForm {
        let mut raw = format!("csrf=x&name=r&severity=high&enabled=1&kind={kind}");
        for (k, v) in pairs {
            raw.push_str(&format!("&{k}={}", crate::web::enc(v)));
        }
        parse_form(raw.as_bytes())
    }

    #[test]
    fn form_to_params_by_kind() {
        let i = form_to_input(&form(
            "forbidden_software",
            &[("p_name", "*TeamViewer*"), ("p_version", "15")],
        ))
        .unwrap();
        assert_eq!(
            i.params,
            json!({"name": "*TeamViewer*", "publisher": "", "below_version": "15"})
        );
        let i = form_to_input(&form(
            "required_software",
            &[("p_name", "Falcon"), ("p_version", "7")],
        ))
        .unwrap();
        assert_eq!(i.params["min_version"], "7");
        let i = form_to_input(&form(
            "software_allowlist",
            &[(
                "p_entries",
                "Office | Microsoft*\r\n\r\n| Adobe*\nNotepad++",
            )],
        ))
        .unwrap();
        assert_eq!(
            i.params,
            json!({"entries": [
                {"name": "Office", "publisher": "Microsoft*"},
                {"name": "", "publisher": "Adobe*"},
                {"name": "Notepad++", "publisher": ""}
            ]})
        );
        let i = form_to_input(&form(
            "os_build",
            &[
                ("p_build", "22631"),
                ("p_min_ubr", "4317"),
                ("p_min_build", ""),
            ],
        ))
        .unwrap();
        assert_eq!(i.params, json!({"build": 22631, "min_ubr": 4317}));
        assert!(form_to_input(&form("os_build", &[("p_min_build", "abc")])).is_err());
        let i = form_to_input(&form("required_kb", &[("p_kb", "kb5034439")])).unwrap();
        assert_eq!(
            i.params,
            json!({"kb": "kb5034439"}),
            "正規化交給 Params::parse"
        );
        let i = form_to_input(&form(
            "required_kb",
            &[("include", "3"), ("include", "4"), ("exclude", "5")],
        ))
        .unwrap();
        assert_eq!(
            (i.include, i.exclude, i.enabled),
            (vec![3, 4], vec![5], true)
        );
    }

    #[test]
    fn config_kinds_roundtrip_through_form() {
        let cases = [
            (
                "registry_value",
                json!({"path": r"HKLM\SOFTWARE\X", "name": "Y", "op": "gte", "expected": "5", "absent_ok": true}),
            ),
            (
                "registry_value",
                json!({"path": r"HKLM\SOFTWARE\X", "name": "", "op": "not_exists"}),
            ),
            (
                "service_state",
                json!({"name": "RemoteRegistry", "require": "disabled"}),
            ),
            ("firewall", json!({"profiles": ["domain", "public"]})),
            ("bitlocker", json!({"scope": "all_fixed"})),
            ("patch_age", json!({"max_days": 30})),
            ("reboot_pending", json!({"max_days": 7})),
            ("update_policy", json!({})),
            ("dual_homed", json!({"lookback_days": 7})),
            (
                "forbidden_image",
                json!({"image": "*xmrig*", "running_only": false}),
            ),
            (
                "container_privilege",
                json!({"privileged": true, "runtime_socket": true,
                       "except_images": ["portainer/*", "*traefik*"]}),
            ),
            ("container_privilege", json!({"host_network": true})),
            ("unpinned_image", json!({})),
            ("unpinned_image", json!({"except_images": ["*pause*"]})),
            (
                "dual_homed",
                json!({"lookback_days": 30, "min_duration_secs": 60,
                       "exclude_interfaces": ["*Npcap*", "vEthernet*"],
                       "exclude_cidrs": ["192.168.56.0/24"], "only_cross_site": true}),
            ),
            (
                "defender",
                json!({"realtime": true, "max_signature_age_days": 7}),
            ),
            ("defender", json!({"tamper": true})),
            (
                "password_policy",
                json!({"min_length": 12, "max_lockout_threshold": 10}),
            ),
            ("password_policy", json!({"max_age_days": 90})),
            (
                "local_admins",
                json!({"allowed": ["*\\Administrator", "CORP\\Domain Admins"]}),
            ),
        ];
        for (kind, params) in cases {
            let f = RuleForm {
                kind: kind.into(),
                name: "r".into(),
                severity: "high".into(),
                enabled: true,
                p: params_to_form(kind, &params),
                ..Default::default()
            };
            let input = form_to_input(&f).unwrap();
            let back = Params::parse(kind, &input.params).unwrap().to_json();
            assert_eq!(back, params, "{kind}");
        }
    }

    #[test]
    fn dual_homed_form_fields_parse() {
        let i = form_to_input(&form(
            "dual_homed",
            &[
                ("p_dh_lookback", ""),
                ("p_dh_min_secs", "30"),
                ("p_dh_exclude_nics", " *Npcap* \r\n\r\n"),
                ("p_dh_exclude_cidrs", "10.9.0.0/16\n"),
                ("p_dh_cross_only", "1"),
            ],
        ))
        .unwrap();
        assert_eq!(
            i.params,
            json!({"min_duration_secs": 30, "exclude_interfaces": ["*Npcap*"],
                   "exclude_cidrs": ["10.9.0.0/16"], "only_cross_site": true})
        );
        assert!(form_to_input(&form("dual_homed", &[("p_dh_lookback", "x")])).is_err());
    }

    #[test]
    fn container_form_fields_parse() {
        let i = form_to_input(&form(
            "forbidden_image",
            &[("p_img_image", " nginx:1.1* "), ("p_img_running", "1")],
        ))
        .unwrap();
        assert_eq!(
            Params::parse("forbidden_image", &i.params)
                .unwrap()
                .to_json(),
            json!({"image": "nginx:1.1*", "running_only": true})
        );
        let i = form_to_input(&form(
            "container_privilege",
            &[
                ("p_pv_host_network", "1"),
                ("p_img_except", " traefik* \r\n\r\n"),
            ],
        ))
        .unwrap();
        assert_eq!(
            i.params,
            json!({"privileged": false, "host_network": true, "runtime_socket": false,
                   "except_images": ["traefik*"]})
        );
        let i = form_to_input(&form("unpinned_image", &[])).unwrap();
        assert_eq!(i.params, json!({"except_images": []}));
    }

    /// 錯誤設定規則的表單：送出轉成參數，再從參數轉回表單（編輯頁）
    #[test]
    fn misconfig_forms_roundtrip() {
        type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, Value);
        let cases: [Case; 10] = [
            (
                "exposed_service",
                vec![
                    ("p_ex_service", "mysql"),
                    ("p_ex_service", "vnc"),
                    ("p_ex_ports", "8080\n 9000 \n"),
                    ("p_ex_any", "1"),
                    ("p_except_names", "mysqld"),
                ],
                json!({"services": ["mysql", "vnc"], "ports": [8080, 9000],
                       "any_interface_only": true, "except_processes": ["mysqld"]}),
            ),
            (
                "firewall_allow_all",
                vec![("p_except_names", "Lab*")],
                json!({"except_rules": ["Lab*"]}),
            ),
            (
                "ssh_config",
                vec![
                    ("p_ssh_root_pw", "1"),
                    ("p_ssh_root", "1"),
                    ("p_ssh_pw", "1"),
                    ("p_ssh_empty", "1"),
                ],
                json!({"no_root_password": true, "no_root_login": true,
                       "no_password": true, "no_empty_passwords": true}),
            ),
            (
                "rdp_users",
                vec![("p_admins_allowed", "*-544\nCORP\\helpdesk")],
                json!({"allowed": ["*-544", "CORP\\helpdesk"]}),
            ),
            (
                "open_share",
                vec![
                    ("p_sh_anonymous", "1"),
                    ("p_sh_all_users", "1"),
                    ("p_sh_read", "1"),
                    ("p_sh_nrs", "1"),
                    ("p_except_names", "dist"),
                ],
                json!({"anonymous": true, "all_users": true, "access": "read",
                       "no_root_squash": true, "except_shares": ["dist"]}),
            ),
            (
                "unquoted_service_path",
                vec![("p_except_names", "Legacy*")],
                json!({"except_services": ["Legacy*"]}),
            ),
            (
                "extra_root_account",
                vec![("p_except_names", "toor")],
                json!({"except_accounts": ["toor"]}),
            ),
            (
                "weak_permissions",
                vec![("p_except_names", "C:\\Vendor\\*\n/usr/local/bin/x")],
                json!({"except_paths": ["C:\\Vendor\\*", "/usr/local/bin/x"]}),
            ),
            (
                "known_vulns",
                vec![
                    ("p_vu_scope", "critical"),
                    ("p_vu_grace", "7"),
                    ("p_except_names", "CVE-2026-1001"),
                ],
                json!({"scope": "critical", "grace_days": 7, "except_cves": ["CVE-2026-1001"]}),
            ),
            (
                "account_flags",
                vec![
                    ("p_acc_no_password", "1"),
                    ("p_acc_guest", "1"),
                    ("p_acc_expires", "1"),
                    ("p_acc_sudo", "1"),
                    ("p_acc_autologon", "1"),
                    ("p_except_names", "svc_*\n%ops"),
                ],
                json!({"no_password": true, "guest_disabled": true, "password_expires": true,
                       "sudo_nopasswd": true, "no_autologon_password": true,
                       "except_accounts": ["svc_*", "%ops"]}),
            ),
        ];
        for (kind, pairs, want) in cases {
            let i = form_to_input(&form(kind, &pairs)).unwrap();
            assert_eq!(i.params, want, "{kind}");
            // 參數正規化後轉回表單，再送出一次結果相同
            let normalized = Params::parse(kind, &i.params).unwrap().to_json();
            let back = params_to_form(kind, &normalized);
            let again = form_to_input(&RuleForm {
                kind: kind.into(),
                p: back,
                ..form(kind, &[])
            })
            .unwrap();
            assert_eq!(
                Params::parse(kind, &again.params).unwrap().to_json(),
                normalized,
                "{kind}"
            );
        }
        let p = params_to_form("exposed_service", &json!({"services": ["redis"]}));
        assert!(p.has_service("redis") && !p.has_service("mysql"));
        assert!(
            form_to_input(&form("exposed_service", &[("p_ex_ports", "http")]))
                .unwrap_err()
                .contains("http")
        );
        assert_eq!(presets().len(), 9);
        assert_eq!(
            presets()[2],
            ("vnc", "VNC", "5900、5901、5902、5903".to_string())
        );
    }

    /// 表單送出的原始欄位（核取方塊、多行）能正確解析
    #[test]
    fn config_form_fields_parse() {
        let i = form_to_input(&form(
            "firewall",
            &[("p_fw_private", "1"), ("p_fw_public", "1")],
        ))
        .unwrap();
        assert_eq!(i.params, json!({"profiles": ["private", "public"]}));
        let i = form_to_input(&form(
            "local_admins",
            &[("p_admins_allowed", " *\\Administrator \r\n\r\nCORP\\IT\n")],
        ))
        .unwrap();
        assert_eq!(
            i.params,
            json!({"allowed": ["*\\Administrator", "CORP\\IT"]})
        );
        let i = form_to_input(&form(
            "registry_value",
            &[
                ("p_reg_path", r"HKLM\X"),
                ("p_reg_op", "exists"),
                ("p_reg_expected", "ignored"),
            ],
        ))
        .unwrap();
        assert!(i.params.get("expected").is_none(), "{}", i.params);
        assert!(form_to_input(&form("defender", &[("p_df_days", "x")])).is_err());
    }

    #[test]
    fn params_roundtrip_to_form() {
        let f = params_to_form(
            "software_allowlist",
            &json!({"entries": [{"name": "Office", "publisher": "Microsoft*"}, {"publisher": "Adobe*"}]}),
        );
        assert_eq!(f.entries, "Office | Microsoft*\n | Adobe*");
        let f = params_to_form("os_build", &json!({"min_build": 19045}));
        assert_eq!((f.min_build.as_str(), f.build.as_str()), ("19045", ""));
        let f = params_to_form(
            "forbidden_software",
            &json!({"name": "x", "below_version": "2"}),
        );
        assert_eq!((f.name.as_str(), f.version.as_str()), ("x", "2"));
    }
}
