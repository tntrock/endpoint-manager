//! 建立與取消遠端指令：權限範圍、腳本快照、群組展開成每台一筆。

use protocol::command::{CommandAction, ScriptLanguage};
use serde_json::json;
use sqlx::PgPool;
use time::Duration;
use uuid::Uuid;

use super::{Actor, CmdError, check};
use crate::audit;

pub const DEFAULT_DELAY_MINUTES: i32 = 10;
pub const DEFAULT_EXPIRES_HOURS: i64 = 24 * 7;
pub const MAX_EXPIRES_HOURS: i64 = 24 * 30;

/// 表單沒有過期欄位時的過期時間：要等維護時段的給到上限（每月一次的時段可能要等好幾週）
pub fn default_expires(wait_window: bool) -> i64 {
    if wait_window {
        MAX_EXPIRES_HOURS
    } else {
        DEFAULT_EXPIRES_HOURS
    }
}

#[derive(Debug, Clone)]
pub enum Target {
    Device(Uuid),
    Group(i64),
    /// 勾選的多台裝置：範圍外、不存在或未啟用的略過
    Devices(Vec<Uuid>),
}

#[derive(Debug, Clone)]
pub struct RunInput {
    pub action: String,
    pub target: Target,
    pub delay_minutes: Option<i32>,
    pub script_id: Option<i64>,
    pub expires_hours: i64,
    /// 等到裝置的維護時段再執行（重新開機、關機、腳本）
    pub wait_window: bool,
}

/// 腳本快照：(id, sha256, 內容, 逾時, 語言)
type ScriptSnapshot = (i64, String, String, i32, ScriptLanguage, Option<String>);

/// 回傳 (run id, 台數, 因作業系統不符而略過的台數)
pub async fn create_run(
    pool: &PgPool,
    i: &RunInput,
    actor: &Actor,
) -> anyhow::Result<(i64, i64, i64)> {
    let action = CommandAction::parse(&i.action);
    // 權限最先檢查：群組管理員送腳本一律 403，不因其他欄位得到不同的錯誤
    if action == CommandAction::Script && !actor.platform {
        return Err(CmdError::Forbidden("只有平台管理員能執行腳本".into()).into());
    }
    // 群組：範圍先於存在，群組管理員無法藉錯誤訊息得知群組是否存在
    if let Target::Group(g) = &i.target
        && !actor.platform
        && !actor.groups.contains(g)
    {
        return Err(CmdError::Forbidden("這個群組不在你的管理範圍".into()).into());
    }
    check!(
        action != CommandAction::Unknown,
        Invalid,
        "不支援的動作：{}",
        i.action
    );
    let delay = match action {
        CommandAction::Reboot | CommandAction::Shutdown => {
            let d = i.delay_minutes.unwrap_or(DEFAULT_DELAY_MINUTES);
            check!((0..=60).contains(&d), Invalid, "延遲必須是 0–60 分鐘");
            Some(d)
        }
        _ => None,
    };
    check!(
        (1..=MAX_EXPIRES_HOURS).contains(&i.expires_hours),
        Invalid,
        "過期時間必須是 1 小時到 30 天"
    );
    check!(
        !i.wait_window
            || matches!(
                action,
                CommandAction::Reboot | CommandAction::Shutdown | CommandAction::Script
            ),
        Invalid,
        "只有重新開機、關機與腳本可以等到維護時段再執行"
    );
    let second = super::scripts::require_second_approver(pool).await?;
    let mut tx = pool.begin().await?;

    let script: Option<ScriptSnapshot> = if action == CommandAction::Script {
        let id = i
            .script_id
            .ok_or_else(|| CmdError::Invalid("請選擇腳本".into()))?;
        type Row = (
            String,
            String,
            String,
            i32,
            Option<String>,
            Vec<String>,
            String,
            Option<String>,
        );
        let row: Option<Row> = sqlx::query_as(
            "SELECT status, sha256, content, timeout_minutes, approved_by, editors, language, \
                    signature \
             FROM scripts WHERE id = $1 FOR SHARE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let (status, sha, content, timeout, approved_by, editors, language, signature) =
            row.ok_or_else(|| CmdError::NotFound("腳本不存在".into()))?;
        check!(status == "approved", Conflict, "腳本尚未核准或已停用");
        // 雙人核准下，自己核准的（切換模式前）不能執行
        check!(
            !second || super::scripts::approval_is_independent(approved_by.as_deref(), &editors),
            Conflict,
            "腳本需要另一位平台管理員核准（已開啟雙人核准）"
        );
        let language = ScriptLanguage::parse(&language).unwrap_or_default();
        Some((id, sha, content, timeout, language, signature))
    } else {
        None
    };
    // 這個動作只能在哪種作業系統執行（None：不限）
    let need_os = match (action, script.as_ref()) {
        (CommandAction::Script, Some(s)) => Some(match s.4 {
            ScriptLanguage::PowerShell => "windows",
            ScriptLanguage::Sh => "linux",
        }),
        (CommandAction::Apply, _) => Some("windows"),
        _ => None,
    };

    // 對象與範圍：非平台管理員只能選自己群組（未分組的裝置不在範圍內）
    let in_scope = |g: Option<i64>| actor.platform || g.is_some_and(|g| actor.groups.contains(&g));
    // 多台：範圍內、使用中、作業系統相符的裝置
    let mut picked: Vec<Uuid> = vec![];
    let mut skipped = 0i64;
    let label = match &i.target {
        Target::Device(d) => {
            let d = *d;
            // FOR SHARE：檢查範圍到建立完成之間，裝置不會被移到別的群組
            let row: Option<(String, Option<i64>, String)> = sqlx::query_as(
                "SELECT hostname, group_id, os_family FROM devices \
                 WHERE id = $1 AND status = 'active' FOR SHARE",
            )
            .bind(d)
            .fetch_optional(&mut *tx)
            .await?;
            let forbidden = || CmdError::Forbidden("裝置不存在、未啟用或不在你的管理範圍".into());
            // 群組管理員：不存在與範圍外是同一個錯誤
            let (hostname, group, os) = match row {
                Some(r) => r,
                None if actor.platform => {
                    return Err(CmdError::NotFound("裝置不存在或未啟用".into()).into());
                }
                None => return Err(forbidden().into()),
            };
            if !in_scope(group) {
                return Err(forbidden().into());
            }
            // 作業系統檢查在範圍檢查之後：群組管理員不能藉此探測範圍外的裝置
            if need_os.is_some_and(|n| n != os) {
                let name = if os == "linux" { "Linux" } else { "Windows" };
                return Err(CmdError::Invalid(format!("這台裝置是 {name}，不支援這個動作")).into());
            }
            format!("裝置 {hostname}")
        }
        Target::Devices(ids) => {
            let rows: Vec<(Uuid, Option<i64>, String)> = sqlx::query_as(
                "SELECT id, group_id, os_family FROM devices \n                 WHERE id = ANY($1) AND status = 'active' ORDER BY id FOR SHARE",
            )
            .bind(ids)
            .fetch_all(&mut *tx)
            .await?;
            let scoped: Vec<_> = rows.into_iter().filter(|r| in_scope(r.1)).collect();
            check!(
                !scoped.is_empty(),
                Invalid,
                "選取的裝置都不在管理範圍內或不是使用中"
            );
            for (id, _, os) in scoped {
                if need_os.is_some_and(|n| n != os) {
                    skipped += 1;
                } else {
                    picked.push(id);
                }
            }
            check!(
                !picked.is_empty(),
                Invalid,
                "選取的裝置作業系統都不支援這個動作"
            );
            format!("{} 台裝置", picked.len())
        }
        Target::Group(g) => {
            let g = *g;
            let name: Option<String> =
                sqlx::query_scalar("SELECT name FROM device_groups WHERE id = $1")
                    .bind(g)
                    .fetch_optional(&mut *tx)
                    .await?;
            // 範圍已在最前面檢查過，走到這裡的都是平台管理員或自己的群組
            let name = name.ok_or_else(|| CmdError::NotFound("群組不存在".into()))?;
            format!("群組 {name}")
        }
    };

    let expires_at = time::OffsetDateTime::now_utc() + Duration::hours(i.expires_hours);
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO command_runs (action, delay_minutes, script_id, script_sha256, \
           script_content, script_timeout_minutes, target_label, created_by, expires_at, \
           script_language, script_signature, wait_window) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id",
    )
    .bind(action.as_str())
    .bind(delay)
    .bind(script.as_ref().map(|s| s.0))
    .bind(script.as_ref().map(|s| s.1.clone()))
    .bind(script.as_ref().map(|s| s.2.clone()))
    .bind(script.as_ref().map(|s| s.3))
    .bind(&label)
    .bind(&actor.username)
    .bind(expires_at)
    .bind(script.as_ref().map(|s| s.4.as_str()))
    .bind(script.as_ref().and_then(|s| s.5.clone()))
    .bind(i.wait_window)
    .fetch_one(&mut *tx)
    .await?;
    let count = match &i.target {
        Target::Devices(_) => sqlx::query(
            "INSERT INTO command_targets (run_id, device_id) SELECT $1, unnest($2::uuid[])",
        )
        .bind(run_id)
        .bind(&picked)
        .execute(&mut *tx)
        .await?
        .rows_affected(),
        Target::Device(d) => {
            let d = *d;
            sqlx::query("INSERT INTO command_targets (run_id, device_id) VALUES ($1, $2)")
                .bind(run_id)
                .bind(d)
                .execute(&mut *tx)
                .await?
                .rows_affected()
        }
        Target::Group(g) => {
            let g = *g;
            skipped = sqlx::query_scalar(
                "SELECT count(*) FROM devices \
                 WHERE status = 'active' AND group_id = $1 AND os_family <> $2",
            )
            .bind(g)
            .bind(need_os)
            .fetch_one(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO command_targets (run_id, device_id) \
                 SELECT $1, id FROM devices \
                  WHERE status = 'active' AND group_id = $2 \
                    AND ($3::text IS NULL OR os_family = $3)",
            )
            .bind(run_id)
            .bind(g)
            .bind(need_os)
            .execute(&mut *tx)
            .await?
            .rows_affected()
        }
    } as i64;
    if count == 0 && skipped > 0 {
        return Err(CmdError::Invalid("群組內沒有作業系統相符的使用中裝置".into()).into());
    }
    check!(count > 0, Conflict, "群組內沒有使用中的裝置");
    if i.wait_window {
        // 沒有維護時段就永遠等不到：不建立，免得管理員以為之後會執行
        let without: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM command_targets t JOIN devices v ON v.id = t.device_id \
             WHERE t.run_id = $1 AND NOT EXISTS ( \
               SELECT 1 FROM maintenance_window_groups g WHERE g.group_id = v.group_id)",
        )
        .bind(run_id)
        .fetch_one(&mut *tx)
        .await?;
        check!(
            without == 0,
            Invalid,
            "有 {without} 台裝置的群組沒有設定維護時段，不能等到維護時段再執行"
        );
    }
    if skipped > 0 {
        sqlx::query("UPDATE command_runs SET skipped_os = $2 WHERE id = $1")
            .bind(run_id)
            .bind(skipped as i32)
            .execute(&mut *tx)
            .await?;
    }
    audit::record(
        &mut tx,
        &actor.username,
        "command_create",
        Some(&label),
        json!({
            "id": run_id, "action": action.as_str(), "count": count, "skipped_os": skipped,
            "script_id": script.as_ref().map(|s| s.0),
            "script_sha256": script.as_ref().map(|s| s.1.clone()),
            "delay_minutes": delay, "wait_window": i.wait_window, "expires_at": protocol::timefmt::format_rfc3339(expires_at).ok(),
        }),
    )
    .await?;
    tx.commit().await?;
    Ok((run_id, count, skipped))
}

pub async fn cancel_run(pool: &PgPool, id: i64, actor: &Actor) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let row: Option<(String, String, bool)> = sqlx::query_as(
        "SELECT target_label, created_by, canceled_at IS NOT NULL FROM command_runs \
         WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    // 群組管理員：不存在與不是自己建立的回同一個錯誤，無法藉此探測指令編號
    let not_allowed = || CmdError::Forbidden("只有建立者或平台管理員能取消".into());
    let (label, created_by, canceled) = match row {
        Some(r) => r,
        None if actor.platform => return Err(CmdError::NotFound("指令不存在".into()).into()),
        None => return Err(not_allowed().into()),
    };
    if !actor.platform && created_by != actor.username {
        return Err(not_allowed().into());
    }
    check!(!canceled, Conflict, "指令已取消");
    sqlx::query("UPDATE command_runs SET canceled_at = now(), canceled_by = $2 WHERE id = $1")
        .bind(id)
        .bind(&actor.username)
        .execute(&mut *tx)
        .await?;
    let n = sqlx::query(
        "UPDATE command_targets SET status = 'canceled', finished_at = now() \
         WHERE run_id = $1 AND status IN ('pending', 'sent')",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    check!(n > 0, Conflict, "指令都已完成，沒有可取消的裝置");
    audit::record(
        &mut tx,
        &actor.username,
        "command_cancel",
        Some(&label),
        json!({"id": id, "canceled": n}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
