//! 維護時段的管理（平台管理員）：驗證、新增、修改、刪除、稽核。

use protocol::maintenance::{MAX_RULES, Rule};
use serde_json::json;
use sqlx::{PgConnection, PgPool};

use crate::audit;
use crate::commands::{CmdError, check};

pub const MAX_NAME_LEN: usize = 100;
pub const GIVE_UP_DAYS: std::ops::RangeInclusive<i32> = 7..=90;

#[derive(Debug, Clone)]
pub struct WindowInput {
    pub name: String,
    pub rules: Vec<Rule>,
    pub applies_deploy: bool,
    pub give_up_days: Option<i32>,
    /// 時段內需要重新開機時自動重新開機
    pub auto_reboot: bool,
    /// 把開始時間寫成 Windows Update 的排程安裝
    pub applies_updates: bool,
    pub groups: Vec<i64>,
}

/// 回傳 (名稱, 群組)；規則相同的只留一條
fn validate(i: &WindowInput) -> Result<(String, Vec<Rule>, Vec<i64>), CmdError> {
    let name = i.name.trim().to_string();
    let invalid = |m: String| Err(CmdError::Invalid(m));
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN {
        return invalid(format!("名稱必填，最多 {MAX_NAME_LEN} 字"));
    }
    if name.chars().any(char::is_control) {
        return invalid("名稱不能包含控制字元".into());
    }
    let mut rules: Vec<Rule> = vec![];
    for r in &i.rules {
        if !r.valid() {
            return invalid(
                "時間設定不正確：開始時間以 15 分鐘為單位，長度 1–12 小時，每週至少選一天".into(),
            );
        }
        if !rules.contains(r) {
            rules.push(r.clone());
        }
    }
    if rules.is_empty() {
        return invalid("至少要設定一條時間".into());
    }
    if rules.len() > MAX_RULES {
        return invalid(format!("最多 {MAX_RULES} 條時間"));
    }
    if i.applies_updates
        && let Err(why) = super::schedule::values(&rules)
    {
        return invalid(why.into());
    }
    if i.give_up_days.is_some_and(|d| !GIVE_UP_DAYS.contains(&d)) {
        return invalid("等待天數必須是 7–90 天".into());
    }
    let mut groups = i.groups.clone();
    groups.sort_unstable();
    groups.dedup();
    if groups.is_empty() {
        return invalid("至少要選一個群組".into());
    }
    Ok((name, rules, groups))
}

async fn bump(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE maintenance_state SET generation = generation + 1")
        .execute(conn)
        .await?;
    Ok(())
}

type Locked = (String, serde_json::Value, i32);

type LockedRow = (String, String, bool, Option<i32>, bool, i32, bool);

/// 鎖住時段並回傳 (名稱, 稽核用的內容, revision)
async fn lock(conn: &mut PgConnection, id: i64) -> anyhow::Result<Locked> {
    let row: Option<LockedRow> = sqlx::query_as(
        "SELECT name, rules::text, applies_deploy, give_up_days, auto_reboot, revision, \
                applies_updates \
         FROM maintenance_windows WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    let (name, rules, deploy, give_up, auto_reboot, revision, updates) =
        row.ok_or_else(|| CmdError::NotFound("維護時段不存在".into()))?;
    let groups: Vec<i64> = sqlx::query_scalar(
        "SELECT group_id FROM maintenance_window_groups WHERE window_id = $1 ORDER BY group_id",
    )
    .bind(id)
    .fetch_all(conn)
    .await?;
    let old = json!({
        "name": name,
        "rules": serde_json::from_str::<serde_json::Value>(&rules).unwrap_or_default(),
        "applies_deploy": deploy, "give_up_days": give_up,
        "auto_reboot": auto_reboot, "applies_updates": updates, "groups": groups,
    });
    Ok((name, old, revision))
}

/// 寫入群組；已屬於其他維護時段時回錯誤（寫出是哪個）
async fn set_groups(conn: &mut PgConnection, id: i64, groups: &[i64]) -> anyhow::Result<()> {
    // 依 id 順序鎖住群組列：同時把同一群組加入別的時段時，後到的會看到已屬於誰；
    // 固定順序避免死結（groups 已排序）
    let found = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM device_groups WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(groups)
    .fetch_all(&mut *conn)
    .await?;
    check!(found.len() == groups.len(), Invalid, "群組不存在");
    let taken: Option<(String, String)> = sqlx::query_as(
        "SELECT g.name, w.name FROM maintenance_window_groups x \
         JOIN device_groups g ON g.id = x.group_id \
         JOIN maintenance_windows w ON w.id = x.window_id \
         WHERE x.group_id = ANY($1) AND x.window_id <> $2 ORDER BY g.name LIMIT 1",
    )
    .bind(groups)
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((group, window)) = taken {
        return Err(CmdError::Invalid(format!("群組「{group}」已屬於維護時段「{window}」")).into());
    }
    sqlx::query("DELETE FROM maintenance_window_groups WHERE window_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO maintenance_window_groups (group_id, window_id) \
         SELECT g, $2 FROM UNNEST($1::bigint[]) g",
    )
    .bind(groups)
    .bind(id)
    .execute(conn)
    .await?;
    Ok(())
}

fn name_taken(e: sqlx::Error) -> anyhow::Error {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            CmdError::Invalid("名稱已存在".into()).into()
        }
        _ => e.into(),
    }
}

fn audit_detail(id: i64, i: &WindowInput, rules: &[Rule], groups: &[i64]) -> serde_json::Value {
    json!({
        "id": id, "rules": rules, "applies_deploy": i.applies_deploy,
        "give_up_days": i.give_up_days, "auto_reboot": i.auto_reboot,
        "applies_updates": i.applies_updates, "groups": groups,
    })
}

pub async fn create(pool: &PgPool, i: &WindowInput, actor: &str) -> anyhow::Result<i64> {
    let (name, rules, groups) = validate(i)?;
    let mut tx = pool.begin().await?;
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO maintenance_windows (name, rules, applies_deploy, give_up_days, created_by, \
           auto_reboot, applies_updates) VALUES ($1, $2::jsonb, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(&name)
    .bind(serde_json::to_string(&rules)?)
    .bind(i.applies_deploy)
    .bind(i.give_up_days)
    .bind(actor)
    .bind(i.auto_reboot)
    .bind(i.applies_updates)
    .fetch_one(&mut *tx)
    .await
    .map_err(name_taken)?;
    set_groups(&mut tx, id, &groups).await?;
    bump(&mut tx).await?;
    audit::record(
        &mut tx,
        actor,
        "maintenance_create",
        Some(&name),
        audit_detail(id, i, &rules, &groups),
    )
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// `expected_revision`：表單開啟時的 revision；之後有人改過就回 409
pub async fn update(
    pool: &PgPool,
    id: i64,
    i: &WindowInput,
    expected_revision: Option<i32>,
    actor: &str,
) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let (_, old, revision) = lock(&mut tx, id).await?;
    check!(
        expected_revision.is_none_or(|r| r == revision),
        Conflict,
        "維護時段已被其他人修改，請重新整理後再編輯"
    );
    let (name, rules, groups) = validate(i)?;
    sqlx::query(
        "UPDATE maintenance_windows SET name = $2, rules = $3::jsonb, applies_deploy = $4, \
           give_up_days = $5, auto_reboot = $6, applies_updates = $7, \
           revision = revision + 1, updated_at = now() WHERE id = $1",
    )
    .bind(id)
    .bind(&name)
    .bind(serde_json::to_string(&rules)?)
    .bind(i.applies_deploy)
    .bind(i.give_up_days)
    .bind(i.auto_reboot)
    .bind(i.applies_updates)
    .execute(&mut *tx)
    .await
    .map_err(name_taken)?;
    set_groups(&mut tx, id, &groups).await?;
    bump(&mut tx).await?;
    let mut detail = audit_detail(id, i, &rules, &groups);
    detail["old"] = old;
    audit::record(&mut tx, actor, "maintenance_update", Some(&name), detail).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn delete(pool: &PgPool, id: i64, actor: &str) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let (name, old, _) = lock(&mut tx, id).await?;
    sqlx::query("DELETE FROM maintenance_windows WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    bump(&mut tx).await?;
    audit::record(
        &mut tx,
        actor,
        "maintenance_delete",
        Some(&name),
        json!({"id": id, "old": old}),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
