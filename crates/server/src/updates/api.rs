//! Agent 端：回報 Windows Update 原則的套用狀態。

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use protocol::update::UpdateStatus;

use crate::AppState;
use crate::error::AppError;
use crate::identity::AuthedDevice;

pub async fn status(
    State(st): State<AppState>,
    device: AuthedDevice,
    Json(s): Json<UpdateStatus>,
) -> Result<StatusCode, AppError> {
    s.validate(time::OffsetDateTime::now_utc())
        .map_err(|e| AppError::BadRequest(e.into()))?;
    let clean = |d: &str| -> String { d.chars().filter(|c| !c.is_control()).collect() };
    let detail = clean(&s.detail);
    sqlx::query(
        "INSERT INTO update_policy_status (device_id, policy_id, revision, state, detail, \
           reboot_pending, reboot_pending_since, last_patch_date, schedule_state, schedule_detail) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (device_id) DO UPDATE SET policy_id = EXCLUDED.policy_id, \
           revision = EXCLUDED.revision, state = EXCLUDED.state, detail = EXCLUDED.detail, \
           reboot_pending = EXCLUDED.reboot_pending, \
           reboot_pending_since = EXCLUDED.reboot_pending_since, \
           last_patch_date = EXCLUDED.last_patch_date, \
           schedule_state = EXCLUDED.schedule_state, \
           schedule_detail = EXCLUDED.schedule_detail, updated_at = now()",
    )
    .bind(device.device_id)
    .bind(s.policy_id)
    .bind(s.revision)
    .bind(s.state.as_str())
    .bind(&detail)
    .bind(s.reboot_pending)
    .bind(s.reboot_pending_since)
    .bind(s.last_patch_date)
    .bind(s.schedule.as_ref().map(|p| p.state.as_str()))
    .bind(
        s.schedule
            .as_ref()
            .map_or(String::new(), |p| clean(&p.detail)),
    )
    .execute(&st.pool)
    .await?;
    // 三種 Windows Update 規則依這份狀態判定：立即重新評估（失敗不影響回報本身）
    if let Err(e) = crate::compliance::refresh_after_upload(&st, device.device_id).await {
        tracing::error!(error = %e, device_id = %device.device_id, "compliance refresh failed");
    }
    Ok(StatusCode::NO_CONTENT)
}
