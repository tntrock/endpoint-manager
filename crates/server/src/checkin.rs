//! /v1/checkin：記錄心跳，告訴 Agent 要上傳哪些區段。

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use protocol::{
    CheckinRequest, CheckinResponse, OsFamily, SCHEMA_VERSION, Section, validate_strings,
};
use time::Duration;

const MAX_SIGNING_KEYS: usize = 16;

use crate::AppState;
use crate::db::load_settings;
use crate::error::AppError;
use crate::heartbeat::HotFields;
use crate::identity::AuthedDevice;
use crate::traffic::ConnTraffic;

pub const RENEW_BEFORE_DAYS: i64 = 30;

pub fn sections_to_request(
    stored: &HashMap<Section, String>,
    reported: &BTreeMap<Section, String>,
) -> Vec<Section> {
    reported
        .iter()
        .filter(|(s, h)| stored.get(s) != Some(*h))
        .map(|(s, _)| *s)
        .collect()
}

pub async fn checkin(
    State(st): State<AppState>,
    device: AuthedDevice,
    conn: Option<Extension<Arc<ConnTraffic>>>,
    Json(req): Json<CheckinRequest>,
) -> Result<Json<CheckinResponse>, AppError> {
    if req.schema_version > SCHEMA_VERSION {
        return Err(AppError::BadRequest("unsupported schema_version".into()));
    }
    validate_strings(&req)?;
    if req.events.len() > protocol::MAX_EVENTS_PER_CHECKIN {
        return Err(AppError::BadRequest("too many events".into()));
    }
    let now = time::OffsetDateTime::now_utc();
    let earliest = time::macros::datetime!(2000-01-01 00:00 UTC);
    // 端點時鐘可能不準：夾限而不拒絕，避免該電腦永遠報到失敗
    let boot_time = req.boot_time.clamp(earliest, now);

    let branch = st.branch.get_throttled(&st.pool).await?;
    let site = branch.site_of(&req.ip_addresses);
    let mut settings = load_settings(&st.pool).await?;
    if let Some(s) = site {
        settings = s.overrides.apply(settings);
    }

    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT section, hash FROM inventory_sections WHERE device_id = $1")
            .bind(device.device_id)
            .fetch_all(&st.pool)
            .await?;
    let stored: HashMap<Section, String> = rows
        .into_iter()
        .filter_map(|(s, h)| Section::parse(&s).map(|s| (s, h)))
        .collect();

    let rules = st.rules.get_throttled(&st.pool).await?;
    // 只有使用中的裝置會收到派送、更新原則與遠端指令
    let (group_id, status, stored_os, stored_keys): (Option<i64>, String, String, Vec<String>) =
        sqlx::query_as(
            "SELECT group_id, status, os_family, signing_keys FROM devices WHERE id = $1",
        )
        .bind(device.device_id)
        .fetch_one(&st.pool)
        .await?;
    // 維護時段：依裝置的當地時間；舊版 Agent 沒回報時區差，用伺服器的時區
    let windows = st.maintenance.get_throttled(&st.pool).await?;
    let window = windows.window_for(group_id);
    let utc_offset = crate::maintenance::valid_offset(req.utc_offset_minutes);
    let local = crate::maintenance::local_time(now, utc_offset, st.display_offset);
    let in_window = window.is_some_and(|w| w.is_open(local));
    st.heartbeat.record(
        device.device_id,
        HotFields {
            seen_at: now,
            ip: req.ip_addresses.first().cloned(),
            ips: crate::heartbeat::valid_ips(&req.ip_addresses),
            logged_on_user: req.logged_on_user.clone(),
            boot_time,
            agent_version: req.agent_version.clone(),
            section_errors: serde_json::to_value(&req.section_errors).expect("serializable"),
            // 上限 7 天，不會溢位
            checkin_secs: settings.checkin_interval_secs as i32,
            utc_offset,
            in_window,
        },
    );
    // Agent 回報的信任公鑰：只保留格式正確的，最多 16 把；有變才寫入。
    // 伺服器只拿來顯示與預先檢查簽章，Agent 的判斷不受影響
    let mut keys: Vec<String> = req
        .signing_keys
        .iter()
        .filter_map(|k| protocol::signing::parse_public_keys([k.as_str()]).ok())
        .flatten()
        .take(MAX_SIGNING_KEYS)
        .collect();
    keys.sort();
    keys.dedup();
    if keys != stored_keys {
        sqlx::query("UPDATE devices SET signing_keys = $2 WHERE id = $1")
            .bind(device.device_id)
            .bind(&keys)
            .execute(&st.pool)
            .await?;
    }
    // Agent 回報的作業系統類型與記錄不同才寫入；沒帶（舊版 Agent）就維持原值
    let mut is_linux = stored_os == OsFamily::Linux.as_str();
    if let Some(os) = req.os_family
        && os.as_str() != stored_os
    {
        sqlx::query("UPDATE devices SET os_family = $2 WHERE id = $1")
            .bind(device.device_id)
            .bind(os.as_str())
            .execute(&st.pool)
            .await?;
        is_linux = os == OsFamily::Linux;
        // 類型變了，合規結果要立即重算（Linux 會清空違規）
        let mut conn = st.pool.acquire().await?;
        crate::compliance::store::refresh_device_fresh(&mut conn, device.device_id).await?;
    }
    // 事件：存下並重播（也可能已經從立即上傳收到，重送的不重複計算）
    let events_ack = match req.journal_id {
        Some(journal_id) => {
            crate::events::store(&st, device.device_id, journal_id, &req.events, now).await?
        }
        None => None,
    };

    let deploy = st.deploy.get_throttled(&st.pool).await?;
    let updates = st.updates.get_throttled(&st.pool).await?;
    if let Some(Extension(c)) = conn {
        c.checked_in(
            site.map(|s| s.site_id),
            !req.ip_addresses.is_empty(),
            req.link.as_ref(),
        );
    }
    let commands = if status == "active" {
        crate::commands::api::pending_for(&st.pool, device.device_id, in_window).await?
    } else {
        vec![]
    };
    // 派送、更新原則、登錄檔查詢、套件來源都只適用 Windows；Linux 一律回傳「空」與其 hash
    let (deployments, update_policy, package_source) = if status == "active" && !is_linux {
        let mut assignments = deploy.assignments_for(group_id);
        // 舊版 Agent 不認得維護時段，收到就會安裝：時段外不下發，緊急派送例外
        if utc_offset.is_none() && !in_window && window.is_some_and(|w| w.spec.deploy) {
            assignments.retain(|a| a.ignore_maintenance);
        }
        (
            assignments,
            updates.policy_for(group_id),
            site.and_then(|s| s.source.clone()),
        )
    } else {
        (vec![], None, None)
    };
    let (registry_queries, registry_queries_hash) = if is_linux {
        (vec![], protocol::regpath::queries_hash(&[]))
    } else {
        (rules.registry_queries.clone(), rules.registry_hash.clone())
    };
    Ok(Json(CheckinResponse {
        next_checkin_seconds: settings.checkin_interval_secs,
        request_sections: sections_to_request(&stored, &req.section_hashes),
        collection_intervals: settings.intervals,
        renew_certificate: device.cert_not_after - time::OffsetDateTime::now_utc()
            < Duration::days(RENEW_BEFORE_DAYS),
        registry_queries,
        registry_queries_hash: Some(registry_queries_hash),
        deployments_hash: Some(protocol::deploy::assignments_hash(&deployments)),
        deployments,
        update_policy_hash: Some(protocol::update::update_policy_hash(update_policy.as_ref())),
        update_policy,
        commands,
        package_source,
        supported_sections: Section::ALL
            .iter()
            .map(|s| s.as_str().to_string())
            .collect(),
        supports_events: true,
        supports_event_push: true,
        request_timeout_secs: site.and_then(|s| s.overrides.request_timeout),
        events_ack,
        maintenance: window
            .filter(|_| status == "active" && utc_offset.is_some())
            .map(|w| w.spec.clone()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_unknown_and_changed_sections_only() {
        let stored = HashMap::from([
            (Section::Software, "a".to_string()),
            (Section::Basic, "b".to_string()),
        ]);
        let reported = BTreeMap::from([
            (Section::Software, "a".to_string()),    // 相同 → 不要求
            (Section::Basic, "CHANGED".to_string()), // 變更 → 要求
            (Section::Patches, "x".to_string()),     // 伺服器沒有 → 要求
        ]);
        assert_eq!(
            sections_to_request(&stored, &reported),
            vec![Section::Basic, Section::Patches]
        );
    }
}
