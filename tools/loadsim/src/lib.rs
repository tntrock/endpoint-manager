//! 模擬大量 Agent：註冊、心跳、上傳完整軟體清單。每次請求都新建連線，並重用這台的 TLS 工作階段（與真實 Agent 相同）。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use endpoint_agent::client::{Connection, REQUEST_TIMEOUT, ServerClient};
use endpoint_agent::tls::TlsSessions;
use protocol::{
    Arch, CheckinRequest, EnrollRequest, InventoryPayload, InventoryUpload, Probe, RegKind,
    RegState, RegistryQuery, RegistryValue, SCHEMA_VERSION, Section, SecurityInfo, SoftwareItem,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

#[derive(Clone)]
pub struct Target {
    pub server: String,
    pub root_pem: String,
    /// 報到回報的本機 IP（分點快取依 IP 對應據點）
    pub ip: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Device {
    pub device_id: Uuid,
    pub identity_pem: String,
    #[serde(skip)]
    pub tls: Arc<TlsSessions>,
}

#[derive(Debug)]
pub struct Report {
    pub ok: usize,
    pub errors: usize,
    pub p50: Duration,
    pub p99: Duration,
    pub max: Duration,
    pub elapsed: Duration,
}

impl Report {
    fn new(mut ok_lat: Vec<Duration>, errors: usize, elapsed: Duration) -> Report {
        ok_lat.sort();
        Report {
            ok: ok_lat.len(),
            errors,
            p50: percentile(&ok_lat, 50.0),
            p99: percentile(&ok_lat, 99.0),
            max: ok_lat.last().copied().unwrap_or_default(),
            elapsed,
        }
    }
}

/// nearest-rank 百分位數；輸入須已排序。
pub fn percentile(sorted: &[Duration], p: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

/// 每台電腦的軟體清單：名稱在各台之間共用（讓跨電腦搜尋有意義），版本依電腦略有不同。
pub fn software(device: usize, items: usize) -> Vec<SoftwareItem> {
    (0..items)
        .map(|k| SoftwareItem {
            name: format!("Loadsim Product {k:04}"),
            version: Some(format!("{}.{}.{}", k % 7, device % 3, k % 11)),
            publisher: Some(format!("Loadsim Vendor {:02}", k % 20)),
            install_date: Some("20260101".into()),
            arch: Arch::X64,
        })
        .collect()
}

fn client(t: &Target, d: Option<&Device>) -> anyhow::Result<ServerClient> {
    connection(t, d).client()
}

fn connection(t: &Target, d: Option<&Device>) -> Connection {
    Connection {
        url: t.server.clone(),
        root_pem: t.root_pem.clone(),
        identity_pem: d.map(|d| d.identity_pem.clone()),
        link: None,
        tls: d.map(|d| d.tls.clone()).unwrap_or_default(),
        timeout: REQUEST_TIMEOUT,
    }
}

fn checkin_req(ip: &str, section_hashes: BTreeMap<Section, String>) -> CheckinRequest {
    CheckinRequest {
        link: None,
        utc_offset_minutes: Some(480),
        os_family: None,
        signing_keys: vec![],
        journal_id: None,
        events: vec![],
        schema_version: SCHEMA_VERSION,
        // 模擬支援組態區段的 Agent（組態規則要求 0.3.0 以上）
        agent_version: "0.3.0".into(),
        boot_time: time::OffsetDateTime::now_utc() - time::Duration::hours(1),
        logged_on_user: Some(r"LOADSIM\user".into()),
        ip_addresses: vec![ip.to_string()],
        section_hashes,
        section_errors: BTreeMap::new(),
    }
}

async fn enroll_one(t: &Target, token: &str, n: usize) -> anyhow::Result<Device> {
    let key = rcgen::KeyPair::generate()?;
    let csr_pem = rcgen::CertificateParams::default()
        .serialize_request(&key)?
        .pem()?;
    let resp = client(t, None)?
        .enroll(&EnrollRequest {
            os_family: None,
            schema_version: SCHEMA_VERSION,
            enroll_token: token.into(),
            csr_pem,
            hostname: format!("LOADSIM-{n:05}"),
            smbios_uuid: Some(Uuid::new_v4().to_string()),
            bios_serial: Some(format!("LS{}", Uuid::new_v4().simple())),
            mac_addresses: vec![],
        })
        .await
        .map_err(|e| anyhow::anyhow!("enroll {n}: {e}"))?;
    Ok(Device {
        device_id: resp.device_id,
        identity_pem: format!("{}{}", resp.certificate_chain_pem, key.serialize_pem()),
        tls: Default::default(),
    })
}

pub async fn enroll(
    t: &Target,
    token: &str,
    count: usize,
    concurrency: usize,
) -> anyhow::Result<Vec<Device>> {
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut set = JoinSet::new();
    for n in 0..count {
        let permit = sem.clone().acquire_owned().await?;
        let (t, token) = (t.clone(), token.to_string());
        set.spawn(async move {
            let _permit = permit;
            enroll_one(&t, &token, n).await
        });
    }
    let mut out = Vec::with_capacity(count);
    while let Some(r) = set.join_next().await {
        out.push(r??);
    }
    Ok(out)
}

/// 以固定速率（每秒 rate 次）輪流讓各台報到，量測延遲（不含本機建立 client 的時間）。
pub async fn heartbeat(t: &Target, devices: &[Device], rate: u32, duration: Duration) -> Report {
    let mut tick = tokio::time::interval(Duration::from_secs_f64(1.0 / rate.max(1) as f64));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let start = Instant::now();
    let mut set = JoinSet::new();
    let mut i = 0;
    while start.elapsed() < duration && !devices.is_empty() {
        tick.tick().await;
        let (t, d) = (t.clone(), devices[i % devices.len()].clone());
        i += 1;
        set.spawn(async move {
            let c = client(&t, Some(&d)).ok()?;
            let s = Instant::now();
            c.checkin(&checkin_req(&t.ip, BTreeMap::new())).await.ok()?;
            Some(s.elapsed())
        });
    }
    collect(set, start).await
}

/// 每台上傳完整軟體清單，再報到一次確認伺服器不再要求 software（＝已存入）。
pub async fn upload(
    t: &Target,
    devices: &[Device],
    items: usize,
    concurrency: usize,
) -> (Report, usize) {
    let sem = Arc::new(Semaphore::new(concurrency));
    let unverified = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let mut set = JoinSet::new();
    for (n, d) in devices.iter().enumerate() {
        let permit = sem.clone().acquire_owned().await.expect("semaphore open");
        let (t, d, unverified) = (t.clone(), d.clone(), unverified.clone());
        set.spawn(async move {
            let _permit = permit;
            let payload = InventoryPayload::Software(software(n, items));
            let hash = payload.canonical_hash();
            let c = client(&t, Some(&d)).ok()?;
            let s = Instant::now();
            c.upload(&InventoryUpload {
                schema_version: SCHEMA_VERSION,
                payload,
            })
            .await
            .ok()?;
            let resp = c
                .checkin(&checkin_req(
                    &t.ip,
                    BTreeMap::from([(Section::Software, hash)]),
                ))
                .await
                .ok()?;
            if resp.request_sections.contains(&Section::Software) {
                unverified.fetch_add(1, Ordering::Relaxed);
            }
            Some(s.elapsed())
        });
    }
    let report = collect(set, start).await;
    (report, unverified.load(Ordering::Relaxed))
}

/// 固定的安全設定：偶數台公用防火牆關閉
pub fn security(device: usize) -> SecurityInfo {
    SecurityInfo {
        firewall: Probe::Ok(protocol::FirewallInfo {
            domain: true,
            private: true,
            public: device % 2 == 1,
        }),
        bitlocker: Probe::Ok(vec![protocol::VolumeInfo {
            drive: "C:".into(),
            is_system: true,
            protected: true,
        }]),
        defender: Probe::Ok(protocol::DefenderInfo {
            active: true,
            realtime: true,
            tamper: true,
            signature_updated: Some(time::OffsetDateTime::now_utc()),
        }),
        password: Probe::Ok(protocol::PasswordPolicy {
            min_length: 8,
            max_age_days: 90,
            lockout_threshold: 10,
        }),
        admins: Probe::Ok(vec![protocol::AccountInfo {
            name: format!(r"LOADSIM-{device:05}\Administrator"),
            sid: "S-1-5-21-1-2-3-500".into(),
        }]),
    }
}

/// 對伺服器下發的每個查詢回一個 DWORD，值為裝置編號 % 2
pub fn registry(device: usize, queries: &[RegistryQuery]) -> Vec<RegistryValue> {
    queries
        .iter()
        .map(|q| RegistryValue {
            path: q.path.clone(),
            name: q.name.clone(),
            state: RegState::Present,
            kind: RegKind::Dword,
            data: (device % 2).to_string(),
        })
        .collect()
}

/// 每台：報到取得查詢清單 → 上傳 security 與 registry → 以新雜湊再報到，確認伺服器不再要求。
pub async fn config(t: &Target, devices: &[Device], concurrency: usize) -> (Report, usize) {
    let sem = Arc::new(Semaphore::new(concurrency));
    let unverified = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let mut set = JoinSet::new();
    for (n, d) in devices.iter().enumerate() {
        let permit = sem.clone().acquire_owned().await.expect("semaphore open");
        let (t, d, unverified) = (t.clone(), d.clone(), unverified.clone());
        set.spawn(async move {
            let _permit = permit;
            let c = client(&t, Some(&d)).ok()?;
            let s = Instant::now();
            let first = c.checkin(&checkin_req(&t.ip, BTreeMap::new())).await.ok()?;
            let mut hashes = BTreeMap::new();
            for payload in [
                InventoryPayload::Security(security(n)),
                InventoryPayload::Registry(registry(n, &first.registry_queries)),
            ] {
                hashes.insert(payload.section(), payload.canonical_hash());
                c.upload(&InventoryUpload {
                    schema_version: SCHEMA_VERSION,
                    payload,
                })
                .await
                .ok()?;
            }
            let resp = c.checkin(&checkin_req(&t.ip, hashes)).await.ok()?;
            if resp.request_sections.contains(&Section::Security)
                || resp.request_sections.contains(&Section::Registry)
            {
                unverified.fetch_add(1, Ordering::Relaxed);
            }
            Some(s.elapsed())
        });
    }
    let report = collect(set, start).await;
    (report, unverified.load(Ordering::Relaxed))
}

/// 負載測試用的套件內容（決定性，任何人重跑都得到同一個雜湊）
pub fn package_bytes(size: usize) -> Vec<u8> {
    (0..size).map(|i| (i % 251) as u8).collect()
}

/// 每台：報到取得指派 → 下載並驗證第一個套件（503 依 Retry-After 重試）→ 回報每個指派
/// （第一個 succeeded，其餘 compliant）。回傳報告、503 重試次數、沒有指派的台數。
pub async fn deploy(t: &Target, devices: &[Device], concurrency: usize) -> (Report, usize, usize) {
    use endpoint_agent::client::DownloadError;
    use protocol::deploy::{DeployResult, DeployStatus};
    let sem = Arc::new(Semaphore::new(concurrency));
    let retries = Arc::new(AtomicUsize::new(0));
    let unassigned = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let mut set = JoinSet::new();
    for d in devices {
        let permit = sem.clone().acquire_owned().await.expect("semaphore open");
        let (t, d, retries, unassigned) =
            (t.clone(), d.clone(), retries.clone(), unassigned.clone());
        set.spawn(async move {
            let _permit = permit;
            let c = client(&t, Some(&d)).ok()?;
            let s = Instant::now();
            let resp = c.checkin(&checkin_req(&t.ip, BTreeMap::new())).await.ok()?;
            let Some(first) = resp.deployments.first() else {
                unassigned.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            let mut tries = 0;
            loop {
                match c.verify_package(&first.package).await {
                    Ok(()) => break,
                    Err(e @ (DownloadError::Retry(_) | DownloadError::Unreachable))
                        if tries < 100 =>
                    {
                        let after = match e {
                            DownloadError::Retry(a) => a,
                            _ => None,
                        };
                        tries += 1;
                        retries.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(after.unwrap_or(Duration::from_secs(10))).await;
                    }
                    Err(e) => {
                        eprintln!("download {}: {e}", d.device_id);
                        return None;
                    }
                }
            }
            for (i, a) in resp.deployments.iter().enumerate() {
                let status = if i == 0 {
                    DeployStatus::Succeeded
                } else {
                    DeployStatus::Compliant
                };
                c.report(
                    a.deployment_id,
                    &DeployResult {
                        revision: a.revision,
                        status,
                        exit_code: Some(0),
                        message: String::new(),
                        attempts: 1,
                        source: None,
                    },
                )
                .await
                .ok()?;
            }
            Some(s.elapsed())
        });
    }
    let report = collect(set, start).await;
    (
        report,
        retries.load(Ordering::Relaxed),
        unassigned.load(Ordering::Relaxed),
    )
}

/// commands 情境的判定：錯誤、逾時，或成功台數不等於預期（`--expect`）時回傳失敗原因
pub fn commands_verdict(
    r: &Report,
    without: usize,
    expect: Option<usize>,
    max: Duration,
) -> Option<String> {
    let succeeded = r.ok.saturating_sub(without);
    if r.errors > 0 || r.elapsed > max || expect.is_some_and(|n| n != succeeded) {
        return Some(format!(
            "errors {} / succeeded {succeeded} (expected {}) / elapsed {:?}",
            r.errors,
            expect
                .map(|n| n.to_string())
                .unwrap_or_else(|| "any".into()),
            r.elapsed
        ));
    }
    None
}

/// 每台：報到取得更新原則 → 回報一次 applied 狀態。回傳報告與沒有原則的台數。
pub async fn updates(t: &Target, devices: &[Device], concurrency: usize) -> (Report, usize) {
    use protocol::update::{ApplyState, UpdateStatus};
    let sem = Arc::new(Semaphore::new(concurrency));
    let unmanaged = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let mut set = JoinSet::new();
    for d in devices {
        let permit = sem.clone().acquire_owned().await.expect("semaphore open");
        let (t, d, unmanaged) = (t.clone(), d.clone(), unmanaged.clone());
        set.spawn(async move {
            let _permit = permit;
            let c = client(&t, Some(&d)).ok()?;
            let s = Instant::now();
            let resp = c.checkin(&checkin_req(&t.ip, BTreeMap::new())).await.ok()?;
            let Some(p) = resp.update_policy else {
                unmanaged.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            c.update_status(&UpdateStatus {
                policy_id: Some(p.id),
                revision: Some(p.revision),
                state: ApplyState::Applied,
                detail: String::new(),
                reboot_pending: false,
                reboot_pending_since: None,
                last_patch_date: Some(time::OffsetDateTime::now_utc().date()),
                schedule: None,
            })
            .await
            .map_err(|e| eprintln!("update-status {}: {e}", d.device_id))
            .ok()?;
            Some(s.elapsed())
        });
    }
    let report = collect(set, start).await;
    (report, unmanaged.load(Ordering::Relaxed))
}

/// 每台：報到取得遠端指令 → 每一筆回報成功（輸出 "ok"）。回傳報告（含沒有指令的台數）與沒有收到指令的台數。
pub async fn commands(t: &Target, devices: &[Device], concurrency: usize) -> (Report, usize) {
    use protocol::command::{CommandResult, CommandStatus};
    let sem = Arc::new(Semaphore::new(concurrency));
    let without = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let mut set = JoinSet::new();
    for d in devices {
        let permit = sem.clone().acquire_owned().await.expect("semaphore open");
        let (t, d, without) = (t.clone(), d.clone(), without.clone());
        set.spawn(async move {
            let _permit = permit;
            let c = client(&t, Some(&d)).ok()?;
            let s = Instant::now();
            let resp = c.checkin(&checkin_req(&t.ip, BTreeMap::new())).await.ok()?;
            // 不在目標群組的裝置：報到成功、沒有指令，不算錯誤
            if resp.commands.is_empty() {
                without.fetch_add(1, Ordering::Relaxed);
                return Some(s.elapsed());
            }
            for cmd in &resp.commands {
                c.command_result(
                    cmd.id,
                    &CommandResult {
                        status: CommandStatus::Succeeded,
                        exit_code: Some(0),
                        output: "ok".into(),
                    },
                )
                .await
                .map_err(|e| eprintln!("command-result {}: {e}", d.device_id))
                .ok()?;
            }
            Some(s.elapsed())
        });
    }
    let report = collect(set, start).await;
    (report, without.load(Ordering::Relaxed))
}

async fn collect(mut set: JoinSet<Option<Duration>>, start: Instant) -> Report {
    let (mut lat, mut errors) = (Vec::new(), 0);
    while let Some(r) = set.join_next().await {
        match r {
            Ok(Some(d)) => lat.push(d),
            _ => errors += 1,
        }
    }
    Report::new(lat, errors, start.elapsed())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(ok: usize, errors: usize) -> Report {
        Report::new(
            vec![Duration::from_millis(1); ok],
            errors,
            Duration::from_secs(1),
        )
    }

    #[test]
    fn commands_expectation() {
        let max = Duration::from_secs(10);
        // 5,000 台有指令、25,000 台沒有
        assert!(commands_verdict(&report(30_000, 0), 25_000, Some(5_000), max).is_none());
        assert!(commands_verdict(&report(30_000, 0), 25_001, Some(5_000), max).is_some());
        assert!(commands_verdict(&report(30_000, 1), 25_000, None, max).is_some());
        assert!(commands_verdict(&report(30_000, 0), 25_000, None, max).is_none());
    }

    #[test]
    fn percentile_nearest_rank() {
        let v: Vec<Duration> = (1..=100).map(Duration::from_millis).collect();
        assert_eq!(percentile(&v, 50.0), Duration::from_millis(50));
        assert_eq!(percentile(&v, 99.0), Duration::from_millis(99));
        assert_eq!(percentile(&v, 100.0), Duration::from_millis(100));
        assert_eq!(percentile(&[], 99.0), Duration::ZERO);
    }

    #[test]
    fn software_is_deterministic_and_valid() {
        let a = software(7, 150);
        assert_eq!(a.len(), 150);
        assert_eq!(a, software(7, 150));
        protocol::InventoryPayload::Software(a).validate().unwrap();
    }

    #[test]
    fn config_payloads_are_valid() {
        let q: Vec<RegistryQuery> = (0..1000)
            .map(|i| RegistryQuery {
                path: format!(r"HKLM\SOFTWARE\Loadsim\K{}", i / 100),
                name: format!("V{i}"),
            })
            .collect();
        let r = registry(3, &q);
        assert_eq!((r.len(), r[0].data.as_str()), (1000, "1"));
        protocol::InventoryPayload::Registry(r).validate().unwrap();
        protocol::InventoryPayload::Security(security(2))
            .validate()
            .unwrap();
    }
}

/// 透過分點快取下載的結果
#[derive(Debug)]
pub struct CacheReport {
    pub report: Report,
    /// 快取忙碌（503）後依 Retry-After 重試的次數
    pub busy: usize,
    /// 快取連不上的台數
    pub unreachable: usize,
    /// 改向中央下載的台數
    pub fallback: usize,
    /// 報到沒有拿到 package_source 的台數
    pub no_source: usize,
}

/// 依 Retry-After 重試（最多 100 次）的下載驗證；連不上時回 Unreachable
async fn verify_with_retry(
    c: &ServerClient,
    spec: &protocol::deploy::PackageSpec,
    busy: &AtomicUsize,
) -> Result<(), endpoint_agent::client::DownloadError> {
    use endpoint_agent::client::DownloadError;
    let mut tries = 0;
    loop {
        match c.verify_package(spec).await {
            Err(DownloadError::Retry(after)) if tries < 100 => {
                tries += 1;
                busy.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(after.unwrap_or(Duration::from_secs(10))).await;
            }
            r => return r,
        }
    }
}

/// 每台：報到取得指派與 package_source → 向快取下載並驗證第一個套件
/// （快取連不上且據點允許時改向中央）→ 回報第一個指派，帶上實際來源。
pub async fn cache_deploy(t: &Target, devices: &[Device], concurrency: usize) -> CacheReport {
    use endpoint_agent::client::DownloadError;
    use protocol::branch::DownloadSource;
    use protocol::deploy::{DeployResult, DeployStatus};
    let sem = Arc::new(Semaphore::new(concurrency));
    let busy = Arc::new(AtomicUsize::new(0));
    let unreachable = Arc::new(AtomicUsize::new(0));
    let fallback = Arc::new(AtomicUsize::new(0));
    let no_source = Arc::new(AtomicUsize::new(0));
    let start = Instant::now();
    let mut set = JoinSet::new();
    for d in devices {
        let permit = sem.clone().acquire_owned().await.expect("semaphore open");
        let (t, d) = (t.clone(), d.clone());
        let (busy, unreachable, fallback, no_source) = (
            busy.clone(),
            unreachable.clone(),
            fallback.clone(),
            no_source.clone(),
        );
        set.spawn(async move {
            let _permit = permit;
            let c = client(&t, Some(&d)).ok()?;
            let s = Instant::now();
            let resp = c.checkin(&checkin_req(&t.ip, BTreeMap::new())).await.ok()?;
            let first = resp.deployments.first()?;
            let Some(src) = resp.package_source.clone() else {
                no_source.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            let cache = connection(&t, Some(&d)).to_cache(&src.url).client().ok()?;
            let source = match verify_with_retry(&cache, &first.package, &busy).await {
                Ok(()) => DownloadSource::Cache,
                Err(DownloadError::Unreachable) => {
                    unreachable.fetch_add(1, Ordering::Relaxed);
                    if !src.fallback_to_central {
                        return None;
                    }
                    if let Err(e) = verify_with_retry(&c, &first.package, &busy).await {
                        eprintln!("central download {}: {e}", d.device_id);
                        return None;
                    }
                    fallback.fetch_add(1, Ordering::Relaxed);
                    DownloadSource::Central
                }
                Err(e) => {
                    eprintln!("cache download {}: {e}", d.device_id);
                    return None;
                }
            };
            c.report(
                first.deployment_id,
                &DeployResult {
                    revision: first.revision,
                    status: DeployStatus::Succeeded,
                    exit_code: Some(0),
                    message: String::new(),
                    attempts: 1,
                    source: Some(source),
                },
            )
            .await
            .ok()?;
            Some(s.elapsed())
        });
    }
    let report = collect(set, start).await;
    CacheReport {
        report,
        busy: busy.load(Ordering::Relaxed),
        unreachable: unreachable.load(Ordering::Relaxed),
        fallback: fallback.load(Ordering::Relaxed),
        no_source: no_source.load(Ordering::Relaxed),
    }
}
