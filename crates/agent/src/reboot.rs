//! 維護時段內自動重新開機（維護時段規格 §4）。
//!
//! 每 [`CHECK_EVERY`] 檢查一次。條件連續兩次都成立才重開：時段剛開始時派送也同時醒來，
//! 先讓它把要裝的裝完，一次重開就好。同一個時段最多重開一次，重開前先寫入狀態檔。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use protocol::AgentEvent;
use protocol::maintenance::{Maintenance, current};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::watch;

use crate::collector::Collector;
use crate::commands::worker::CommandHost;
use crate::deploy::worker::LocalClock;
use crate::journal::Journal;
use crate::updates::host::WuHost;

pub const STATE_FILE: &str = "reboot.json";
pub const CHECK_EVERY: Duration = Duration::from_secs(5 * 60);
/// 時段剩餘時間至少這麼多才重開
pub const MIN_REMAINING: time::Duration = time::Duration::minutes(30);
/// 重開前通知使用者的時間
pub const NOTICE_MINUTES: u32 = 15;
/// 排定重開後這段時間內不開始新的安裝；過了還沒重開（使用者取消）就恢復
const HOLD: Duration = Duration::from_secs(25 * 60);
/// 讀開機時間走 WMI，可能卡住
const BOOT_TIME_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Inner {
    /// 進行中的安裝與腳本數
    busy: usize,
    /// 已排定重新開機的時間
    scheduled: Option<Instant>,
    /// 最後一次安裝要求重新開機的時間；晚於開機時間就是還沒重開
    install_reboot: Option<OffsetDateTime>,
}

/// 派送、遠端腳本與自動重新開機之間的協調：進行中不重開，排定重開後不開始新的安裝
#[derive(Default)]
pub struct Activity(Mutex<Inner>);

/// 存在期間表示有工作進行中
pub struct Busy(Arc<Activity>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.lock().busy -= 1;
    }
}

impl Activity {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// 開始一項工作
    pub fn enter(self: &Arc<Self>) -> Busy {
        self.lock().busy += 1;
        Busy(self.clone())
    }

    /// 開始安裝；已排定重新開機時回 None
    pub fn enter_install(self: &Arc<Self>) -> Option<Busy> {
        let mut i = self.lock();
        if i.scheduled.is_some_and(|t| t.elapsed() < HOLD) {
            return None;
        }
        i.busy += 1;
        drop(i);
        Some(Busy(self.clone()))
    }

    /// 排定重新開機；有工作進行中時回 false
    pub fn schedule(&self) -> bool {
        let mut i = self.lock();
        if i.busy > 0 {
            return false;
        }
        i.scheduled = Some(Instant::now());
        true
    }

    /// 沒有重開成功：恢復安裝
    fn unschedule(&self) {
        self.lock().scheduled = None;
    }

    pub fn set_install_reboot(&self, at: Option<OffsetDateTime>) {
        self.lock().install_reboot = at;
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    /// 上次自動重新開機（排定）的時間
    #[serde(with = "protocol::timefmt::rfc3339_option", default)]
    last_at: Option<OffsetDateTime>,
}

pub struct RebootWorker<C: Collector, W: WuHost, H: CommandHost> {
    dir: PathBuf,
    collector: Arc<C>,
    updates: Arc<W>,
    host: Arc<H>,
    activity: Arc<Activity>,
    journal: Arc<Mutex<Journal>>,
    state: State,
    local_now: LocalClock,
    /// 上一次檢查時條件已成立
    ready: bool,
}

impl<C: Collector, W: WuHost, H: CommandHost> RebootWorker<C, W, H> {
    pub fn new(
        dir: &Path,
        collector: Arc<C>,
        updates: Arc<W>,
        host: Arc<H>,
        activity: Arc<Activity>,
        journal: Arc<Mutex<Journal>>,
    ) -> Self {
        // 讀不到或壞掉時當成沒重開過：最多在同一個時段多重開一次
        let state = std::fs::read(dir.join(STATE_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        RebootWorker {
            dir: dir.to_path_buf(),
            collector,
            updates,
            host,
            activity,
            journal,
            state,
            local_now: Arc::new(crate::localtime::now),
            ready: false,
        }
    }

    /// 測試用：指定當地時間
    pub fn with_local_clock(mut self, c: LocalClock) -> Self {
        self.local_now = c;
        self
    }

    /// 需要重新開機的原因；不需要時為空
    async fn reasons(&self) -> Vec<&'static str> {
        let mut out = vec![];
        let updates = self.updates.clone();
        if tokio::task::spawn_blocking(move || updates.reboot_pending())
            .await
            .unwrap_or(false)
        {
            out.push("updates");
        }
        let install = self.activity.lock().install_reboot;
        if let Some(at) = install {
            let c = self.collector.clone();
            let task = tokio::task::spawn_blocking(move || c.heartbeat());
            // 讀不到開機時間就不能確定還沒重開：不算
            if let Ok(Ok(Ok(hb))) = tokio::time::timeout(BOOT_TIME_TIMEOUT, task).await {
                if at > hb.boot_time {
                    out.push("deploy");
                } else {
                    self.activity.set_install_reboot(None);
                }
            }
        }
        out
    }

    /// 檢查一次；排定重新開機時回 true
    pub async fn pass_at(&mut self, m: Option<&Maintenance>, now: OffsetDateTime) -> bool {
        let was_ready = std::mem::take(&mut self.ready);
        let Some(m) = m.filter(|m| m.auto_reboot) else {
            return false;
        };
        let local = (self.local_now)();
        let Some((start, end)) = current(&m.rules, local) else {
            return false;
        };
        let done = self
            .state
            .last_at
            .is_some_and(|t| local - (now - t) >= start);
        if done || end - local < MIN_REMAINING {
            return false;
        }
        let reasons = self.reasons().await;
        if reasons.is_empty() || self.activity.lock().busy > 0 {
            return false;
        }
        if !was_ready {
            self.ready = true;
            return false;
        }
        if !self.activity.schedule() {
            return false;
        }
        // 先記錄再重開：寫不進去就不重開，否則可能在同一個時段反覆重開
        self.state.last_at = Some(now);
        let saved = crate::state::write_atomic(
            &self.dir.join(STATE_FILE),
            &serde_json::to_vec(&self.state).expect("serializable"),
        );
        if let Err(e) = saved {
            tracing::error!(error = %e, "maintenance reboot: saving state failed; not rebooting");
            self.activity.unschedule();
            return false;
        }
        let args = self.host.shutdown_args(true, NOTICE_MINUTES);
        if let Err(e) = self.host.shutdown(&args).await {
            tracing::error!(error = %e, "maintenance reboot: shutdown failed");
            self.activity.unschedule();
            return false;
        }
        tracing::info!(?reasons, "maintenance reboot scheduled");
        let data = serde_json::json!({ "reasons": reasons, "notice_minutes": NOTICE_MINUTES });
        let r = self
            .journal
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .append(AgentEvent::MAINTENANCE_REBOOT, data, now);
        if let Err(e) = r {
            tracing::warn!(error = %e, "maintenance reboot: cannot record event");
        }
        true
    }
}

/// 背景迴圈。維護時段由報到迴圈更新；沒報到過（None）時不動作
pub async fn run<C: Collector, W: WuHost, H: CommandHost>(
    mut worker: RebootWorker<C, W, H>,
    rx: watch::Receiver<Option<Maintenance>>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(CHECK_EVERY) => {}
            _ = shutdown.changed() => return,
        }
        let m = rx.borrow().clone();
        worker.pass_at(m.as_ref(), OffsetDateTime::now_utc()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::{Heartbeat, Identity};
    use crate::deploy::worker::RunOutput;
    use crate::updates::host::MemoryHost;
    use protocol::maintenance::{Repeat, Rule};
    use protocol::{InventoryPayload, Section};
    use std::sync::atomic::Ordering;
    use time::macros::datetime;

    struct Boot(OffsetDateTime);

    impl Collector for Boot {
        fn identity(&self) -> anyhow::Result<Identity> {
            anyhow::bail!("unused")
        }
        fn heartbeat(&self) -> anyhow::Result<Heartbeat> {
            Ok(Heartbeat {
                boot_time: self.0,
                logged_on_user: None,
                ip_addresses: vec![],
            })
        }
        fn collect(&self, _: Section) -> anyhow::Result<InventoryPayload> {
            anyhow::bail!("unused")
        }
    }

    #[derive(Default)]
    struct Host {
        calls: Mutex<Vec<String>>,
        fail: bool,
    }

    impl CommandHost for Host {
        async fn collect_all(&self) {}
        fn apply_now(&self) {}
        async fn shutdown(&self, args: &str) -> std::io::Result<()> {
            self.calls.lock().unwrap().push(args.into());
            if self.fail {
                return Err(std::io::Error::other("x"));
            }
            Ok(())
        }
        async fn run_script(&self, _: &Path, _: Duration) -> std::io::Result<RunOutput> {
            unreachable!()
        }
    }

    /// 2026-12-22（二）12:00 UTC 開機；當地時間就是 UTC。時段：每週三 02:00–04:00
    struct T {
        dir: tempfile::TempDir,
        updates: Arc<MemoryHost>,
        host: Arc<Host>,
        activity: Arc<Activity>,
        journal: Arc<Mutex<Journal>>,
        clock: Arc<Mutex<time::PrimitiveDateTime>>,
        m: Maintenance,
    }

    impl T {
        fn new(fail: bool) -> T {
            let dir = tempfile::tempdir().unwrap();
            let journal = Arc::new(Mutex::new(Journal::open(dir.path())));
            T {
                dir,
                updates: Arc::default(),
                host: Arc::new(Host {
                    fail,
                    ..Default::default()
                }),
                activity: Arc::default(),
                journal,
                clock: Arc::new(Mutex::new(datetime!(2026-12-22 12:00))),
                m: Maintenance {
                    rules: vec![Rule {
                        repeat: Repeat::Week { days: vec![3] },
                        start: 120,
                        minutes: 120,
                    }],
                    deploy: true,
                    give_up_days: None,
                    auto_reboot: true,
                    update_schedule: None,
                },
            }
        }

        fn worker(&self) -> RebootWorker<Boot, MemoryHost, Host> {
            let clock = self.clock.clone();
            RebootWorker::new(
                self.dir.path(),
                Arc::new(Boot(datetime!(2026-12-22 12:00 UTC))),
                self.updates.clone(),
                self.host.clone(),
                self.activity.clone(),
                self.journal.clone(),
            )
            .with_local_clock(Arc::new(move || *clock.lock().unwrap()))
        }

        async fn at(
            &self,
            w: &mut RebootWorker<Boot, MemoryHost, Host>,
            t: time::PrimitiveDateTime,
        ) -> bool {
            *self.clock.lock().unwrap() = t;
            w.pass_at(Some(&self.m), t.assume_utc()).await
        }

        fn calls(&self) -> usize {
            self.host.calls.lock().unwrap().len()
        }
    }

    #[tokio::test]
    async fn reboots_once_per_window_after_two_checks() {
        let t = T::new(false);
        let mut w = t.worker();
        // 沒有待重開機
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:01)).await);
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:06)).await);
        t.updates.reboot.store(true, Ordering::SeqCst);
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:11)).await);
        assert!(t.at(&mut w, datetime!(2026-12-23 02:16)).await);
        let args = t.host.calls.lock().unwrap()[0].clone();
        assert!(args.starts_with("/r /t 900 "), "{args}");
        let e = t.journal.lock().unwrap().pending(9).pop().unwrap();
        assert_eq!(e.kind, AgentEvent::MAINTENANCE_REBOOT);
        assert_eq!(e.data["reasons"], serde_json::json!(["updates"]));
        // 排定後不開始新的安裝
        assert!(t.activity.enter_install().is_none());
        // 重開後仍待重開機：這個時段不再重開，下一個時段才會
        let mut w = t.worker();
        for m in [40, 45, 50] {
            let at = datetime!(2026-12-23 02:00) + time::Duration::minutes(m);
            assert!(!t.at(&mut w, at).await);
        }
        assert!(!t.at(&mut w, datetime!(2026-12-30 02:01)).await);
        assert!(t.at(&mut w, datetime!(2026-12-30 02:06)).await);
        assert_eq!(t.calls(), 2);
    }

    #[tokio::test]
    async fn conditions_that_prevent_reboot() {
        let mut t = T::new(false);
        t.updates.reboot.store(true, Ordering::SeqCst);
        let mut w = t.worker();
        // 時段外
        assert!(!t.at(&mut w, datetime!(2026-12-23 01:50)).await);
        assert!(!t.at(&mut w, datetime!(2026-12-23 01:55)).await);
        // 安裝或腳本進行中；結束後重新等兩次檢查
        let busy = t.activity.enter();
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:01)).await);
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:06)).await);
        drop(busy);
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:11)).await);
        // 剩不到 30 分鐘
        assert!(!t.at(&mut w, datetime!(2026-12-23 03:31)).await);
        assert!(!t.at(&mut w, datetime!(2026-12-23 03:36)).await);
        // 沒開啟、沒有維護時段
        t.m.auto_reboot = false;
        assert!(!t.at(&mut w, datetime!(2026-12-30 02:01)).await);
        assert!(!t.at(&mut w, datetime!(2026-12-30 02:06)).await);
        let now = datetime!(2026-12-30 02:06 UTC);
        assert!(!w.pass_at(None, now).await && !w.pass_at(None, now).await);
        assert_eq!(t.calls(), 0);
    }

    #[tokio::test]
    async fn deployment_reboot_is_cleared_by_boot() {
        let t = T::new(false);
        let mut w = t.worker();
        // 開機前的安裝：已經重開過了
        t.activity
            .set_install_reboot(Some(datetime!(2026-12-22 11:00 UTC)));
        for m in [1, 6, 11] {
            let at = datetime!(2026-12-23 02:00) + time::Duration::minutes(m);
            assert!(!t.at(&mut w, at).await);
        }
        assert!(t.activity.lock().install_reboot.is_none());
        t.activity
            .set_install_reboot(Some(datetime!(2026-12-23 02:12 UTC)));
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:16)).await);
        assert!(t.at(&mut w, datetime!(2026-12-23 02:21)).await);
        let e = t.journal.lock().unwrap().pending(9).pop().unwrap();
        assert_eq!(e.data["reasons"], serde_json::json!(["deploy"]));
    }

    #[tokio::test]
    async fn failed_shutdown_is_not_repeated_and_installs_continue() {
        let t = T::new(true);
        t.updates.reboot.store(true, Ordering::SeqCst);
        let mut w = t.worker();
        for m in [1, 6, 11, 16] {
            let at = datetime!(2026-12-23 02:00) + time::Duration::minutes(m);
            assert!(!t.at(&mut w, at).await);
        }
        assert_eq!(t.calls(), 1);
        assert!(t.activity.enter_install().is_some());
        assert!(t.journal.lock().unwrap().is_empty());
    }

    /// 背景迴圈：沒報到過時不動作，拿到維護時段後檢查兩次就重開，收到停止訊號結束
    #[tokio::test(start_paused = true)]
    async fn loop_reboots_and_stops() {
        let t = T::new(false);
        t.updates.reboot.store(true, Ordering::SeqCst);
        *t.clock.lock().unwrap() = datetime!(2026-12-23 02:10);
        let (tx, rx) = watch::channel(None);
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(run(t.worker(), rx, stopped));
        tokio::time::sleep(CHECK_EVERY * 3).await;
        assert_eq!(t.calls(), 0);
        tx.send_replace(Some(t.m.clone()));
        tokio::time::sleep(CHECK_EVERY * 3).await;
        assert_eq!(t.calls(), 1);
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    /// 狀態檔寫不進去就不重開
    #[tokio::test]
    async fn unsaved_state_prevents_reboot() {
        let t = T::new(false);
        t.updates.reboot.store(true, Ordering::SeqCst);
        std::fs::create_dir_all(t.dir.path().join(STATE_FILE).join("x")).unwrap();
        let mut w = t.worker();
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:01)).await);
        assert!(!t.at(&mut w, datetime!(2026-12-23 02:06)).await);
        assert_eq!(t.calls(), 0);
        assert!(t.activity.enter_install().is_some());
    }
}
