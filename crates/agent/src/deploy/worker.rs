//! 派送的背景工作：一次處理一個指派（下載、驗證、執行、偵測、回報），不阻塞報到迴圈。

use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use protocol::branch::DownloadSource;
use protocol::deploy::{
    Assignment, DeployAction, DeployResult, DeployStatus, MAX_RESULT_MESSAGE, PackageKind,
    PackageSpec,
};
use protocol::maintenance::{Maintenance, is_open, upcoming};
use protocol::{InventoryPayload, Section, SoftwareItem};
use tokio::sync::watch;

use super::logic::{
    Cmd, MAX_REINSTALLS, Outcome, Plan, RETRY_AFTER_HOURS, decide, install_cmd, is_installed,
    outcome, uninstall_cmd,
};
use super::state::DeployState;
use crate::backoff::{jitter, with_jitter};
use crate::client::{ClientError, Connection, DownloadError, ServerClient};
use crate::collector::Collector;
use crate::reboot::Activity;

/// 安裝程式執行上限
pub const EXEC_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// 指派沒變時多久重新檢查一次（例如使用者自行移除了必要軟體）
pub const RECHECK: Duration = Duration::from_secs(15 * 60);
/// 下載遇到忙碌但伺服器沒給 Retry-After 時的等待
pub const DOWNLOAD_RETRY: Duration = Duration::from_secs(5 * 60);
/// 快取連不上而改向中央後，這段時間內都直接向中央下載
pub const CACHE_PAUSE: Duration = Duration::from_secs(5 * 60);
/// 安裝紀錄（<sha>.log）保留天數
pub const LOG_KEEP_DAYS: u64 = 30;

/// 報到後交給 worker 的工作：指派清單與建立連線需要的資訊（憑證可能已更新）
#[derive(Debug, Clone)]
pub struct Work {
    pub assignments: Vec<Assignment>,
    pub server: Connection,
    /// 據點的分點快取（報到時中央下發）；None 表示向中央下載
    pub package_source: Option<protocol::branch::PackageSource>,
    /// 這台的維護時段；None 表示隨時可以安裝
    pub maintenance: Option<Maintenance>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunResult {
    Exited(i32),
    TimedOut,
}

pub trait Runner: Send + Sync + 'static {
    fn run(
        &self,
        cmd: &Cmd,
        timeout: Duration,
    ) -> impl Future<Output = std::io::Result<RunResult>> + Send;
}

/// 真實執行：沒有視窗、一般優先權（Agent 本身是低優先權，子程序不必跟著變慢）。
/// 服務停止時不結束進行中的安裝（沒有 kill_on_drop），避免安裝到一半被中斷。
/// 逾時時以 Job Object 結束整個程序樹（bootstrapper 啟動的子安裝程式也一起結束）；
/// msiexec 交給 Windows Installer 服務執行的部分不在程序樹內，會自行跑完。
pub struct ProcessRunner;

/// 把子程序放進 Job Object，逾時時一次結束整個程序樹。不設 KILL_ON_JOB_CLOSE：
/// Agent 停止時關閉 handle 不會殺掉進行中的安裝。
#[cfg(windows)]
struct Job(windows_sys::Win32::Foundation::HANDLE);

// SAFETY: Job Object 的 handle 可以在任何執行緒使用（Win32 核心物件）
#[cfg(windows)]
unsafe impl Send for Job {}

#[cfg(windows)]
impl Job {
    fn attach(child: &tokio::process::Child) -> Option<Job> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{AssignProcessToJobObject, CreateJobObjectW};
        let process = child.raw_handle()?;
        // SAFETY: 參數都是有效指標或 null；失敗時回傳 null，由呼叫端退回只結束子程序
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            if AssignProcessToJobObject(job, process as _) == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Job(job))
        }
    }

    fn terminate(&self) {
        // SAFETY: handle 由 attach 建立且尚未關閉
        unsafe {
            windows_sys::Win32::System::JobObjects::TerminateJobObject(self.0, 1);
        }
    }
}

#[cfg(windows)]
impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: 只關閉一次
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

impl Runner for ProcessRunner {
    async fn run(&self, cmd: &Cmd, timeout: Duration) -> std::io::Result<RunResult> {
        Ok(run_process(cmd, timeout, false).await?.result)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub result: RunResult,
    /// stdout 後接 stderr（lossy UTF-8），最多 MAX_OUTPUT_BYTES（只留最後的部分）
    pub output: String,
}

type Tail = Arc<std::sync::Mutex<Vec<u8>>>;

/// 讀到結束，只保留最後 MAX_OUTPUT_BYTES。寫進共用的緩衝：讀取被中止（孫程序握著 pipe）時，
/// 已讀到的部分仍在
async fn read_tail(mut r: impl tokio::io::AsyncRead + Unpin, keep: Tail) {
    use tokio::io::AsyncReadExt;
    let max = protocol::command::MAX_OUTPUT_BYTES;
    let mut buf = [0u8; 8192];
    while let Ok(n) = r.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let mut k = keep.lock().expect("output lock");
        k.extend_from_slice(&buf[..n]);
        if k.len() > 2 * max {
            let cut = k.len() - max;
            k.drain(..cut);
        }
    }
}

/// 逾時後等輸出讀完的上限：孫程序繼承了 pipe handle 時不會關，不能一直等
const DRAIN_WAIT: Duration = Duration::from_secs(5);

/// 執行程式。capture = false 時丟棄輸出（派送用）；true 時收集 stdout 與 stderr。
pub async fn run_process(
    cmd: &Cmd,
    timeout: Duration,
    capture: bool,
) -> std::io::Result<RunOutput> {
    use std::process::Stdio;
    let mut c = tokio::process::Command::new(&cmd.program);
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
        // 管理員填的參數原樣傳入（含引號），不再跳脫
        c.raw_arg(&cmd.args);
        c.creation_flags(CREATE_NO_WINDOW | NORMAL_PRIORITY_CLASS);
    }
    #[cfg(not(windows))]
    c.args(cmd.args.split_whitespace());
    let pipe = || {
        if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        }
    };
    // 自成程序群組：逾時時才能連孫程序一起結束
    #[cfg(unix)]
    c.process_group(0);
    c.stdin(Stdio::null()).stdout(pipe()).stderr(pipe());
    let mut child = c.spawn()?;
    #[cfg(unix)]
    let pgid = child.id().map(|p| p as i32);
    #[cfg(windows)]
    let job = Job::attach(&child);
    let bufs: [Tail; 2] = Default::default();
    let out = child
        .stdout
        .take()
        .map(|s| tokio::spawn(read_tail(s, bufs[0].clone())));
    let err = child
        .stderr
        .take()
        .map(|s| tokio::spawn(read_tail(s, bufs[1].clone())));
    let result = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(status) => RunResult::Exited(status?.code().unwrap_or(-1)),
        Err(_) => {
            #[cfg(windows)]
            if let Some(j) = &job {
                j.terminate();
            }
            // 先 SIGTERM 整個群組，等領頭程序結束（最多 10 秒）後一律 SIGKILL 群組：忽略 TERM 的孫程序也要結束
            #[cfg(unix)]
            if let Some(g) = pgid {
                // SAFETY: 只送信號給自己建立的程序群組
                unsafe { libc::kill(-g, libc::SIGTERM) };
                let _ = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
                // 群組已空時回 ESRCH，無害
                unsafe { libc::kill(-g, libc::SIGKILL) };
            }
            let _ = child.kill().await;
            RunResult::TimedOut
        }
    };
    // 兩個串流共用同一個等待期限；期限到了就中止讀取，用已讀到的部分
    let deadline = tokio::time::Instant::now() + DRAIN_WAIT;
    for task in [out, err].into_iter().flatten() {
        let abort = task.abort_handle();
        if tokio::time::timeout_at(deadline, task).await.is_err() {
            abort.abort();
        }
    }
    let joined = bufs
        .iter()
        .map(|b| {
            let b = b.lock().expect("output lock");
            // UTF-16 輸出（cmd /u 等）含 NUL：伺服器拒收含 NUL 的結果
            String::from_utf8_lossy(&b)
                .replace('\0', "")
                .trim_end_matches(['\r', '\n'])
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let output =
        protocol::command::tail_utf8(&joined, protocol::command::MAX_OUTPUT_BYTES).to_string();
    Ok(RunOutput { result, output })
}

pub struct Worker<C: Collector, R: Runner> {
    dir: PathBuf,
    collector: Arc<C>,
    runner: R,
    state: DeployState,
    /// 快取暫停期：這個時間之前都直接向中央下載
    cache_paused_until: Option<time::OffsetDateTime>,
    /// 這次執行實際下載的來源（回報時帶上）
    source: Option<DownloadSource>,
    /// 信任的簽章公鑰；非空時只執行有效簽章的套件
    signing_keys: Vec<String>,
    /// 與自動重新開機協調
    activity: Arc<Activity>,
    /// 當地時間（測試時替換）
    local_now: LocalClock,
    /// 時段外已下載並驗證過的安裝檔（SHA-256）：等待期間不必每次重算雜湊
    ready: HashSet<String>,
}

pub type LocalClock = Arc<dyn Fn() -> time::PrimitiveDateTime + Send + Sync>;

/// 維護時段的判斷結果
enum Gate {
    /// 可以安裝
    Open,
    /// 要等；下一個時段開始的時間（近期沒有時段時為 None）
    Closed(Option<time::OffsetDateTime>),
}

fn truncate(msg: String) -> String {
    msg.chars().take(MAX_RESULT_MESSAGE).collect()
}

impl<C: Collector, R: Runner> Worker<C, R> {
    pub fn new(dir: &Path, collector: Arc<C>, runner: R) -> Self {
        // 上次中斷留下的下載暫存檔；log 保留 LOG_KEEP_DAYS 天供排查
        if let Ok(entries) = std::fs::read_dir(dir.join("packages")) {
            let keep = std::time::Duration::from_secs(LOG_KEEP_DAYS * 86_400);
            for e in entries.flatten() {
                // 安裝檔留著：可能正在等維護時段，不必每次開機重新下載。執行前會重新驗證，
                // 不再需要的由 prune_packages 刪除
                if is_installer(&e.path()) {
                    continue;
                }
                let is_log = e.path().extension().is_some_and(|x| x == "log");
                let old = || {
                    e.metadata()
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .is_some_and(|age| age > keep)
                };
                if !is_log || old() {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        Worker {
            dir: dir.to_path_buf(),
            collector,
            runner,
            state: DeployState::load(dir),
            cache_paused_until: None,
            source: None,
            signing_keys: vec![],
            activity: Arc::default(),
            local_now: Arc::new(crate::localtime::now),
            ready: HashSet::new(),
        }
    }

    /// 與自動重新開機的背景工作共用；帶入上次還沒處理的重新開機要求
    pub fn with_activity(mut self, activity: Arc<Activity>) -> Self {
        activity.set_install_reboot(self.state.reboot_at);
        self.activity = activity;
        self
    }

    /// 測試用：指定當地時間
    pub fn with_local_clock(
        mut self,
        f: impl Fn() -> time::PrimitiveDateTime + Send + Sync + 'static,
    ) -> Self {
        self.local_now = Arc::new(f);
        self
    }

    /// 現在能不能安裝這個派送，並記下從什麼時候開始等。
    /// 設了「等太久就不再等」時：等的天數夠久、而且期間至少錯過一個時段，就不再等
    fn gate(&mut self, w: &Work, a: &Assignment, now: time::OffsetDateTime) -> Gate {
        let Some(m) = w
            .maintenance
            .as_ref()
            .filter(|m| m.deploy && !a.ignore_maintenance)
        else {
            return Gate::Open;
        };
        let local = (self.local_now)();
        let e = self.state.entry_for(a.deployment_id, a.revision);
        if is_open(&m.rules, local) {
            e.waiting_since = None;
            return Gate::Open;
        }
        let since = *e.waiting_since.get_or_insert(now);
        let waited = now - since;
        let missed = || {
            upcoming(&m.rules, local - waited, 1)
                .first()
                .is_some_and(|(_, end)| *end <= local)
        };
        if m.give_up_days
            .is_some_and(|d| waited >= time::Duration::days(d.into()))
            && missed()
        {
            tracing::info!(
                deployment_id = a.deployment_id,
                "deploy: missed maintenance windows for too long; not waiting any more"
            );
            return Gate::Open;
        }
        let next = upcoming(&m.rules, local, 1)
            .first()
            .map(|(start, _)| now + (*start - local));
        Gate::Closed(next)
    }

    /// 刪除不再需要的安裝檔（派送已撤銷或換了套件）；安裝紀錄留著供排查
    fn prune_packages(&mut self, assignments: &[Assignment]) {
        let wanted: HashSet<String> = assignments
            .iter()
            .map(|a| a.package.sha256.to_ascii_lowercase())
            .collect();
        self.ready.retain(|s| wanted.contains(s));
        let Ok(entries) = std::fs::read_dir(self.dir.join("packages")) else {
            return;
        };
        for p in entries.flatten().map(|e| e.path()) {
            let keep = p
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|s| wanted.contains(s));
            if is_installer(&p)
                && !keep
                && let Err(e) = std::fs::remove_file(&p)
            {
                tracing::warn!(error = %e, path = %p.display(), "deploy: removing unused package failed");
            }
        }
    }

    /// 設定信任的簽章公鑰（config.json 的 signing_keys）
    pub fn with_signing_keys(mut self, keys: Vec<String>) -> Self {
        self.signing_keys = keys;
        self
    }

    async fn software(&self) -> Option<Vec<SoftwareItem>> {
        let c = self.collector.clone();
        match tokio::task::spawn_blocking(move || c.collect(Section::Software)).await {
            Ok(Ok(InventoryPayload::Software(items))) => Some(items),
            Ok(Ok(_)) => None,
            Ok(Err(e)) => {
                tracing::warn!(error = %format!("{e:#}"), "deploy: cannot read installed software");
                None
            }
            Err(e) => {
                tracing::warn!(error = %e, "deploy: software collection panicked");
                None
            }
        }
    }

    fn save(&self) {
        if let Err(e) = self.state.save(&self.dir) {
            tracing::error!(error = %e, "deploy: saving state failed");
        }
    }

    pub fn state(&self) -> &DeployState {
        &self.state
    }

    /// 快取暫停到什麼時候（連不上快取後改向中央的期間）
    pub fn cache_paused_until(&self) -> Option<time::OffsetDateTime> {
        self.cache_paused_until
    }

    pub async fn pass(&mut self, w: &Work) -> Option<time::OffsetDateTime> {
        self.pass_at(w, time::OffsetDateTime::now_utc()).await
    }

    /// 處理一輪；回傳最早需要再檢查的時間（失敗後的重試、伺服器忙碌後的重試）
    pub async fn pass_at(
        &mut self,
        w: &Work,
        now: time::OffsetDateTime,
    ) -> Option<time::OffsetDateTime> {
        // 整輪算一項工作：中間的空檔不會被拿來重新開機。已排定重新開機時不開始
        let Some(_busy) = self.activity.enter_install() else {
            return Some(now + crate::reboot::CHECK_EVERY);
        };
        let client = match w.server.client() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "deploy: cannot build client");
                return None;
            }
        };
        self.prune_packages(&w.assignments);
        let mut items = self.software().await?;
        let mut sorted: Vec<&Assignment> = w.assignments.iter().collect();
        sorted.sort_by_key(|a| a.deployment_id);
        let mut next: Option<time::OffsetDateTime> = None;
        // 每個指派用當下的時間（前一個安裝可能跑了很久），以 now 為起點
        let started = time::OffsetDateTime::now_utc();
        let wake = |t: time::OffsetDateTime, next: &mut Option<time::OffsetDateTime>| {
            *next = Some(next.map_or(t, |n| n.min(t)));
        };
        for a in sorted {
            let now = now + (time::OffsetDateTime::now_utc() - started);
            self.source = None;
            self.flush_unreported(&client, a).await;
            self.report_interrupted(&client, a).await;
            let entry = self.state.entry_for(a.deployment_id, a.revision).clone();
            let installed = is_installed(&a.package.detect, &items);
            let plan = decide(a, installed, &entry, now);
            if matches!(plan, Plan::Nothing | Plan::ReportCompliant) {
                // 已符合：之後又要安裝（例如被使用者移除）時重新起算等待時間
                self.state
                    .entry_for(a.deployment_id, a.revision)
                    .waiting_since = None;
            }
            match plan {
                Plan::Nothing => {}
                Plan::Removed => {
                    let attempts = entry.attempts;
                    self.report(
                        &client,
                        a,
                        DeployStatus::Failed,
                        None,
                        format!(
                            "安裝後一再被移除（{RETRY_AFTER_HOURS} 小時內已安裝 {MAX_REINSTALLS} 次），\
                             {RETRY_AFTER_HOURS} 小時後再試"
                        ),
                        attempts,
                    )
                    .await;
                }
                Plan::Wait(t) => wake(t, &mut next),
                Plan::ReportCompliant => {
                    let attempts = entry.attempts;
                    self.report(
                        &client,
                        a,
                        DeployStatus::Compliant,
                        None,
                        String::new(),
                        attempts,
                    )
                    .await;
                }
                Plan::Execute => {
                    if let Some(t) = self.execute(w, &client, a, now).await {
                        wake(t, &mut next);
                    }
                    // 安裝／移除可能改變其他指派的偵測結果（只是在等維護時段就不必重讀）
                    let ran = self
                        .state
                        .entry_for(a.deployment_id, a.revision)
                        .last_attempt
                        != entry.last_attempt;
                    if ran && let Some(fresh) = self.software().await {
                        items = fresh;
                    }
                }
            }
            self.save();
        }
        // 一輪結束才記錄與清理（這輪新建立的紀錄也要記下出現時間）
        let ids: Vec<i64> = w.assignments.iter().map(|a| a.deployment_id).collect();
        self.state.prune(&ids, now);
        self.save();
        next
    }

    /// 上次回報失敗（伺服器暫時連不上）的結果先補送
    async fn flush_unreported(&mut self, client: &ServerClient, a: &Assignment) {
        let e = self.state.entry_for(a.deployment_id, a.revision);
        let Some(r) = e.unreported.clone() else {
            return;
        };
        self.send(client, a.deployment_id, a.revision, r).await;
    }

    /// 上次執行到一半（服務被停止或電腦重開機）：那次已記為一次嘗試，回報失敗
    async fn report_interrupted(&mut self, client: &ServerClient, a: &Assignment) {
        let e = self.state.entry_for(a.deployment_id, a.revision);
        if !e.in_progress {
            return;
        }
        e.in_progress = false;
        let attempts = e.attempts;
        self.save();
        self.report(
            client,
            a,
            DeployStatus::Failed,
            None,
            "安裝中斷（Agent 服務或電腦在安裝途中被停止或重新開機）".into(),
            attempts,
        )
        .await;
    }

    async fn report(
        &mut self,
        client: &ServerClient,
        a: &Assignment,
        status: DeployStatus,
        exit_code: Option<i32>,
        message: String,
        attempts: i32,
    ) {
        let r = DeployResult {
            revision: a.revision,
            status,
            exit_code,
            message: truncate(message),
            attempts,
            source: self.source.take(),
        };
        self.send(client, a.deployment_id, a.revision, r).await;
    }

    async fn send(&mut self, client: &ServerClient, id: i64, revision: i32, r: DeployResult) {
        let sent = client.report(id, &r).await;
        let e = self.state.entry_for(id, revision);
        match sent {
            Ok(()) => {
                e.reported = Some(r.status);
                e.unreported = None;
            }
            // 伺服器不接受這份內容：不再重送
            Err(ClientError::Rejected(code, msg)) => {
                tracing::warn!(deployment_id = id, code, %msg, "deploy: result rejected");
                e.unreported = None;
            }
            Err(e2) => {
                tracing::warn!(deployment_id = id, error = %e2, "deploy: result not sent; will retry");
                e.unreported = Some(r);
            }
        }
    }

    /// 還沒執行就失敗（下載不符、無法組出指令）：記一次嘗試並回報
    async fn fail_before_run(
        &mut self,
        client: &ServerClient,
        a: &Assignment,
        now: time::OffsetDateTime,
        message: String,
    ) {
        let e = self.state.entry_for(a.deployment_id, a.revision);
        e.attempts += 1;
        e.last_attempt = Some(now);
        e.last_failed = true;
        let attempts = e.attempts;
        tracing::warn!(deployment_id = a.deployment_id, attempts, %message, "deploy: failed");
        self.report(client, a, DeployStatus::Failed, None, message, attempts)
            .await;
    }

    /// 執行後失敗：嘗試次數在執行前已記下
    async fn fail_after_run(
        &mut self,
        client: &ServerClient,
        a: &Assignment,
        exit_code: Option<i32>,
        message: String,
    ) {
        let attempts = self.state.entry_for(a.deployment_id, a.revision).attempts;
        tracing::warn!(deployment_id = a.deployment_id, attempts, %message, "deploy: failed");
        self.report(
            client,
            a,
            DeployStatus::Failed,
            exit_code,
            message,
            attempts,
        )
        .await;
    }

    async fn succeed(
        &mut self,
        client: &ServerClient,
        a: &Assignment,
        status: DeployStatus,
        exit_code: i32,
        now: time::OffsetDateTime,
    ) {
        if status == DeployStatus::RebootRequired {
            let at = time::OffsetDateTime::now_utc();
            self.state.reboot_at = Some(at);
            self.activity.set_install_reboot(Some(at));
        }
        let e = self.state.entry_for(a.deployment_id, a.revision);
        let attempts = e.attempts;
        // 成功後重新計算：之後被使用者移除時還能再裝（24 小時內最多 MAX_REINSTALLS 次）
        e.attempts = 0;
        e.last_failed = false;
        if a.action == DeployAction::Install {
            e.installs
                .retain(|t| *t > now - time::Duration::hours(RETRY_AFTER_HOURS));
            e.installs.push(now);
        }
        tracing::info!(deployment_id = a.deployment_id, ?status, "deploy: done");
        self.report(client, a, status, Some(exit_code), String::new(), attempts)
            .await;
    }

    /// 依來源下載（規格 §4）：有分點快取且不在暫停期時向快取下載；
    /// 快取忙碌（503）稍後再試，不改向；連不上或 5xx 時依據點設定改向中央並暫停快取 5 分鐘；
    /// 檔案不符時允許的話改向中央一次；403／404 照下載失敗處理
    async fn download(
        &mut self,
        w: &Work,
        central: &ServerClient,
        spec: &PackageSpec,
        file: &Path,
    ) -> Result<(), DownloadError> {
        // 暫停期用當下時間：一輪的起始時間可能早在前一個安裝開始前
        let now = time::OffsetDateTime::now_utc();
        if let Some(src) = &w.package_source
            && self.cache_paused_until.is_none_or(|t| now >= t)
        {
            match w.server.to_cache(&src.url).client() {
                Ok(cache) => match cache.download(spec, file).await {
                    Ok(()) => {
                        self.source = Some(DownloadSource::Cache);
                        return Ok(());
                    }
                    Err(DownloadError::Retry(after)) => return Err(DownloadError::Retry(after)),
                    Err(DownloadError::Unreachable | DownloadError::Unauthorized) => {
                        if !src.fallback_to_central {
                            return Err(DownloadError::Retry(None));
                        }
                        tracing::warn!(url = %src.url, "deploy: cache unreachable; using central for a while");
                        self.cache_paused_until =
                            Some(now + time::Duration::try_from(CACHE_PAUSE).unwrap_or_default());
                    }
                    Err(DownloadError::Mismatch) if src.fallback_to_central => {
                        tracing::warn!(url = %src.url, "deploy: file from cache does not match; trying central");
                    }
                    Err(e) => return Err(e),
                },
                Err(e) => tracing::warn!(error = %e, "deploy: cannot build cache client"),
            }
        }
        central.download(spec, file).await?;
        self.source = Some(DownloadSource::Central);
        Ok(())
    }

    /// 回傳需要再檢查的時間（伺服器忙碌時依 Retry-After）
    async fn execute(
        &mut self,
        w: &Work,
        client: &ServerClient,
        a: &Assignment,
        now: time::OffsetDateTime,
    ) -> Option<time::OffsetDateTime> {
        let began = time::OffsetDateTime::now_utc();
        let spec = &a.package;
        let ext = match spec.kind {
            PackageKind::Msi => "msi",
            PackageKind::Exe => "exe",
            PackageKind::Unknown => return None,
        };
        if !protocol::is_sha256(&spec.sha256) {
            self.fail_before_run(client, a, now, "套件雜湊格式錯誤".into())
                .await;
            return None;
        }
        // 安裝與移除都驗證：移除也是在這台電腦執行程式
        if !self.signing_keys.is_empty()
            && let Err(e) = protocol::signing::verify_package(&self.signing_keys, spec)
        {
            self.fail_before_run(client, a, now, format!("這台電腦要求簽章：{e}，未執行"))
                .await;
            return None;
        }
        let dir = self.dir.join("packages");
        if let Err(e) = std::fs::create_dir_all(&dir) {
            self.fail_before_run(client, a, now, format!("無法建立套件目錄：{e}"))
                .await;
            return None;
        }
        let sha = spec.sha256.to_ascii_lowercase();
        let file = dir.join(format!("{sha}.{ext}"));
        let log = dir.join(format!("{sha}.log"));
        // 先確認能組出指令（例如 EXE 沒有移除參數），不能執行就不必下載
        let cmd = match a.action {
            DeployAction::Install => install_cmd(spec, &file, &log),
            DeployAction::Uninstall => uninstall_cmd(spec, &file),
            DeployAction::Unknown => None,
        };
        let Some(cmd) = cmd else {
            self.fail_before_run(
                client,
                a,
                now,
                "這個套件不能用於此動作（缺少移除參數或 ProductCode）".into(),
            )
            .await;
            return None;
        };
        // MSI 以 ProductCode 移除，不需要下載
        let needs_file = a.action == DeployAction::Install || spec.kind == PackageKind::Exe;
        // 維護時段外：先下載好，時段開始就能直接安裝。等待期間已驗證過的不重算雜湊
        if let Gate::Closed(next) = self.gate(w, a, now)
            && (!needs_file || (self.ready.contains(&sha) && file.exists()))
        {
            return next;
        }
        if needs_file && !verified(&file, spec).await {
            match self.download(w, client, spec, &file).await {
                Ok(()) => {}
                // 伺服器忙碌或連不上：不算嘗試，依 Retry-After（加上隨機延遲）再試
                Err(e @ (DownloadError::Retry(_) | DownloadError::Unreachable)) => {
                    let after = match e {
                        DownloadError::Retry(a) => a,
                        _ => None,
                    };
                    let wait = with_jitter(after.unwrap_or(DOWNLOAD_RETRY), jitter());
                    return Some(now + time::Duration::try_from(wait).unwrap_or_default());
                }
                Err(DownloadError::Unauthorized) => return None,
                Err(e) => {
                    self.fail_before_run(client, a, now, e.to_string()).await;
                    return None;
                }
            }
        }
        // 下載可能花了很久：執行前重新判斷，剩餘時間不夠就等下一個時段
        let elapsed = time::OffsetDateTime::now_utc() - began;
        if let Gate::Closed(next) = self.gate(w, a, now + elapsed) {
            self.ready.insert(sha);
            tracing::info!(
                deployment_id = a.deployment_id,
                "deploy: package ready; waiting for the maintenance window"
            );
            return next;
        }
        self.ready.remove(&sha);
        // 執行前先記下這次嘗試並存檔：安裝途中服務被停止或電腦重開機時，
        // 下次啟動不會立刻再執行（避免重開機迴圈），且仍受次數上限與自動暫停約束
        let prev = self.state.entry_for(a.deployment_id, a.revision).clone();
        {
            let e = self.state.entry_for(a.deployment_id, a.revision);
            e.attempts += 1;
            e.last_attempt = Some(now);
            e.last_failed = true;
            e.in_progress = true;
        }
        self.save();
        tracing::info!(deployment_id = a.deployment_id, program = %cmd.program.display(), "deploy: running");
        let res = self.runner.run(&cmd, EXEC_TIMEOUT).await;
        self.state
            .entry_for(a.deployment_id, a.revision)
            .in_progress = false;
        let code = match res {
            Err(e) => {
                let _ = std::fs::remove_file(&file);
                self.fail_after_run(client, a, None, format!("無法執行安裝程式：{e}"))
                    .await;
                return None;
            }
            Ok(RunResult::TimedOut) => {
                let _ = std::fs::remove_file(&file);
                self.fail_after_run(client, a, None, "執行超過 60 分鐘，已強制結束".into())
                    .await;
                return None;
            }
            Ok(RunResult::Exited(code)) => code,
        };
        match outcome(code, spec) {
            Outcome::Busy => {
                // 另一個安裝進行中：不算嘗試；保留已驗證的檔案，下次驗證後直接使用
                let e = self.state.entry_for(a.deployment_id, a.revision);
                e.attempts = prev.attempts;
                e.last_attempt = prev.last_attempt;
                e.last_failed = prev.last_failed;
                tracing::info!(
                    deployment_id = a.deployment_id,
                    "deploy: another installation in progress; retry later"
                );
            }
            Outcome::Status(DeployStatus::Failed) => {
                let _ = std::fs::remove_file(&file);
                self.fail_after_run(client, a, Some(code), format!("結束碼 {code}"))
                    .await;
            }
            Outcome::Status(status) => {
                let _ = std::fs::remove_file(&file);
                let installed = self
                    .software()
                    .await
                    .map(|items| is_installed(&spec.detect, &items));
                let ok = matches!(
                    (a.action, installed),
                    (DeployAction::Install, Some(true)) | (DeployAction::Uninstall, Some(false))
                );
                if ok {
                    self.succeed(client, a, status, code, now).await;
                } else {
                    let msg = if a.action == DeployAction::Install {
                        format!("安裝程式回報成功（結束碼 {code}），但偵測不到軟體")
                    } else {
                        format!("移除程式回報成功（結束碼 {code}），但軟體仍在")
                    };
                    self.fail_after_run(client, a, Some(code), msg).await;
                }
            }
        }
        None
    }
}

/// 套件目錄裡的安裝檔
fn is_installer(p: &Path) -> bool {
    p.extension().is_some_and(|x| x == "msi" || x == "exe")
}

/// 本機已有的檔案大小與 SHA-256 都相符（例如上次遇到 1618 保留下來的）
async fn verified(file: &Path, spec: &protocol::deploy::PackageSpec) -> bool {
    let (file, size, sha) = (file.to_path_buf(), spec.size, spec.sha256.clone());
    tokio::task::spawn_blocking(move || -> std::io::Result<bool> {
        use sha2::{Digest, Sha256};
        use std::io::Read;
        let mut f = match std::fs::File::open(&file) {
            Ok(f) => f,
            Err(_) => return Ok(false),
        };
        if f.metadata()?.len() != size {
            return Ok(false);
        }
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
        }
        Ok(hex::encode(h.finalize()).eq_ignore_ascii_case(&sha))
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or(false)
}

/// 背景迴圈：指派清單變動時立刻處理，否則每 RECHECK（或下一個重試時間）重新檢查一次。
pub async fn run_worker<C: Collector, R: Runner>(
    mut worker: Worker<C, R>,
    mut rx: watch::Receiver<Option<Work>>,
    mut shutdown: watch::Receiver<bool>,
    nudge: Arc<tokio::sync::Notify>,
) {
    loop {
        let work = rx.borrow_and_update().clone();
        let mut wait = RECHECK;
        if let Some(w) = &work {
            let next = tokio::select! {
                n = worker.pass(w) => n,
                _ = shutdown.changed() => return,
            };
            if let Some(d) = next.and_then(|t| {
                std::time::Duration::try_from(t - time::OffsetDateTime::now_utc()).ok()
            }) {
                wait = wait.min(d);
            }
        }
        tokio::select! {
            r = rx.changed() => if r.is_err() { return },
            _ = tokio::time::sleep(wait) => {}
            // 遠端指令「立即套用」
            _ = nudge.notified() => {}
            _ = shutdown.changed() => return,
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn cmd(args: &str) -> Cmd {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        Cmd {
            program: PathBuf::from(format!(r"{root}\System32\cmd.exe")),
            args: args.into(),
        }
    }

    #[tokio::test]
    async fn process_runner_reports_exit_code_and_timeout() {
        let r = ProcessRunner;
        assert_eq!(
            r.run(&cmd("/c exit 3010"), Duration::from_secs(30))
                .await
                .unwrap(),
            RunResult::Exited(3010)
        );
        // 引號原樣傳入：cmd 看得到完整字串
        assert_eq!(
            r.run(
                &cmd(r#"/c if "a b"=="a b" (exit 7) else (exit 1)"#),
                Duration::from_secs(30)
            )
            .await
            .unwrap(),
            RunResult::Exited(7)
        );
        assert_eq!(
            r.run(&cmd("/c ping -n 30 127.0.0.1 >nul"), Duration::from_secs(1))
                .await
                .unwrap(),
            RunResult::TimedOut
        );
    }

    #[tokio::test]
    async fn run_process_captures_output_and_exit_code() {
        let r = run_process(
            &cmd(r#"/c "echo hello & echo oops 1>&2 & exit 3""#),
            Duration::from_secs(30),
            true,
        )
        .await
        .unwrap();
        assert_eq!(r.result, RunResult::Exited(3));
        assert!(
            r.output.contains("hello") && r.output.contains("oops"),
            "{}",
            r.output
        );
    }

    /// UTF-16 輸出（cmd /u、部分系統工具）含 NUL：伺服器會拒收，要先去掉
    #[tokio::test]
    async fn run_process_strips_nul() {
        let r = run_process(&cmd("/u /c echo wide"), Duration::from_secs(30), true)
            .await
            .unwrap();
        assert!(!r.output.contains('\0'), "{:?}", r.output);
        assert!(r.output.contains("wide"), "{:?}", r.output);
    }

    /// 程式正常結束、但背景的孫程序還握著 pipe：已讀到的輸出不能丟
    #[tokio::test]
    async fn run_process_keeps_output_when_grandchild_holds_pipe() {
        let start = std::time::Instant::now();
        let r = run_process(
            &cmd(r#"/c "echo hello & start /b ping -n 30 127.0.0.1 >nul""#),
            Duration::from_secs(30),
            true,
        )
        .await
        .unwrap();
        assert_eq!(r.result, RunResult::Exited(0));
        assert!(r.output.contains("hello"), "{:?}", r.output);
        assert!(start.elapsed() < Duration::from_secs(15));
    }

    #[tokio::test]
    async fn run_process_keeps_tail() {
        let r = run_process(
            &cmd(r#"/c "for /l %i in (1,1,20000) do @echo line%i""#),
            Duration::from_secs(60),
            true,
        )
        .await
        .unwrap();
        assert!(
            r.output.len() <= protocol::command::MAX_OUTPUT_BYTES,
            "{}",
            r.output.len()
        );
        assert!(r.output.trim_end().ends_with("line20000"));
    }

    #[tokio::test]
    async fn run_process_timeout_returns_partial_output() {
        let start = std::time::Instant::now();
        let r = run_process(
            &cmd(r#"/c "echo started & ping -n 30 127.0.0.1 >nul""#),
            Duration::from_secs(1),
            true,
        )
        .await
        .unwrap();
        assert_eq!(r.result, RunResult::TimedOut);
        assert!(r.output.contains("started"), "{}", r.output);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    /// 逾時時整個程序樹都結束：背景啟動的孫程序 3 秒後才寫檔，被結束就不會寫
    #[tokio::test]
    async fn timeout_kills_the_whole_process_tree() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("grandchild.txt");
        let args = format!(
            r#"/c start "" /b cmd /c "ping -n 4 127.0.0.1 >nul & echo x > "{}"" & ping -n 30 127.0.0.1 >nul"#,
            marker.display()
        );
        let r = ProcessRunner
            .run(&cmd(&args), Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(r, RunResult::TimedOut);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!marker.exists(), "孫程序也被結束");
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;

    /// 逾時時整個程序群組都結束：背景的 sleep 是孫程序
    #[tokio::test]
    async fn timeout_kills_process_group() {
        group_is_gone_after_timeout("sleep 300 &").await;
    }

    /// 孫程序忽略 SIGTERM、領頭程序卻因 SIGTERM 結束：仍要被 SIGKILL
    #[tokio::test]
    async fn timeout_kills_group_member_ignoring_term() {
        group_is_gone_after_timeout("(trap '' TERM; exec sleep 300) &").await;
    }

    async fn group_is_gone_after_timeout(spawn_line: &str) {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        // unix 的參數以空白切開、不支援引號：腳本寫成檔案再交給 sh
        let script = dir.path().join("s.sh");
        std::fs::write(
            &script,
            format!("{spawn_line}\necho $! > {}\nwait\n", pid_file.display()),
        )
        .unwrap();
        let c = Cmd {
            program: PathBuf::from("/bin/sh"),
            args: script.display().to_string(),
        };
        let r = run_process(&c, Duration::from_secs(1), false)
            .await
            .unwrap();
        assert_eq!(r.result, RunResult::TimedOut);
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(12);
        while unsafe { libc::kill(pid, 0) } == 0 {
            assert!(std::time::Instant::now() < deadline, "孫程序還在");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}
