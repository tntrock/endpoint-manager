//! 遠端指令的背景工作：依序執行伺服器下發的指令、回報結果；執行前先記錄，絕不重跑。

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use protocol::command::{Command, CommandAction, CommandResult, CommandStatus, ScriptLanguage};
use tokio::sync::watch;

use super::logic::{
    INTERRUPTED, Step, order, script_body, script_file_name, step, timeout_output, verify_script,
};
use super::state::{CommandsState, Entry};
use crate::client::{ClientError, Connection, ServerClient};
use crate::deploy::worker::{RunOutput, RunResult};
use crate::reboot::Activity;

/// 指令清單沒變時多久再檢查一次（補送還沒送出的結果）
pub const RECHECK: Duration = Duration::from_secs(5 * 60);

/// 報到後交給 worker 的工作
#[derive(Debug, Clone)]
pub struct CommandWork {
    pub commands: Vec<Command>,
    pub server: Connection,
}

/// 指令實際作用的對象（Windows 實作在 `windows::commands`；測試用假的）
pub trait CommandHost: Send + Sync + 'static {
    /// 這台電腦能執行的腳本語言（預設 PowerShell）
    fn language(&self) -> ScriptLanguage {
        ScriptLanguage::PowerShell
    }
    /// 關機參數（預設 shutdown.exe 的）
    fn shutdown_args(&self, reboot: bool, delay_minutes: u32) -> String {
        super::logic::shutdown_args(reboot, delay_minutes)
    }
    /// 回報文字中的關機程式名稱
    fn shutdown_label(&self) -> &'static str {
        "shutdown.exe"
    }
    /// 要求報到迴圈下一輪重新收集所有區段
    fn collect_all(&self) -> impl Future<Output = ()> + Send;
    /// 喚醒派送與更新原則的背景工作
    fn apply_now(&self);
    /// 執行關機程式（參數由 `shutdown_args` 產生）
    fn shutdown(&self, args: &str) -> impl Future<Output = std::io::Result<()>> + Send;
    /// 執行腳本檔，回傳結果與輸出
    fn run_script(
        &self,
        path: &Path,
        timeout: Duration,
    ) -> impl Future<Output = std::io::Result<RunOutput>> + Send;
}

pub struct CommandWorker<H: CommandHost> {
    dir: PathBuf,
    host: Arc<H>,
    state: CommandsState,
    /// 信任的簽章公鑰；非空時只執行有效簽章的腳本
    signing_keys: Vec<String>,
    /// 腳本執行期間不自動重新開機
    activity: Arc<Activity>,
}

fn ok(output: impl Into<String>) -> CommandResult {
    CommandResult {
        status: CommandStatus::Succeeded,
        exit_code: None,
        output: output.into(),
    }
}

fn failed(output: impl Into<String>) -> CommandResult {
    CommandResult {
        status: CommandStatus::Failed,
        exit_code: None,
        output: output.into(),
    }
}

impl<H: CommandHost> CommandWorker<H> {
    pub fn new(dir: &Path, host: Arc<H>) -> Self {
        // 上次執行到一半（服務停止、重新開機）留下的腳本檔：那筆指令已記為執行中斷，不會再用到
        if let Ok(entries) = std::fs::read_dir(dir.join("scripts")) {
            for e in entries.flatten() {
                if let Err(err) = std::fs::remove_file(e.path()) {
                    tracing::warn!(error = %err, path = %e.path().display(), "commands: removing leftover script failed");
                }
            }
        }
        CommandWorker {
            dir: dir.to_path_buf(),
            host,
            state: CommandsState::load(dir),
            signing_keys: vec![],
            activity: Arc::default(),
        }
    }

    pub fn with_activity(mut self, activity: Arc<Activity>) -> Self {
        self.activity = activity;
        self
    }

    /// 設定信任的簽章公鑰（config.json 的 signing_keys）
    pub fn with_signing_keys(mut self, keys: Vec<String>) -> Self {
        self.signing_keys = keys;
        self
    }

    pub fn state(&self) -> &CommandsState {
        &self.state
    }

    fn save(&self) -> bool {
        match self.state.save(&self.dir) {
            Ok(()) => true,
            Err(e) => {
                tracing::error!(error = %e, "commands: saving state failed");
                false
            }
        }
    }

    fn set_result(&mut self, id: i64, r: CommandResult) {
        let e = self.state.entries.entry(id).or_default();
        e.result = Some(r);
        e.reported = false;
        self.save();
    }

    /// 送出結果；成功（或伺服器已沒有這筆、拒收）就標成已回報
    async fn report(&mut self, client: Option<&ServerClient>, id: i64, r: &CommandResult) -> bool {
        let Some(c) = client else {
            return false;
        };
        match c.command_result(id, r).await {
            Ok(()) => {}
            Err(ClientError::Rejected(code, msg)) => {
                tracing::warn!(id, code, msg, "commands: result rejected; giving up");
            }
            Err(e) => {
                tracing::warn!(id, error = %e, "commands: reporting result failed; will retry");
                return false;
            }
        }
        if let Some(e) = self.state.entries.get_mut(&id) {
            e.reported = true;
        }
        self.save();
        true
    }

    pub async fn pass(&mut self, w: &CommandWork) {
        let client = w
            .server
            .client()
            .map_err(|e| tracing::warn!(error = %format!("{e:#}"), "commands: no client"))
            .ok();
        for c in order(&w.commands) {
            match step(self.state.entries.get(&c.id)) {
                Step::Done => {}
                Step::Report(r) => {
                    self.report(client.as_ref(), c.id, &r).await;
                }
                Step::Interrupted => {
                    let r = failed(INTERRUPTED);
                    self.set_result(c.id, r.clone());
                    self.report(client.as_ref(), c.id, &r).await;
                }
                Step::Run => self.run(client.as_ref(), c).await,
            }
        }
        let before = self.state.clone();
        let ids: Vec<i64> = w.commands.iter().map(|c| c.id).collect();
        self.state.prune(&ids, time::OffsetDateTime::now_utc());
        if self.state != before {
            self.save();
        }
    }

    async fn run(&mut self, client: Option<&ServerClient>, c: &Command) {
        // 執行前先記錄：執行中被中斷（重開機、服務停止）時下一輪回報「執行中斷」，不重跑
        self.state.entries.insert(
            c.id,
            Entry {
                started_at: Some(time::OffsetDateTime::now_utc()),
                result: None,
                reported: false,
            },
        );
        // 記錄寫不進去就不執行：否則執行中斷後會重跑腳本或重複關機
        if !self.save() {
            let r = failed("無法寫入 Agent 狀態檔（磁碟已滿或被鎖住），未執行");
            if let Some(e) = self.state.entries.get_mut(&c.id) {
                e.result = Some(r.clone());
            }
            self.report(client, c.id, &r).await;
            return;
        }
        let r = match c.action {
            CommandAction::Collect => {
                self.host.collect_all().await;
                ok("已要求重新收集盤點")
            }
            CommandAction::Apply => {
                self.host.apply_now();
                ok("已要求立即套用派送與更新原則")
            }
            CommandAction::Reboot | CommandAction::Shutdown => {
                let args = self.host.shutdown_args(
                    c.action == CommandAction::Reboot,
                    c.delay_minutes.unwrap_or(10),
                );
                // 先回報再關機：關機後伺服器已經有結果；回報失敗仍關機，開機後補送
                let r = ok(format!("{} {args}", self.host.shutdown_label()));
                self.set_result(c.id, r.clone());
                self.report(client, c.id, &r).await;
                if let Err(e) = self.host.shutdown(&args).await {
                    let r = failed(format!("執行 {} 失敗：{e}", self.host.shutdown_label()));
                    self.set_result(c.id, r.clone());
                    self.report(client, c.id, &r).await;
                }
                return;
            }
            CommandAction::Script => {
                let _busy = self.activity.enter();
                self.script(c).await
            }
            CommandAction::Unknown => failed("不支援的指令"),
        };
        self.set_result(c.id, r.clone());
        self.report(client, c.id, &r).await;
    }

    async fn script(&mut self, c: &Command) -> CommandResult {
        if let Some(spec) = c
            .script
            .as_ref()
            .filter(|s| s.language != self.host.language())
        {
            return failed(format!(
                "這台電腦的作業系統不支援 {} 腳本，未執行",
                spec.language.as_str()
            ));
        }
        let Some(spec) = c.script.as_ref().filter(|s| verify_script(s)) else {
            return failed("腳本雜湊不符，未執行");
        };
        if !self.signing_keys.is_empty()
            && let Err(e) = protocol::signing::verify_script(&self.signing_keys, spec)
        {
            return failed(format!("這台電腦要求簽章：{e}，未執行"));
        }
        let dir = self.dir.join("scripts");
        let lang = self.host.language();
        let path = dir.join(script_file_name(lang, c.id));
        let write = std::fs::create_dir_all(&dir)
            .and_then(|_| std::fs::write(&path, script_body(lang, &spec.content)));
        if let Err(e) = write {
            return failed(format!("寫入腳本檔失敗：{e}"));
        }
        let minutes = spec.timeout_minutes.clamp(1, 120);
        let out = self
            .host
            .run_script(&path, Duration::from_secs(u64::from(minutes) * 60))
            .await;
        if let Err(e) = std::fs::remove_file(&path) {
            tracing::warn!(error = %e, path = %path.display(), "commands: removing script failed");
        }
        match out {
            Ok(RunOutput {
                result: RunResult::Exited(code),
                output,
            }) => CommandResult {
                status: if code == 0 {
                    CommandStatus::Succeeded
                } else {
                    CommandStatus::Failed
                },
                exit_code: Some(code),
                output,
            },
            Ok(RunOutput {
                result: RunResult::TimedOut,
                output,
            }) => failed(timeout_output(minutes, &output)),
            Err(e) => failed(format!("無法執行 {} 腳本：{e}", lang.as_str())),
        }
    }
}

/// 背景迴圈：指令清單變動時立刻處理，否則每 RECHECK 再處理一次（補送結果）
pub async fn run_command_worker<H: CommandHost>(
    mut worker: CommandWorker<H>,
    mut rx: watch::Receiver<Option<CommandWork>>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let work = rx.borrow_and_update().clone();
        if let Some(w) = &work {
            tokio::select! {
                _ = worker.pass(w) => {}
                _ = shutdown.changed() => return,
            }
        }
        tokio::select! {
            r = rx.changed() => if r.is_err() { return },
            _ = tokio::time::sleep(RECHECK) => {}
            _ = shutdown.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests_support {
    use super::*;
    use protocol::command::{ScriptLanguage, ScriptSpec};
    use std::sync::Mutex;

    /// language() 可指定的假 host；run_script 記下檔名與內容
    pub struct LangHost {
        pub lang: ScriptLanguage,
        pub ran: Mutex<Vec<(String, String)>>,
    }

    pub fn lang_host(lang: ScriptLanguage) -> Arc<LangHost> {
        Arc::new(LangHost {
            lang,
            ran: Mutex::new(vec![]),
        })
    }

    impl CommandHost for LangHost {
        fn language(&self) -> ScriptLanguage {
            self.lang
        }
        async fn collect_all(&self) {}
        fn apply_now(&self) {}
        async fn shutdown(&self, _args: &str) -> std::io::Result<()> {
            Ok(())
        }
        async fn run_script(&self, p: &Path, _: Duration) -> std::io::Result<RunOutput> {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            self.ran
                .lock()
                .unwrap()
                .push((name, std::fs::read_to_string(p)?));
            Ok(RunOutput {
                result: RunResult::Exited(0),
                output: String::new(),
            })
        }
    }

    pub fn script_cmd(lang: ScriptLanguage) -> Command {
        use sha2::Digest;
        Command {
            id: 7,
            action: CommandAction::Script,
            delay_minutes: None,
            script: Some(ScriptSpec {
                sha256: hex::encode(sha2::Sha256::digest(b"echo hi")),
                content: "echo hi".into(),
                timeout_minutes: 1,
                language: lang,
                signature: None,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::*;
    use super::*;
    use protocol::command::ScriptLanguage;
    use std::sync::Mutex;

    #[tokio::test]
    async fn foreign_language_script_fails_without_writing_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(LangHost {
            lang: ScriptLanguage::Sh,
            ran: Mutex::new(vec![]),
        });
        let mut w = CommandWorker::new(dir.path(), host.clone());
        let r = w.script(&script_cmd(ScriptLanguage::PowerShell)).await;
        assert_eq!(r.status, CommandStatus::Failed);
        assert_eq!(r.output, "這台電腦的作業系統不支援 powershell 腳本，未執行");
        assert!(host.ran.lock().unwrap().is_empty());
        assert!(!dir.path().join("scripts").exists());
    }

    #[tokio::test]
    async fn sh_script_is_written_without_bom() {
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(LangHost {
            lang: ScriptLanguage::Sh,
            ran: Mutex::new(vec![]),
        });
        let mut w = CommandWorker::new(dir.path(), host.clone());
        let r = w.script(&script_cmd(ScriptLanguage::Sh)).await;
        assert_eq!(r.status, CommandStatus::Succeeded, "{r:?}");
        assert_eq!(
            *host.ran.lock().unwrap(),
            vec![("7.sh".to_string(), "echo hi".to_string())]
        );
    }
}

#[cfg(test)]
mod signing_tests {
    use super::tests_support::*;
    use super::*;
    use protocol::command::ScriptLanguage;
    use protocol::signing::{Payload, encode_public_key, format_signature, key_id};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn keypair() -> (Ed25519KeyPair, String) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let k = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pk = encode_public_key(k.public_key().as_ref().try_into().unwrap());
        (k, pk)
    }

    fn signed(k: &Ed25519KeyPair, mut c: Command) -> Command {
        let spec = c.script.as_mut().unwrap();
        let raw: [u8; 32] = k.public_key().as_ref().try_into().unwrap();
        spec.signature = Some(format_signature(
            &key_id(&raw),
            k.sign(&Payload::script(spec).signed_bytes()).as_ref(),
        ));
        c
    }

    #[tokio::test]
    async fn enforced_worker_runs_only_validly_signed_scripts() {
        let dir = tempfile::tempdir().unwrap();
        let host = lang_host(ScriptLanguage::Sh);
        let (k, pk) = keypair();
        let mut w = CommandWorker::new(dir.path(), host.clone()).with_signing_keys(vec![pk]);

        let r = w.script(&script_cmd(ScriptLanguage::Sh)).await;
        assert_eq!(r.status, CommandStatus::Failed);
        assert_eq!(r.output, "這台電腦要求簽章：沒有簽章，未執行");

        // 簽章後改逾時：驗證失敗
        let mut tampered = signed(&k, script_cmd(ScriptLanguage::Sh));
        tampered.script.as_mut().unwrap().timeout_minutes = 99;
        let r = w.script(&tampered).await;
        assert_eq!(r.status, CommandStatus::Failed);
        assert!(r.output.contains("簽章驗證失敗"), "{}", r.output);

        // 不信任的金鑰
        let (other, _) = keypair();
        let r = w
            .script(&signed(&other, script_cmd(ScriptLanguage::Sh)))
            .await;
        assert!(r.output.contains("不在信任清單內"), "{}", r.output);
        assert!(host.ran.lock().unwrap().is_empty(), "以上都沒有執行");

        let r = w.script(&signed(&k, script_cmd(ScriptLanguage::Sh))).await;
        assert_eq!(r.status, CommandStatus::Succeeded, "{r:?}");
        assert_eq!(host.ran.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn without_keys_unsigned_scripts_still_run() {
        let dir = tempfile::tempdir().unwrap();
        let host = lang_host(ScriptLanguage::Sh);
        let mut w = CommandWorker::new(dir.path(), host.clone());
        let r = w.script(&script_cmd(ScriptLanguage::Sh)).await;
        assert_eq!(r.status, CommandStatus::Succeeded, "{r:?}");
    }
}
