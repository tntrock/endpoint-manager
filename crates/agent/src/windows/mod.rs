//! Windows 專屬：收集、登錄檔監聽、事件檢視器、服務。

pub mod accounts;
pub mod collect;
pub mod commands;
pub mod eventlog;
pub mod exposure;
pub mod install;
pub mod netnotify;
pub mod network;
pub mod oslog;
pub mod permissions;
pub mod registry;
pub mod regwatch;
pub mod secdir;
pub mod security;
pub mod service;
pub mod shares;
pub mod vms;
pub mod wupolicy;

use std::path::{Path, PathBuf};

use tokio::sync::{mpsc, watch};
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, SetPriorityClass,
};

use crate::agent::{Agent, run_agent};
use crate::commands::worker::{CommandWorker, run_command_worker};
use crate::deploy::worker::{ProcessRunner, Worker, run_worker};
use crate::updates::worker::{UpdateWorker, run_update_worker};

pub fn agent_dir() -> PathBuf {
    std::env::var_os("EM_AGENT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\EndpointManager"))
}

/// 以低優先權執行，避免完整盤點影響使用者。
fn lower_priority() {
    unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) };
}

pub async fn run(dir: &Path, shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
    lower_priority();
    // 只在啟動時讀：設定改變要重新啟動服務（安裝程式會重新啟動）
    let signing_keys = crate::config::AgentConfig::load(dir)?.signing_keys;
    let (deploy_tx, deploy_rx) = watch::channel(None);
    let (updates_tx, updates_rx) = watch::channel(None);
    let (commands_tx, commands_rx) = watch::channel(None);
    let (maintenance_tx, maintenance_rx) = watch::channel(None);
    let agent = Agent::new(dir, collect::WindowsCollector)?
        .with_deploy(deploy_tx)
        .with_updates(updates_tx)
        .with_commands(commands_tx)
        .with_maintenance(maintenance_tx);
    let activity = std::sync::Arc::new(crate::reboot::Activity::default());
    let deploy_nudge = std::sync::Arc::new(tokio::sync::Notify::new());
    let updates_nudge = std::sync::Arc::new(tokio::sync::Notify::new());
    // 有界：登錄檔大量變動時多餘的觸發直接丟棄（排程本來就會合併同一區段）
    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(run_update_worker(
        UpdateWorker::new(
            dir,
            std::sync::Arc::new(collect::WindowsCollector),
            std::sync::Arc::new(wupolicy::RegistryHost::machine()),
        ),
        updates_rx,
        shutdown.clone(),
        updates_nudge.clone(),
    ));
    tokio::spawn(run_worker(
        Worker::new(
            dir,
            std::sync::Arc::new(collect::WindowsCollector),
            ProcessRunner,
        )
        .with_signing_keys(signing_keys.clone())
        .with_activity(activity.clone()),
        deploy_rx,
        shutdown.clone(),
        deploy_nudge.clone(),
    ));
    let host = std::sync::Arc::new(commands::WindowsHost {
        triggers: tx.clone(),
        nudges: vec![deploy_nudge, updates_nudge],
    });
    tokio::spawn(crate::reboot::run(
        crate::reboot::RebootWorker::new(
            dir,
            std::sync::Arc::new(collect::WindowsCollector),
            std::sync::Arc::new(wupolicy::RegistryHost::machine()),
            host.clone(),
            activity.clone(),
            agent.journal(),
        ),
        maintenance_rx,
        shutdown.clone(),
    ));
    tokio::spawn(run_command_worker(
        CommandWorker::new(dir, host)
            .with_signing_keys(signing_keys)
            .with_activity(activity),
        commands_rx,
        shutdown.clone(),
    ));
    regwatch::watch_software(tx.clone());
    // 位址變更通知喚醒，另外每 5 分鐘讀一次補上只改路由的情況
    let (wake_tx, wake_rx) = mpsc::channel(1);
    netnotify::watch_addresses(wake_tx);
    tokio::spawn(crate::netwatch::run(
        agent.collector(),
        agent.journal(),
        tx.clone(),
        wake_rx,
        std::time::Duration::from_secs(300),
        shutdown.clone(),
    ));
    regwatch::watch_patches(tx);
    tokio::spawn(crate::eventpush::run(
        agent.journal(),
        agent.push_target(),
        shutdown.clone(),
    ));
    crate::lifecycle::begin(dir, &agent, shutdown.clone()).await;
    tokio::spawn(oslog::run(
        dir.to_path_buf(),
        agent.journal(),
        shutdown.clone(),
    ));
    let (journal, target, stopped) = (agent.journal(), agent.push_target(), shutdown.clone());
    run_agent(agent, shutdown, rx).await;
    crate::lifecycle::end(dir, &journal, &target, *stopped.borrow()).await;
    Ok(())
}

/// 開發／除錯用：在主控台執行，Ctrl+C 結束；不變更目錄 ACL。
/// 必須以 EM_AGENT_DIR 指定目錄：預設目錄繼承 ProgramData 權限（Users 可讀），私鑰會外洩。
pub fn run_console() -> anyhow::Result<()> {
    let dir = std::env::var_os("EM_AGENT_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "console mode requires EM_AGENT_DIR (use `service` for the default directory)"
            )
        })?;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env().add_directive("info".parse()?),
        )
        .init();
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
        });
        run(&dir, rx).await
    })
}
