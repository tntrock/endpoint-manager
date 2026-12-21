//! Endpoint Manager Windows Agent。

pub mod agent;
pub mod backoff;
pub mod client;
pub mod collector;
pub mod commands;
pub mod config;
pub mod deploy;
pub mod eventpush;
pub mod exposure;
pub mod journal;
pub mod lifecycle;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod linux_parse;
pub mod netwatch;
pub mod network;
pub mod oslog;
pub mod permissions;
pub mod regvalue;
pub mod sanitize;
pub mod schedule;
pub mod serde_util;
pub mod shares;
pub mod software;
pub mod state;
pub mod updates;
pub mod vms;
#[cfg(windows)]
pub mod windows;

/// 安裝 ring 作為行程的 TLS 加密後端；已安裝過則回傳錯誤。
///
/// rustls 將 ring 的 `default_provider` 標為 deprecated，是因為它沒有後量子演算法。
/// 專案目前統一使用 ring，所以集中在這裡允許；改用其他後端時也只需要改這裡。
#[allow(deprecated)]
pub fn install_crypto_provider() -> anyhow::Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("crypto provider already installed"))
}
