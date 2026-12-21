//! 分點快取程式：就近提供派送套件給據點的端點。

pub mod auth;
pub mod central;
pub mod config;
pub mod fetch;
pub mod identity;
pub mod logfile;
pub mod run;
pub mod server;
#[cfg(windows)]
pub mod service;
pub mod snmp;
pub mod store;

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
