//! 全部元件共用的 TLS 加密套件：只在這裡選，要換的時候只改一處。

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// ring。rustls 0.23.48 起標示棄用，理由只是「不支援後量子演算法」，仍然維護中。
/// 替代的 aws-lc-rs 需要 C 編譯環境（含 musl 與 MSI 的建置），握手也會變大，
/// 要不要換另外評估。
#[allow(deprecated)]
pub fn provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// 給 `builder_with_provider` 用
pub fn shared_provider() -> Arc<CryptoProvider> {
    Arc::new(provider())
}

/// 設為整個程序的預設（reqwest 使用）；已經設定過時回 false
pub fn install_provider() -> bool {
    provider().install_default().is_ok()
}
