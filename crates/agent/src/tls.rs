//! 連到中央與分點快取的 TLS 設定，在各個工作與每次報到之間共用。
//!
//! 每次報到仍然開新的連線，但重用上次的 TLS 工作階段：不必再互傳憑證鏈，
//! 報到流量約減半。伺服器不認得工作階段時（例如重新啟動過），rustls 會自動做完整握手。

use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Context;
use rustls::client::Resumption;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

/// 恢復工作階段時不會重新驗證伺服器憑證，所以至少每天做一次完整握手
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// 記住的工作階段（rustls 每台伺服器 8 筆，約 4 台：中央與分點快取）
const SESSIONS: usize = 32;

struct Shared {
    root_pem: String,
    identity_pem: Option<String>,
    built: Instant,
    config: ClientConfig,
}

/// 身分、根憑證改變或超過 [`MAX_AGE`] 時才重建設定；重建後工作階段全部作廢，
/// 換發的憑證才會真的送到伺服器
#[derive(Default)]
pub struct TlsSessions(Mutex<Option<Shared>>);

impl TlsSessions {
    pub fn config(
        &self,
        root_pem: &str,
        identity_pem: Option<&str>,
    ) -> anyhow::Result<ClientConfig> {
        self.config_at(root_pem, identity_pem, Instant::now())
    }

    fn config_at(
        &self,
        root_pem: &str,
        identity_pem: Option<&str>,
        now: Instant,
    ) -> anyhow::Result<ClientConfig> {
        let mut shared = self.0.lock().expect("tls lock");
        if let Some(s) = shared.as_ref()
            && s.root_pem == root_pem
            && s.identity_pem.as_deref() == identity_pem
            && now.saturating_duration_since(s.built) < MAX_AGE
        {
            // 複製的設定共用同一份工作階段
            return Ok(s.config.clone());
        }
        let config = build(root_pem, identity_pem)?;
        *shared = Some(Shared {
            root_pem: root_pem.to_string(),
            identity_pem: identity_pem.map(str::to_string),
            built: now,
            config: config.clone(),
        });
        Ok(config)
    }
}

/// 只信任 root.pem；有身分時帶用戶端憑證
fn build(root_pem: &str, identity_pem: Option<&str>) -> anyhow::Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(root_pem.as_bytes()) {
        roots.add(c.context("parsing root.pem")?)?;
    }
    let provider = rustls::crypto::CryptoProvider::get_default()
        .context("crypto provider not installed")?
        .clone();
    let b = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots);
    let mut config = match identity_pem {
        Some(pem) => {
            let chain = CertificateDer::pem_slice_iter(pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .context("parsing device certificate")?;
            let key =
                PrivateKeyDer::from_pem_slice(pem.as_bytes()).context("parsing device key")?;
            b.with_client_auth_cert(chain, key)?
        }
        None => b.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::in_memory_sessions(SESSIONS);
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        format!("{}{}", cert.pem(), key.serialize_pem())
    }

    #[test]
    fn config_is_rebuilt_only_when_needed() {
        #[allow(deprecated)] // ring 沒有後量子演算法，專案目前統一使用 ring
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (root, a, b) = (identity(), identity(), identity());
        let s = TlsSessions::default();
        let t = Instant::now();
        let built = || s.0.lock().unwrap().as_ref().unwrap().built;
        let secs = |n| t + Duration::from_secs(n);

        s.config_at(&root, Some(&a), t).unwrap();
        s.config_at(&root, Some(&a), secs(60)).unwrap();
        assert_eq!(built(), t, "沿用");
        s.config_at(&root, Some(&b), secs(120)).unwrap();
        assert_eq!(built(), secs(120), "憑證換發");
        s.config_at(&b, Some(&b), secs(180)).unwrap();
        assert_eq!(built(), secs(180), "根憑證改變");
        s.config_at(&b, Some(&b), secs(180) + MAX_AGE).unwrap();
        assert_eq!(built(), secs(180) + MAX_AGE, "每天重新驗證");

        assert!(s.config_at(&root, Some("garbage"), t).is_err());
    }
}
