//! 自行 accept TLS，把用戶端憑證指紋放進 request extension 後交給 axum。

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use crate::netio::Counted;
use crate::tls_sessions::SessionStore;
use crate::traffic::{ConnTraffic, Traffic};

/// 連線層的防護：未帶憑證的連線也能進來（/v1/enroll），所以必須限制資源。
#[derive(Clone, Copy, Debug)]
pub struct ConnLimits {
    /// TLS 握手的最長時間
    pub handshake: Duration,
    /// 等待 HTTP 標頭的最長時間（防 slowloris）
    pub header_read: Duration,
    /// 單一連線的最長存活時間，到期後不再接受新的請求，Agent 重新連線即可。
    /// 正在傳送的回應（下載套件）不會被切斷，只要持續有進度（見 `min_progress`）
    pub max_lifetime: Duration,
    /// 超過 `max_lifetime` 後，每隔多久檢查一次傳送進度
    pub progress_check: Duration,
    /// 兩次檢查之間至少要送出的位元組數，不足就斷線（卡住的下載會佔住下載名額）
    pub min_progress: u64,
    /// 同時連線數上限；滿了就暫停 accept（背壓）
    pub max_conns: usize,
}

impl Default for ConnLimits {
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(10),
            header_read: Duration::from_secs(10),
            max_lifetime: Duration::from_secs(120),
            progress_check: Duration::from_secs(60),
            min_progress: 60 * 1024,
            max_conns: 10_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PeerCert {
    pub fingerprint: String,
}

/// 行程啟動時安裝的加密後端；沒有安裝是程式錯誤，直接 panic。
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let provider = rustls::crypto::CryptoProvider::get_default();
    provider.expect("crypto provider not installed").clone()
}

/// 用戶端憑證「可選」：/v1/enroll 不需要憑證，其他端點由 AuthedDevice 強制要求。
pub fn server_config(ca_dir: &Path) -> anyhow::Result<Arc<ServerConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(ca_dir.join("root.pem"))?)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
        .allow_unauthenticated()
        .build()?;
    let certs =
        CertificateDer::pem_file_iter(ca_dir.join("server.pem"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(ca_dir.join("server.key"))?;
    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    // 恢復的連線不會重新驗證憑證鏈；撤銷與到期由每個請求以指紋查資料庫把關
    cfg.session_storage = Arc::new(SessionStore::default());
    // Agent 每次連線用掉一張、換回一張，多發的不會用到
    cfg.send_tls13_tickets = 1;
    Ok(Arc::new(cfg))
}

/// 管理網頁用：只提供伺服器憑證，不要求用戶端憑證。
pub fn web_server_config(ca_dir: &Path) -> anyhow::Result<Arc<ServerConfig>> {
    let certs =
        CertificateDer::pem_file_iter(ca_dir.join("server.pem"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(ca_dir.join("server.key"))?;
    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

pub async fn serve_mtls(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    app: Router,
    limits: ConnLimits,
) -> anyhow::Result<()> {
    serve_counted(listener, config, app, limits, None).await
}

/// 同 [`serve_mtls`]；有 `traffic` 時每個請求都帶著所屬連線的 [`ConnTraffic`]
pub async fn serve_counted(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    app: Router,
    limits: ConnLimits,
    traffic: Option<Arc<Traffic>>,
) -> anyhow::Result<()> {
    let acceptor = TlsAcceptor::from(config);
    let slots = Arc::new(Semaphore::new(limits.max_conns));
    loop {
        let permit = slots.clone().acquire_owned().await?;
        let (tcp, remote): (_, SocketAddr) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                // EMFILE、ECONNABORTED 等暫時性錯誤不應讓整個服務結束
                tracing::warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        let traffic = traffic.clone();
        tokio::spawn(async move {
            let _permit = permit;
            // 握手後的票證與回應是兩次小量寫入：不關掉 Nagle，回應會等對方的延遲確認（約 40 毫秒）
            let _ = tcp.set_nodelay(true);
            let (tcp, count) = Counted::new(tcp);
            let tls = match tokio::time::timeout(limits.handshake, acceptor.accept(tcp)).await {
                Ok(Ok(s)) => s,
                _ => return,
            };
            let peer = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| PeerCert {
                    fingerprint: crate::ca::fingerprint(c),
                });
            let authed = peer.is_some();
            let conn_traffic = traffic.map(|t| {
                let fp = peer.as_ref().map(|p| p.fingerprint.clone());
                ConnTraffic::new(t, count.clone(), fp, remote.ip())
            });
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                req.extensions_mut().insert(ConnectInfo(remote));
                if let Some(p) = &peer {
                    req.extensions_mut().insert(p.clone());
                }
                if let Some(t) = &conn_traffic {
                    req.extensions_mut().insert(t.clone());
                }
                app.clone().oneshot(req)
            });
            // 只用 HTTP/1.1：Agent 請求量小，且 auto 版本偵測會無限期等待第一個位元組
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_read)
                .serve_connection(TokioIo::new(tls), svc);
            let mut conn = std::pin::pin!(conn);
            if tokio::time::timeout(limits.max_lifetime, conn.as_mut())
                .await
                .is_ok()
            {
                return;
            }
            // 處理中的請求做完就關閉。帶憑證的連線收到的也算進度（慢速據點上傳）；
            // 其他只看送出的量，慢慢送請求內容的連線（slowloris）才會被切斷
            conn.as_mut().graceful_shutdown();
            let progress = || count.sent() + if authed { count.received() } else { 0 };
            let mut last = progress();
            while tokio::time::timeout(limits.progress_check, conn.as_mut())
                .await
                .is_err()
            {
                let now = progress();
                if now - last < limits.min_progress {
                    return;
                }
                last = now;
            }
        });
    }
}
