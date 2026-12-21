mod common;

use std::sync::Arc;
use std::time::Duration;

use common::TestServer;
use endpoint_server::tls::ConnLimits;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use sqlx::PgPool;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// 完成 TLS 握手後什麼都不送（slowloris），伺服器必須主動斷線。
#[sqlx::test(migrations = false)]
async fn idle_unauthenticated_connection_is_closed(pool: PgPool) {
    let limits = ConnLimits {
        header_read: Duration::from_secs(1),
        ..ConnLimits::default()
    };
    let s = TestServer::start_with(pool, limits).await;

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(s.root_pem.as_bytes()).unwrap())
        .unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::CryptoProvider::get_default()
            .unwrap()
            .clone(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(s.addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();

    let mut buf = [0u8; 64];
    let r = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await;
    assert!(
        matches!(r, Ok(Ok(0)) | Ok(Err(_))),
        "server should close the idle connection, got {r:?}"
    );
}

/// 啟動只有一個下載路由的伺服器：每 100 毫秒送 64 KB，共 `chunks` 塊
async fn slow_download_server(chunks: usize, limits: ConnLimits) -> (std::net::SocketAddr, String) {
    #[allow(deprecated)] // ring 沒有後量子演算法，專案目前統一使用 ring
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    endpoint_server::ca::init_ca(dir.path(), vec!["localhost".into()]).unwrap();
    let root = std::fs::read_to_string(dir.path().join("root.pem")).unwrap();
    let body = move || async move {
        axum::body::Body::from_stream(futures_util::stream::unfold(0, move |i| async move {
            if i == chunks {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some((Ok::<_, std::io::Error>(vec![7u8; 64 * 1024]), i + 1))
        }))
    };
    let app = axum::Router::new().route("/file", axum::routing::get(body));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = endpoint_server::tls::server_config(dir.path()).unwrap();
    tokio::spawn(endpoint_server::tls::serve_mtls(listener, cfg, app, limits));
    (addr, root)
}

fn plain_client(addr: std::net::SocketAddr, root: &str) -> reqwest::Client {
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(root.as_bytes()).unwrap()])
        .resolve("localhost", addr)
        .build()
        .unwrap()
}

/// 下載時間超過連線的最長存活時間時，持續有進度就不能切斷：
/// 沒有續傳，切斷的話慢速據點永遠下載不完大的套件。
#[tokio::test]
async fn slow_download_outlives_connection_lifetime() {
    let limits = ConnLimits {
        max_lifetime: Duration::from_millis(300),
        progress_check: Duration::from_millis(500),
        min_progress: 1024,
        ..ConnLimits::default()
    };
    let (addr, root) = slow_download_server(20, limits).await;
    let r = plain_client(addr, &root)
        .get(format!("https://localhost:{}/file", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.bytes().await.unwrap().len(), 20 * 64 * 1024);
}

/// 用戶端不讀了：不能一直佔住連線（與下載名額）
#[tokio::test]
async fn stalled_download_is_closed() {
    let limits = ConnLimits {
        max_lifetime: Duration::from_millis(300),
        progress_check: Duration::from_millis(500),
        min_progress: 1024,
        ..ConnLimits::default()
    };
    // 遠大於兩端的 TCP 緩衝區，伺服器一定會停在寫入
    let (addr, root) = slow_download_server(100_000, limits).await;
    let mut r = plain_client(addr, &root)
        .get(format!("https://localhost:{}/file", addr.port()))
        .send()
        .await
        .unwrap();
    r.chunk().await.unwrap();
    tokio::time::sleep(Duration::from_secs(15)).await;
    let drained = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(_)) = r.chunk().await {}
    });
    assert!(drained.await.is_ok(), "stalled connection is still open");
}

/// 帶憑證的慢速上傳超過連線的最長存活時間：據點放寬請求逾時才有用。沒有憑證的照樣切斷
#[sqlx::test(migrations = false)]
async fn slow_upload_needs_a_certificate_to_outlive_the_connection(pool: PgPool) {
    let limits = ConnLimits {
        max_lifetime: Duration::from_millis(300),
        progress_check: Duration::from_millis(500),
        min_progress: 1024,
        ..ConnLimits::default()
    };
    let s = TestServer::start_with(pool, limits).await;
    let tok = s.create_token(1).await;
    let a = s.enroll_ok(&tok, None, None).await;
    let upload = |c: reqwest::Client| {
        let body = reqwest::Body::wrap_stream(futures_util::stream::unfold(0, |i| async move {
            if i == 20 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            Some((Ok::<_, std::io::Error>(vec![b' '; 4096]), i + 1))
        }));
        let rb = c.post(s.url("/v1/enroll"));
        rb.header("content-type", "application/json")
            .body(body)
            .send()
    };
    // 內容是空白，解析失敗回 4xx：重點是連線有撐到讀完
    let r = upload(s.client(Some(&a))).await.unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    assert!(upload(s.client(None)).await.is_err());
}
