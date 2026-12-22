//! 與伺服器通訊：只信任 root.pem、HTTP/1.1、區段上傳一律 gzip。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use protocol::deploy::{DeployResult, PackageSpec};
use protocol::{
    CheckinRequest, CheckinResponse, EnrollRequest, EnrollResponse, InventoryUpload, RenewRequest,
    RenewResponse,
};
use reqwest::{StatusCode, header};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::link::{LinkCounters, Outcome};
use crate::tls::TlsSessions;

pub const REQUEST_TIMEOUT: Duration =
    Duration::from_secs(protocol::MIN_REQUEST_TIMEOUT_SECS as u64);
/// 建立連線的上限：封包被丟棄時不必等到整個請求逾時（中央與快取都套用）
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// 下載套件時兩次收到資料之間最長可以閒置多久（大檔案在慢速線路上總時間可以很長）
pub const DOWNLOAD_IDLE: Duration = Duration::from_secs(2 * 60);
/// 下載的總時間上限（只為了不讓連線永遠掛著）
pub const DOWNLOAD_MAX: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    /// 伺服器忙碌（503／429）：依 Retry-After 稍後再試
    #[error("server busy")]
    Retry(Option<Duration>),
    /// 連不上、逾時、中斷或 503 以外的 5xx
    #[error("server unreachable")]
    Unreachable,
    #[error("unauthorized")]
    Unauthorized,
    /// 分點快取拒絕（這台不被允許下載這個套件）
    #[error("下載被拒（這台已不在派送範圍內）")]
    Forbidden,
    #[error("伺服器上找不到套件檔案（或這台已不在派送範圍內）")]
    NotFound,
    #[error("下載的檔案大小或 SHA-256 與伺服器提供的不符")]
    Mismatch,
    #[error("寫入套件檔案失敗：{0}")]
    Io(#[from] std::io::Error),
}

/// 下載中的暫存檔：中途失敗或不符時刪除
struct Partial {
    path: PathBuf,
    keep: bool,
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn retry_after_of(headers: &header::HeaderMap) -> Option<Duration> {
    headers
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(retry_after)
}

/// 伺服器給的 Retry-After 夾在這個範圍：0 會讓 Agent 空轉，極大值會讓它失聯。
pub const RETRY_AFTER_MIN: Duration = Duration::from_secs(10);
pub const RETRY_AFTER_MAX: Duration = Duration::from_secs(30 * 60);

/// 伺服器拒絕的是這份內容本身（格式、大小、驗證）：同一份內容不再重送。
/// 其他錯誤碼都當成暫時問題，之後再試。
pub fn is_payload_rejection(code: u16) -> bool {
    matches!(code, 400 | 413 | 415 | 422)
}

pub fn retry_after(secs: u64) -> Duration {
    Duration::from_secs(secs).clamp(RETRY_AFTER_MIN, RETRY_AFTER_MAX)
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("server busy or unreachable")]
    Retry(Option<Duration>),
    #[error("unauthorized")]
    Unauthorized,
    #[error("rejected by server ({0}): {1}")]
    Rejected(u16, String),
}

impl From<reqwest::Error> for ClientError {
    fn from(e: reqwest::Error) -> Self {
        // 保留完整原因（TLS 驗證失敗、連線被拒…），服務模式只記錄 INFO 以上
        tracing::warn!(error = ?e, "request failed");
        ClientError::Retry(None)
    }
}

/// 連到伺服器需要的一切；報到後交給各個背景工作
#[derive(Clone)]
pub struct Connection {
    pub url: String,
    pub root_pem: String,
    /// 憑證鏈加私鑰；還沒註冊時沒有
    pub identity_pem: Option<String>,
    /// 連線品質計數；連到分點快取時沒有（只統計到中央的線路）
    pub link: Option<Arc<LinkCounters>>,
    /// 共用的 TLS 工作階段
    pub tls: Arc<TlsSessions>,
    /// 一般請求的逾時：預設 [`REQUEST_TIMEOUT`]，據點可以放寬
    pub timeout: Duration,
}

/// 不印出私鑰
impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("url", &self.url)
            .field("identity", &self.identity_pem.is_some())
            .finish_non_exhaustive()
    }
}

impl Connection {
    pub fn client(&self) -> anyhow::Result<ServerClient> {
        let mut c = ServerClient::with_timeout(
            &self.url,
            self.tls
                .config(&self.root_pem, self.identity_pem.as_deref())?,
            self.timeout,
        )?;
        c.link = self.link.clone();
        Ok(c)
    }

    /// 同一個身分連到據點的分點快取
    pub fn to_cache(&self, url: &str) -> Connection {
        Connection {
            url: url.to_string(),
            link: None,
            ..self.clone()
        }
    }
}

pub struct ServerClient {
    http: reqwest::Client,
    base: String,
    link: Option<Arc<LinkCounters>>,
}

/// 已讀完的回應
struct Reply {
    status: StatusCode,
    retry_after: Option<Duration>,
    body: Vec<u8>,
}

impl Reply {
    fn into_error(self) -> ClientError {
        match self.status {
            StatusCode::UNAUTHORIZED => ClientError::Unauthorized,
            s if is_payload_rejection(s.as_u16()) => {
                ClientError::Rejected(s.as_u16(), String::from_utf8_lossy(&self.body).into_owned())
            }
            _ => ClientError::Retry(self.retry_after),
        }
    }

    fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, ClientError> {
        serde_json::from_slice(&self.body).map_err(|e| {
            tracing::warn!(error = %e, "unexpected response from server");
            ClientError::Retry(None)
        })
    }
}

/// 伺服器指定的逾時；沒有就用預設，超出範圍夾限
pub fn request_timeout(secs: Option<u32>) -> Duration {
    secs.map_or(REQUEST_TIMEOUT, |s| {
        let s = s.clamp(
            protocol::MIN_REQUEST_TIMEOUT_SECS,
            protocol::MAX_REQUEST_TIMEOUT_SECS,
        );
        Duration::from_secs(s.into())
    })
}

fn answered(status: StatusCode, took: Option<Duration>) -> Outcome {
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        Outcome::Busy
    } else {
        Outcome::Answered(took)
    }
}

impl ServerClient {
    /// 不與其他用戶端共用 TLS 工作階段；Agent 用 [`Connection::client`]
    pub fn new(base: &str, root_pem: &str, identity_pem: Option<String>) -> anyhow::Result<Self> {
        let tls = TlsSessions::default().config(root_pem, identity_pem.as_deref())?;
        Self::with_timeout(base, tls, REQUEST_TIMEOUT)
    }

    fn with_timeout(
        base: &str,
        tls: rustls::ClientConfig,
        timeout: Duration,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .http1_only()
            .timeout(timeout)
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(concat!("endpoint-agent/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_string(),
            link: None,
        })
    }

    fn record(&self, o: Outcome) {
        if let Some(l) = &self.link {
            l.record(o);
        }
    }

    /// 送出請求並讀完回應，記錄連線品質
    async fn exchange(&self, rb: reqwest::RequestBuilder) -> Result<Reply, ClientError> {
        let start = Instant::now();
        let r = async {
            let mut resp = rb.send().await?;
            let mut body = Vec::new();
            while let Some(c) = resp.chunk().await? {
                body.extend_from_slice(&c);
            }
            Ok::<_, reqwest::Error>(Reply {
                status: resp.status(),
                retry_after: retry_after_of(resp.headers()),
                body,
            })
        }
        .await;
        self.record(match &r {
            Ok(r) => answered(r.status, Some(start.elapsed())),
            Err(e) => Outcome::of_error(e),
        });
        Ok(r?)
    }

    async fn send(&self, rb: reqwest::RequestBuilder) -> Result<Reply, ClientError> {
        let r = self.exchange(rb).await?;
        if r.status.is_success() {
            Ok(r)
        } else {
            Err(r.into_error())
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub async fn enroll(&self, req: &EnrollRequest) -> Result<EnrollResponse, ClientError> {
        self.send(self.http.post(self.url("/v1/enroll")).json(req))
            .await?
            .json()
    }

    pub async fn checkin(&self, req: &CheckinRequest) -> Result<CheckinResponse, ClientError> {
        self.send(self.http.post(self.url("/v1/checkin")).json(req))
            .await?
            .json()
    }

    /// 立即上傳事件（伺服器在報到回應宣告 `supports_event_push` 後才用）
    pub async fn push_events(
        &self,
        up: &protocol::EventsUpload,
    ) -> Result<protocol::EventsAck, ClientError> {
        self.send(self.http.post(self.url("/v1/events")).json(up))
            .await?
            .json()
    }

    pub async fn renew(&self, req: &RenewRequest) -> Result<RenewResponse, ClientError> {
        self.send(self.http.post(self.url("/v1/renew")).json(req))
            .await?
            .json()
    }

    /// 下載套件到 dest：邊寫邊算雜湊，大小或 SHA-256 不符時刪檔並回 Mismatch。
    pub async fn download(&self, pkg: &PackageSpec, dest: &Path) -> Result<(), DownloadError> {
        let part = Partial {
            path: dest.with_extension("part"),
            keep: false,
        };
        let mut f = tokio::fs::File::create(&part.path).await?;
        self.fetch(pkg, Some(&mut f)).await?;
        f.flush().await?;
        drop(f);
        tokio::fs::rename(&part.path, dest).await?;
        Ok(())
    }

    /// 只下載並驗證大小與 SHA-256，不寫檔（負載測試用）
    pub async fn verify_package(&self, pkg: &PackageSpec) -> Result<(), DownloadError> {
        self.fetch(pkg, None).await
    }

    /// 串流下載並驗證；有 sink 時同時寫入
    async fn fetch(
        &self,
        pkg: &PackageSpec,
        mut sink: Option<&mut tokio::fs::File>,
    ) -> Result<(), DownloadError> {
        let url = self.url(&format!("/v1/packages/{}/content", pkg.id));
        let send = self.http.get(url).timeout(DOWNLOAD_MAX).send();
        let mut resp = match tokio::time::timeout(DOWNLOAD_IDLE, send).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                self.record(Outcome::of_error(&e));
                tracing::warn!(error = ?e, "package download failed");
                return Err(DownloadError::Unreachable);
            }
            Err(_) => {
                self.record(Outcome::TimedOut);
                tracing::warn!("package download: no response");
                return Err(DownloadError::Unreachable);
            }
        };
        if resp.status() != StatusCode::OK {
            self.record(answered(resp.status(), None));
        }
        match resp.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(DownloadError::NotFound),
            StatusCode::UNAUTHORIZED => return Err(DownloadError::Unauthorized),
            StatusCode::FORBIDDEN => return Err(DownloadError::Forbidden),
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::TOO_MANY_REQUESTS => {
                return Err(DownloadError::Retry(retry_after_of(resp.headers())));
            }
            s => {
                tracing::warn!(status = %s, "package download: unexpected status");
                return Err(DownloadError::Unreachable);
            }
        }
        let mut hasher = Sha256::new();
        let mut size: u64 = 0;
        loop {
            let chunk = match tokio::time::timeout(DOWNLOAD_IDLE, resp.chunk()).await {
                Ok(Ok(Some(c))) => c,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    self.record(Outcome::of_error(&e));
                    tracing::warn!(error = ?e, "package download interrupted");
                    return Err(DownloadError::Unreachable);
                }
                Err(_) => {
                    self.record(Outcome::TimedOut);
                    tracing::warn!("package download stalled");
                    return Err(DownloadError::Unreachable);
                }
            };
            size += chunk.len() as u64;
            if size > pkg.size {
                return Err(DownloadError::Mismatch);
            }
            hasher.update(&chunk);
            if let Some(f) = sink.as_deref_mut() {
                f.write_all(&chunk).await?;
            }
        }
        self.record(Outcome::Answered(None));
        if size != pkg.size || !hex::encode(hasher.finalize()).eq_ignore_ascii_case(&pkg.sha256) {
            return Err(DownloadError::Mismatch);
        }
        Ok(())
    }

    /// 回報派送結果；404（派送已刪除）也算完成
    pub async fn report(&self, deployment_id: i64, r: &DeployResult) -> Result<(), ClientError> {
        self.post_result(&format!("/v1/deployments/{deployment_id}/result"), r)
            .await
    }

    pub async fn update_status(
        &self,
        s: &protocol::update::UpdateStatus,
    ) -> Result<(), ClientError> {
        self.send(self.http.put(self.url("/v1/update-status")).json(s))
            .await?;
        Ok(())
    }

    /// 回報指令結果；404（伺服器已沒有這筆）也算完成
    pub async fn command_result(
        &self,
        id: i64,
        r: &protocol::command::CommandResult,
    ) -> Result<(), ClientError> {
        self.post_result(&format!("/v1/commands/{id}/result"), r)
            .await
    }

    /// 送出結果；404（伺服器已沒有這筆）視為完成，不再重送
    async fn post_result(
        &self,
        path: &str,
        body: &impl serde::Serialize,
    ) -> Result<(), ClientError> {
        let r = self
            .exchange(self.http.post(self.url(path)).json(body))
            .await?;
        if r.status.is_success() || r.status == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(r.into_error())
        }
    }

    pub async fn upload(&self, up: &InventoryUpload) -> Result<(), ClientError> {
        let json = serde_json::to_vec(up).expect("upload serializes");
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&json).expect("write to Vec");
        let body = gz.finish().expect("gzip to Vec");
        let url = self.url(&format!("/v1/inventory/{}", up.payload.section().as_str()));
        self.send(
            self.http
                .put(url)
                .header(header::CONTENT_ENCODING, "gzip")
                .header(header::CONTENT_TYPE, "application/json")
                .body(body),
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_timeout_is_clamped() {
        let secs = |v| request_timeout(v).as_secs();
        assert_eq!((secs(None), secs(Some(180))), (60, 180));
        assert_eq!((secs(Some(0)), secs(Some(u32::MAX))), (60, 600));
    }

    /// 只有「內容本身有問題」的 4xx 才記為被拒（同一份內容不再重送）；
    /// 其他 4xx（404、409、403…）多半是伺服器暫時狀態或版本差異，之後再試。
    #[test]
    fn only_payload_errors_are_permanent_rejections() {
        for code in [400, 413, 415, 422] {
            assert!(is_payload_rejection(code), "{code}");
        }
        for code in [403, 404, 405, 408, 409, 410] {
            assert!(!is_payload_rejection(code), "{code}");
        }
    }

    #[test]
    fn retry_after_is_clamped() {
        assert_eq!(retry_after(0), RETRY_AFTER_MIN);
        assert_eq!(retry_after(120), Duration::from_secs(120));
        assert_eq!(retry_after(u64::MAX), RETRY_AFTER_MAX);
    }
}
