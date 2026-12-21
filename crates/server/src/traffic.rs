//! 依據點量測 Agent API 的流量（據點流量規格 §2–§4）。
//!
//! 每條連線一個 [`ConnTraffic`]：內容位元組由 [`track`] 包裝的 body 計算，連線實際收送的
//! 位元組由 [`crate::netio::Counted`] 計算，兩者的差是連線成本（TLS 握手與加密、HTTP 標頭）。
//! [`Traffic`] 在記憶體以 5 分鐘為一格彙整，每格結束後寫入資料庫。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use hyper::body::{Frame, SizeHint};
use protocol::LinkStats;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::AppState;
use crate::netio::ByteCount;

/// 未對應據點
pub const UNMAPPED: i64 = 0;
/// 一格的秒數
pub const SLOT_SECS: i64 = 300;
/// 寫不進資料庫時最多保留幾格（1 小時）
const MAX_PENDING: usize = 12;
/// 大檔案每傳這麼多就先計入一次，不等連線結束
const REPORT_EVERY: u64 = 1024 * 1024;
/// 檢查有沒有結束的格要寫入的間隔
pub const FLUSH_EVERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Checkin,
    Inventory,
    Events,
    Results,
    Package,
    CachePackage,
    Cache,
    Other,
    Overhead,
}

impl Kind {
    pub const ALL: [Kind; 9] = [
        Kind::Checkin,
        Kind::Inventory,
        Kind::Events,
        Kind::Results,
        Kind::Package,
        Kind::CachePackage,
        Kind::Cache,
        Kind::Other,
        Kind::Overhead,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Checkin => "checkin",
            Kind::Inventory => "inventory",
            Kind::Events => "events",
            Kind::Results => "results",
            Kind::Package => "package",
            Kind::CachePackage => "cache_package",
            Kind::Cache => "cache",
            Kind::Other => "other",
            Kind::Overhead => "overhead",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Checkin => "報到",
            Kind::Inventory => "盤點",
            Kind::Events => "事件",
            Kind::Results => "執行結果",
            Kind::Package => "端點下載套件",
            Kind::CachePackage => "快取下載套件",
            Kind::Cache => "快取通訊",
            Kind::Other => "其他",
            Kind::Overhead => "連線成本",
        }
    }

    /// 回報流量：分點中繼有機會減少的部分
    pub fn is_report(self) -> bool {
        !matches!(self, Kind::Package | Kind::CachePackage | Kind::Cache)
    }
}

/// 路由樣板對應的類別；`/healthz` 不計，回 None。
/// 新增 Agent API 路由時要在這裡分類，否則測試（debug 建置）會失敗
fn kind_of(route: Option<&str>) -> Option<Kind> {
    let Some(route) = route else {
        return Some(Kind::Other); // 不存在的路徑
    };
    Some(match route {
        "/healthz" => return None,
        "/v1/checkin" => Kind::Checkin,
        "/v1/inventory/{section}" | "/v1/update-status" => Kind::Inventory,
        "/v1/events" => Kind::Events,
        "/v1/deployments/{id}/result" | "/v1/commands/{id}/result" => Kind::Results,
        "/v1/packages/{id}/content" => Kind::Package,
        "/v1/cache/packages/{id}/content" => Kind::CachePackage,
        r if r.starts_with("/v1/cache/") => Kind::Cache,
        "/v1/enroll" | "/v1/renew" => Kind::Other,
        r => {
            debug_assert!(false, "unclassified agent route {r}");
            Kind::Other
        }
    })
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl Cell {
    fn add(&mut self, o: Cell) {
        self.requests += o.requests;
        self.bytes_in += o.bytes_in;
        self.bytes_out += o.bytes_out;
    }
}

type Cells = BTreeMap<(i64, Kind), Cell>;

/// 每次回報的計數上限：時鐘或程式錯誤的端點不能毀掉整個據點的數字
const MAX_COUNT: u32 = 10_000;
const MAX_SLOWEST_MS: u32 = 3_600_000;

/// 一格內 Agent 回報的連線品質
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Quality {
    reports: u64,
    trouble: u64,
    ok: u64,
    connect_failed: u64,
    timed_out: u64,
    interrupted: u64,
    server_busy: u64,
    offline: u64,
    slowest_ms: u32,
}

impl Quality {
    fn add(&mut self, l: &LinkStats) {
        let c = |n: u32| u64::from(n.min(MAX_COUNT));
        self.reports += 1;
        if l.connect_failed > 0 || l.timed_out > 0 || l.interrupted > 0 {
            self.trouble += 1;
        }
        self.ok += c(l.ok);
        self.connect_failed += c(l.connect_failed);
        self.timed_out += c(l.timed_out);
        self.interrupted += c(l.interrupted);
        self.server_busy += c(l.server_busy);
        self.offline += c(l.offline);
        self.slowest_ms = self.slowest_ms.max(l.slowest_ms.min(MAX_SLOWEST_MS));
    }
}

#[derive(Debug, Clone, Default)]
struct Slot {
    /// Unix 時間 ÷ [`SLOT_SECS`]
    index: i64,
    cells: Cells,
    quality: BTreeMap<i64, Quality>,
}

impl Slot {
    fn is_empty(&self) -> bool {
        self.cells.is_empty() && self.quality.is_empty()
    }
}

#[derive(Default)]
struct Slots {
    current: Slot,
    /// 已結束、還沒寫入的格，最舊的在前
    done: VecDeque<Slot>,
}

impl Slots {
    fn roll(&mut self, index: i64) {
        // 系統時間往回調時留在目前的格
        if index <= self.current.index {
            return;
        }
        let old = std::mem::replace(
            &mut self.current,
            Slot {
                index,
                ..Slot::default()
            },
        );
        if old.is_empty() {
            return;
        }
        self.done.push_back(old);
        if self.done.len() > MAX_PENDING {
            self.done.pop_front();
            tracing::warn!("site traffic could not be stored for an hour; oldest slot dropped");
        }
    }
}

fn slot_of(t: OffsetDateTime) -> i64 {
    t.unix_timestamp().div_euclid(SLOT_SECS)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Default)]
pub struct Traffic {
    /// 憑證指紋 → 最近一次報到的據點。只有通過驗證的裝置會寫入，不會無限長大
    sites: Mutex<HashMap<String, i64>>,
    slots: Mutex<Slots>,
    /// 同時只有一個寫入工作（排程與關閉前）
    flushing: tokio::sync::Mutex<()>,
}

impl Traffic {
    fn add_at(&self, index: i64, site: i64, kind: Kind, cell: Cell) {
        let mut s = lock(&self.slots);
        s.roll(index);
        s.current.cells.entry((site, kind)).or_default().add(cell);
    }

    fn add(&self, site: i64, kind: Kind, cell: Cell) {
        self.add_at(slot_of(OffsetDateTime::now_utc()), site, kind, cell);
    }

    /// Agent 報到時附上的連線品質，計入收到的這一格
    fn add_quality(&self, site: i64, link: &LinkStats) {
        let mut s = lock(&self.slots);
        s.roll(slot_of(OffsetDateTime::now_utc()));
        s.current.quality.entry(site).or_default().add(link);
    }

    /// 寫入已結束的格；`all` 時連目前這格也寫（關閉前）。失敗時保留，下次再寫
    pub async fn flush(&self, pool: &PgPool, all: bool) -> Result<usize, sqlx::Error> {
        self.flush_at(pool, slot_of(OffsetDateTime::now_utc()), all)
            .await
    }

    async fn flush_at(&self, pool: &PgPool, index: i64, all: bool) -> Result<usize, sqlx::Error> {
        let _one = self.flushing.lock().await;
        {
            let mut s = lock(&self.slots);
            s.roll(index);
            if all && !s.current.is_empty() {
                let index = s.current.index;
                let empty = Slot {
                    index,
                    ..Slot::default()
                };
                let slot = std::mem::replace(&mut s.current, empty);
                s.done.push_back(slot);
            }
        }
        let mut n = 0;
        loop {
            // 先移出再寫，寫入期間佇列滿了也不會丟錯格；失敗就放回最前面
            let Some(slot) = lock(&self.slots).done.pop_front() else {
                return Ok(n);
            };
            if let Err(e) = write(pool, &slot).await {
                lock(&self.slots).done.push_front(slot);
                return Err(e);
            }
            n += 1;
        }
    }
}

fn to_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

async fn write(pool: &PgPool, slot: &Slot) -> Result<(), sqlx::Error> {
    let at = OffsetDateTime::from_unix_timestamp(slot.index * SLOT_SECS)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let hour = at - Duration::from_secs(u64::from(at.minute()) * 60);
    let (mut sites, mut kinds) = (vec![], vec![]);
    let (mut requests, mut bytes_in, mut bytes_out) = (vec![], vec![], vec![]);
    // 據點 → (全部上行, 全部下行, 回報上行, 回報下行)
    let mut totals: BTreeMap<i64, [u64; 4]> = BTreeMap::new();
    for ((site, kind), c) in &slot.cells {
        sites.push(*site);
        kinds.push(kind.as_str());
        requests.push(to_i64(c.requests));
        bytes_in.push(to_i64(c.bytes_in));
        bytes_out.push(to_i64(c.bytes_out));
        let t = totals.entry(*site).or_default();
        t[0] += c.bytes_in;
        t[1] += c.bytes_out;
        if kind.is_report() {
            t[2] += c.bytes_in;
            t[3] += c.bytes_out;
        }
    }
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO site_traffic (hour, site_id, kind, requests, bytes_in, bytes_out) \
         SELECT $1, * FROM UNNEST($2::bigint[], $3::text[], $4::bigint[], $5::bigint[], $6::bigint[]) \
         ON CONFLICT (hour, site_id, kind) DO UPDATE SET \
             requests = site_traffic.requests + EXCLUDED.requests, \
             bytes_in = site_traffic.bytes_in + EXCLUDED.bytes_in, \
             bytes_out = site_traffic.bytes_out + EXCLUDED.bytes_out",
    )
    .bind(hour)
    .bind(&sites)
    .bind(&kinds)
    .bind(&requests)
    .bind(&bytes_in)
    .bind(&bytes_out)
    .execute(&mut *tx)
    .await?;
    let ids: Vec<i64> = totals.keys().copied().collect();
    let col = |i: usize| totals.values().map(|t| to_i64(t[i])).collect::<Vec<_>>();
    sqlx::query(
        "INSERT INTO site_link (hour, site_id, peak_in, peak_out, peak_report_in, peak_report_out) \
         SELECT $1, * FROM UNNEST($2::bigint[], $3::bigint[], $4::bigint[], $5::bigint[], $6::bigint[]) \
         ON CONFLICT (hour, site_id) DO UPDATE SET \
             peak_in = GREATEST(site_link.peak_in, EXCLUDED.peak_in), \
             peak_out = GREATEST(site_link.peak_out, EXCLUDED.peak_out), \
             peak_report_in = GREATEST(site_link.peak_report_in, EXCLUDED.peak_report_in), \
             peak_report_out = GREATEST(site_link.peak_report_out, EXCLUDED.peak_report_out)",
    )
    .bind(hour)
    .bind(&ids)
    .bind(col(0))
    .bind(col(1))
    .bind(col(2))
    .bind(col(3))
    .execute(&mut *tx)
    .await?;
    for (site, q) in &slot.quality {
        sqlx::query(
            "INSERT INTO site_link (hour, site_id, reports, reports_trouble, ok, connect_failed, \
                                    timed_out, interrupted, server_busy, offline, slowest_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (hour, site_id) DO UPDATE SET \
                 reports = site_link.reports + EXCLUDED.reports, \
                 reports_trouble = site_link.reports_trouble + EXCLUDED.reports_trouble, \
                 ok = site_link.ok + EXCLUDED.ok, \
                 connect_failed = site_link.connect_failed + EXCLUDED.connect_failed, \
                 timed_out = site_link.timed_out + EXCLUDED.timed_out, \
                 interrupted = site_link.interrupted + EXCLUDED.interrupted, \
                 server_busy = site_link.server_busy + EXCLUDED.server_busy, \
                 offline = site_link.offline + EXCLUDED.offline, \
                 slowest_ms = GREATEST(site_link.slowest_ms, EXCLUDED.slowest_ms)",
        )
        .bind(hour)
        .bind(site)
        .bind(to_i64(q.reports))
        .bind(to_i64(q.trouble))
        .bind(to_i64(q.ok))
        .bind(to_i64(q.connect_failed))
        .bind(to_i64(q.timed_out))
        .bind(to_i64(q.interrupted))
        .bind(to_i64(q.server_busy))
        .bind(to_i64(q.offline))
        .bind(i32::try_from(q.slowest_ms).unwrap_or(i32::MAX))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// 定期寫入已結束的格
pub fn spawn(pool: PgPool, traffic: Arc<Traffic>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(FLUSH_EVERY);
        loop {
            tick.tick().await;
            if let Err(e) = traffic.flush(&pool, false).await {
                tracing::error!(error = %e, "site traffic flush failed");
            }
        }
    });
}

#[derive(Default)]
struct ConnState {
    site: Option<i64>,
    pending: BTreeMap<Kind, Cell>,
    pending_bytes: u64,
    /// 這條連線的內容總量（算連線成本用）
    body_in: u64,
    body_out: u64,
    requests: u64,
}

/// 一條連線的流量；最後一個使用者（連線或還沒讀完的 body）放掉時計入剩下的部分
pub struct ConnTraffic {
    traffic: Arc<Traffic>,
    count: Arc<ByteCount>,
    fingerprint: Option<String>,
    remote: IpAddr,
    state: Mutex<ConnState>,
}

impl ConnTraffic {
    pub fn new(
        traffic: Arc<Traffic>,
        count: Arc<ByteCount>,
        fingerprint: Option<String>,
        remote: IpAddr,
    ) -> Arc<Self> {
        let site = fingerprint
            .as_ref()
            .and_then(|f| lock(&traffic.sites).get(f).copied());
        Arc::new(Self {
            traffic,
            count,
            fingerprint,
            remote: remote.to_canonical(),
            state: Mutex::new(ConnState {
                site,
                ..ConnState::default()
            }),
        })
    }

    /// 已驗證的裝置報到：這條連線與之後同一張憑證的連線都算在這個據點。
    /// `known` 為 false（端點讀不到 IP）時不改變據點
    pub fn checked_in(&self, site: Option<i64>, known: bool, link: Option<&LinkStats>) {
        if known {
            let site = site.unwrap_or(UNMAPPED);
            if let Some(f) = &self.fingerprint {
                lock(&self.traffic.sites).insert(f.clone(), site);
            }
            lock(&self.state).site = Some(site);
        }
        if let Some(l) = link {
            let site = lock(&self.state).site.unwrap_or(UNMAPPED);
            self.traffic.add_quality(site, l);
        }
    }

    /// 已驗證的快取：只影響這條連線（每個請求都會重新查所屬據點）
    pub fn set_cache_site(&self, site: Option<i64>) {
        lock(&self.state).site = Some(site.unwrap_or(UNMAPPED));
    }

    fn add(&self, kind: Kind, cell: Cell) {
        let mut s = lock(&self.state);
        s.requests += cell.requests;
        s.body_in += cell.bytes_in;
        s.body_out += cell.bytes_out;
        s.pending_bytes += cell.bytes_in + cell.bytes_out;
        s.pending.entry(kind).or_default().add(cell);
        if s.pending_bytes >= REPORT_EVERY {
            self.report(&mut s);
        }
    }

    fn report(&self, s: &mut ConnState) {
        s.pending_bytes = 0;
        for (kind, cell) in std::mem::take(&mut s.pending) {
            self.traffic.add(s.site.unwrap_or(UNMAPPED), kind, cell);
        }
    }
}

impl Drop for ConnTraffic {
    fn drop(&mut self) {
        let mut s = std::mem::take(&mut *lock(&self.state));
        // 沒有請求（握手失敗、掃描、只有 /healthz）：不計
        if s.requests == 0 {
            return;
        }
        // 中斷的連線可能有交給 hyper 但沒送出的內容，成本最小算 0
        s.pending.insert(
            Kind::Overhead,
            Cell {
                requests: 0,
                bytes_in: self.count.received().saturating_sub(s.body_in),
                bytes_out: self.count.sent().saturating_sub(s.body_out),
            },
        );
        self.report(&mut s);
    }
}

/// 計算經過的內容位元組，不緩衝
struct CountedBody {
    inner: Body,
    conn: Arc<ConnTraffic>,
    kind: Kind,
    inbound: bool,
}

impl CountedBody {
    fn wrap(inner: Body, conn: &Arc<ConnTraffic>, kind: Kind, inbound: bool) -> Body {
        Body::new(CountedBody {
            inner,
            conn: conn.clone(),
            kind,
            inbound,
        })
    }
}

impl HttpBody for CountedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let r = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(f))) = &r
            && let Some(d) = f.data_ref()
        {
            let n = d.len() as u64;
            let (bytes_in, bytes_out) = if self.inbound { (n, 0) } else { (0, n) };
            self.conn.add(
                self.kind,
                Cell {
                    requests: 0,
                    bytes_in,
                    bytes_out,
                },
            );
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Agent API 的中介層：依路由分類並計算內容
pub async fn track(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let conn = req.extensions().get::<Arc<ConnTraffic>>().cloned();
    let route = req.extensions().get::<MatchedPath>();
    let (Some(conn), Some(kind)) = (conn, kind_of(route.map(|p| p.as_str()))) else {
        return next.run(req).await;
    };
    // 還不知道據點（伺服器剛重啟、還沒註冊）：先用來源位址對應，報到後會更正
    if lock(&conn.state).site.is_none()
        && let Ok(set) = st.branch.get_throttled(&st.pool).await
    {
        let site = set.site_for(&[conn.remote]).map(|s| s.site_id);
        lock(&conn.state).site = site;
    }
    conn.add(
        kind,
        Cell {
            requests: 1,
            ..Cell::default()
        },
    );
    let req = req.map(|b| CountedBody::wrap(b, &conn, kind, true));
    let res = next.run(req).await;
    res.map(|b| CountedBody::wrap(b, &conn, kind, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(bytes_in: u64, bytes_out: u64) -> Cell {
        Cell {
            requests: 1,
            bytes_in,
            bytes_out,
        }
    }

    #[test]
    fn slots_roll_and_are_capped() {
        let t = Traffic::default();
        for i in 1..=20 {
            t.add_at(i, 1, Kind::Checkin, cell(1, 1));
        }
        let s = lock(&t.slots);
        assert_eq!(s.current.index, 20);
        assert_eq!(s.done.len(), MAX_PENDING);
        assert_eq!(s.done.front().unwrap().index, 8);
    }

    #[test]
    fn clock_going_back_stays_in_the_current_slot() {
        let t = Traffic::default();
        t.add_at(10, 1, Kind::Checkin, cell(1, 0));
        t.add_at(9, 1, Kind::Checkin, cell(1, 0));
        let s = lock(&t.slots);
        assert!(s.done.is_empty());
        assert_eq!(s.current.cells[&(1, Kind::Checkin)].requests, 2);
    }

    #[test]
    fn large_downloads_are_reported_while_running() {
        let t = Arc::new(Traffic::default());
        let conn = ConnTraffic::new(t.clone(), Arc::default(), None, [127, 0, 0, 1].into());
        let total = |t: &Traffic| {
            let s = lock(&t.slots);
            let c = s.current.cells.get(&(UNMAPPED, Kind::Package));
            c.map_or(0, |c| c.bytes_out)
        };
        conn.add(Kind::Package, cell(0, REPORT_EVERY - 1));
        assert_eq!(total(&t), 0);
        conn.add(Kind::Package, cell(0, 1));
        assert_eq!(total(&t), REPORT_EVERY);
        // 中途斷線：交出去的比實際送出的多，成本不會是負的
        drop(conn);
        let s = lock(&t.slots);
        assert_eq!(
            s.current.cells[&(UNMAPPED, Kind::Overhead)],
            Cell::default()
        );
    }

    #[sqlx::test(migrations = false)]
    async fn hour_adds_up_and_keeps_the_peak(pool: PgPool) {
        crate::db::migrate(&pool).await.unwrap();
        let t = Traffic::default();
        let base = 5_000_000 * 12; // 整點
        t.add_at(base, 1, Kind::Checkin, cell(100, 10));
        t.add_at(base + 1, 1, Kind::Checkin, cell(300, 30));
        t.add_at(base + 1, 1, Kind::Package, cell(5, 9000));
        t.add_at(base + 12, 1, Kind::Checkin, cell(7, 7)); // 下一個小時
        assert_eq!(t.flush_at(&pool, base + 13, false).await.unwrap(), 3);
        assert_eq!(t.flush_at(&pool, base + 13, true).await.unwrap(), 0);

        let rows: Vec<(i64, i64, i64)> = sqlx::query_as(
            "SELECT requests, bytes_in, bytes_out FROM site_traffic WHERE kind = 'checkin' ORDER BY hour",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows, [(2, 400, 40), (1, 7, 7)]);
        let peaks: Vec<(i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT peak_in, peak_out, peak_report_in, peak_report_out FROM site_link ORDER BY hour",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(peaks, [(305, 9030, 300, 30), (7, 7, 7, 7)]);
    }

    #[sqlx::test(migrations = false)]
    async fn failed_flush_is_retried(pool: PgPool) {
        // 還沒有資料表：寫入失敗，資料要留著
        let t = Traffic::default();
        t.add_at(24, 1, Kind::Checkin, cell(1, 1));
        assert!(t.flush_at(&pool, 25, false).await.is_err());
        crate::db::migrate(&pool).await.unwrap();
        assert_eq!(t.flush_at(&pool, 25, false).await.unwrap(), 1);
    }
}
