//! 依據點量測流量（據點流量規格 §10）：真的走 mTLS。

mod common;

use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{TestAgent, TestServer, csrf_from};
use endpoint_server::branch::sites::{self, SiteInput};
use endpoint_server::web::auth::Role;
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 轉送到伺服器並計算兩個方向的位元組：和伺服器自己算的比對
struct Wire {
    addr: SocketAddr,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
}

async fn wire(target: SocketAddr) -> Wire {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (up, down) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (u, d) = (up.clone(), down.clone());
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let s = TcpStream::connect(target).await.unwrap();
            let ((cr, cw), (sr, sw)) = (c.into_split(), s.into_split());
            for (mut r, mut w, n) in [
                (
                    Box::new(cr) as Box<dyn tokio::io::AsyncRead + Send + Unpin>,
                    Box::new(sw) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
                    u.clone(),
                ),
                (Box::new(sr), Box::new(cw), d.clone()),
            ] {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(k) = r.read(&mut buf).await {
                        if k == 0 || w.write_all(&buf[..k]).await.is_err() {
                            break;
                        }
                        n.fetch_add(k as u64, Ordering::SeqCst);
                    }
                    let _ = w.shutdown().await;
                });
            }
        }
    });
    Wire { addr, up, down }
}

fn client(s: &TestServer, a: Option<&TestAgent>, addr: SocketAddr) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(s.root_pem.as_bytes()).unwrap()])
        .http1_only()
        .resolve("localhost", addr);
    if let Some(a) = a {
        let pem = format!("{}{}", a.chain_pem, a.key_pem);
        b = b.identity(reqwest::Identity::from_pem(pem.as_bytes()).unwrap());
    }
    b.build().unwrap()
}

fn checkin_body(ip: Option<&str>) -> protocol::CheckinRequest {
    protocol::CheckinRequest {
        link: None,
        utc_offset_minutes: None,
        os_family: None,
        signing_keys: vec![],
        journal_id: None,
        events: vec![],
        schema_version: protocol::SCHEMA_VERSION,
        agent_version: "0.16.0".into(),
        boot_time: time::OffsetDateTime::now_utc(),
        logged_on_user: None,
        ip_addresses: ip.map(String::from).into_iter().collect(),
        section_hashes: Default::default(),
        section_errors: Default::default(),
    }
}

/// 送出請求並讀完回應；回傳回應內容的長度
async fn send(rb: reqwest::RequestBuilder) -> (u16, u64) {
    let r = rb.send().await.unwrap();
    (r.status().as_u16(), r.bytes().await.unwrap().len() as u64)
}

async fn site(s: &TestServer, name: &str, cidr: &str) -> i64 {
    let id = sites::create_site(
        &s.pool,
        &SiteInput {
            name: name.into(),
            cidrs: vec![cidr.into()],
            fallback_to_central: true,
            bandwidth_limit_mbps: None,
            disk_limit_gb: 100,
            link_up_mbps: Some(10),
            link_down_mbps: None,
        },
        "admin",
    )
    .await
    .unwrap();
    s.state.branch.invalidate();
    id
}

type Rows = BTreeMap<(i64, String), (i64, i64, i64)>;

/// 等連線都結束（用戶端已丟棄）再寫入並讀出；`want` 是預期出現的列數
async fn stored(s: &TestServer, want: usize) -> Rows {
    let mut rows = Rows::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        s.state.traffic.flush(&s.pool, true).await.unwrap();
        let all: Vec<(i64, String, i64, i64, i64)> = sqlx::query_as(
            "SELECT site_id, kind, sum(requests)::bigint, sum(bytes_in)::bigint, sum(bytes_out)::bigint \
             FROM site_traffic GROUP BY site_id, kind",
        )
        .fetch_all(&s.pool)
        .await
        .unwrap();
        rows = all
            .into_iter()
            .map(|(id, k, r, i, o)| ((id, k), (r, i, o)))
            .collect();
        if rows.len() >= want {
            break;
        }
    }
    rows
}

async fn clear(s: &TestServer) {
    tokio::time::sleep(Duration::from_millis(300)).await;
    s.state.traffic.flush(&s.pool, true).await.unwrap();
    sqlx::query("TRUNCATE site_traffic, site_link")
        .execute(&s.pool)
        .await
        .unwrap();
}

async fn agent(s: &TestServer) -> TestAgent {
    let tok = s.create_token(1).await;
    s.enroll_ok(&tok, None, None).await
}

/// 各類加起來等於線路上實際傳的量，內容等於 HTTP 內容的長度
#[sqlx::test(migrations = false)]
async fn totals_match_the_wire(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let a = agent(&s).await;
    let tp = site(&s, "台北", "10.1.0.0/16").await;
    clear(&s).await;

    let w = wire(s.addr).await;
    let c = client(&s, Some(&a), w.addr);
    // reqwest 的 resolve 只換位址，連接埠看網址
    let url = |p: &str| format!("https://localhost:{}{p}", w.addr.port());
    let body = checkin_body(Some("10.1.0.5"));
    let sent = serde_json::to_vec(&body).unwrap().len() as i64;
    let (st, got) = send(c.post(url("/v1/checkin")).json(&body)).await;
    assert_eq!(st, 200);
    // gzip 的上傳記壓縮後的大小
    let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
    gz.write_all(&vec![b' '; 100_000]).unwrap();
    let gz = gz.finish().unwrap();
    let gz_len = gz.len() as i64;
    send(
        c.put(url("/v1/inventory/software"))
            .header("content-encoding", "gzip")
            .body(gz),
    )
    .await;
    drop(c);

    let rows = stored(&s, 3).await;
    let checkin = rows[&(tp, "checkin".to_string())];
    assert_eq!(checkin, (1, sent, got as i64));
    let inventory = rows[&(tp, "inventory".to_string())];
    assert_eq!((inventory.0, inventory.1), (1, gz_len));
    assert_eq!(rows.len(), 3, "{rows:?}");
    let sum = rows.values().fold((0, 0), |t, r| (t.0 + r.1, t.1 + r.2));
    assert_eq!(sum.0 as u64, w.up.load(Ordering::SeqCst));
    assert_eq!(sum.1 as u64, w.down.load(Ordering::SeqCst));
    let peak: (i64, i64) = sqlx::query_as("SELECT peak_in, peak_out FROM site_link")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert!(peak.0 > 0 && peak.0 <= sum.0 && peak.1 <= sum.1);
}

#[sqlx::test(migrations = false)]
async fn connections_follow_the_last_checkin(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let a = agent(&s).await;
    let tp = site(&s, "台北", "10.1.0.0/16").await;
    let local = site(&s, "本機", "127.0.0.0/8").await;
    clear(&s).await;
    let one = |rows: &Rows, id: i64, k: &str| rows.contains_key(&(id, k.to_string()));

    // 還沒報到過：用來源位址
    send(client(&s, Some(&a), s.addr).get(s.url("/v1/packages/1/content"))).await;
    let rows = stored(&s, 2).await;
    assert!(one(&rows, local, "package"), "{rows:?}");
    clear(&s).await;

    // 報到後，另一條連線沿用報到的據點
    let body = checkin_body(Some("10.1.0.5"));
    send(
        client(&s, Some(&a), s.addr)
            .post(s.url("/v1/checkin"))
            .json(&body),
    )
    .await;
    send(client(&s, Some(&a), s.addr).get(s.url("/v1/packages/1/content"))).await;
    let rows = stored(&s, 3).await;
    assert!(
        one(&rows, tp, "package") && one(&rows, tp, "checkin"),
        "{rows:?}"
    );
    assert!(rows.keys().all(|k| k.0 == tp), "{rows:?}");
    clear(&s).await;

    // 讀不到 IP 的報到不改變據點；不在任何網段的記為未對應
    let body = checkin_body(None);
    send(
        client(&s, Some(&a), s.addr)
            .post(s.url("/v1/checkin"))
            .json(&body),
    )
    .await;
    let rows = stored(&s, 2).await;
    assert!(rows.keys().all(|k| k.0 == tp), "{rows:?}");
    clear(&s).await;
    let body = checkin_body(Some("192.0.2.1"));
    send(
        client(&s, Some(&a), s.addr)
            .post(s.url("/v1/checkin"))
            .json(&body),
    )
    .await;
    let rows = stored(&s, 2).await;
    assert!(rows.keys().all(|k| k.0 == 0), "{rows:?}");
}

#[sqlx::test(migrations = false)]
async fn health_checks_and_bare_connections_are_ignored(pool: PgPool) {
    let s = TestServer::start(pool).await;
    drop(TcpStream::connect(s.addr).await.unwrap());
    assert_eq!(
        send(client(&s, None, s.addr).get(s.url("/healthz")))
            .await
            .0,
        200
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.state.traffic.flush(&s.pool, true).await.unwrap(), 0);
    // 不存在的路徑算「其他」
    assert_eq!(
        send(client(&s, None, s.addr).get(s.url("/nope"))).await.0,
        404
    );
    let rows = stored(&s, 2).await;
    assert_eq!(rows[&(0, "other".to_string())].0, 1);
}

async fn seed(pool: &PgPool, site: i64, hours_ago: i32, kind: &str, i: i64, o: i64) {
    sqlx::query(
        "INSERT INTO site_traffic VALUES (date_trunc('hour', now()) - make_interval(hours => $1), \
         $2, $3, 10, $4, $5)",
    )
    .bind(hours_ago)
    .bind(site)
    .bind(kind)
    .bind(i)
    .bind(o)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO site_link (hour, site_id, peak_in, peak_out, peak_report_in, peak_report_out) \
         VALUES (date_trunc('hour', now()) - make_interval(hours => $1), \
         $2, $3, $4, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(hours_ago)
    .bind(site)
    .bind(i)
    .bind(o)
    .execute(pool)
    .await
    .unwrap();
}

#[sqlx::test(migrations = false)]
async fn pages(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let admin = s.admin_client().await;
    let tp = site(&s, "台北", "10.1.0.0/16").await;
    let path = format!("/sites/{tp}/traffic");
    let (st, html) = s.page(&admin, &path).await;
    assert_eq!(st, 200);
    assert!(html.contains("這段期間沒有流量"));

    // 37.5 MB／5 分鐘 = 1 Mbps，上行線路 10 Mbps → 10%
    for h in 1..=5 {
        seed(&s.pool, tp, h, "checkin", 37_500_000, 1000).await;
    }
    seed(&s.pool, tp, 24 * 8, "checkin", 1, 1).await;
    seed(&s.pool, tp, 2, "package", 0, 900_000_000).await;
    seed(&s.pool, 0, 1, "checkin", 5000, 5000).await;
    let (_, html) = s.page(&admin, &path).await;
    assert!(html.contains("1.0 Mbps（10.0%）"), "{html}");
    assert!(html.contains("端點下載套件"));
    assert!(html.contains("<polyline"));
    assert!(html.contains("填寫這個據點的線路頻寬"), "只填了上行");
    assert!(html.contains("端點直接向總部下載套件"));

    // 補上下行頻寬後有結論
    let (_, form) = s.page(&admin, &format!("/sites/{tp}/edit")).await;
    let t = csrf_from(&form);
    let save = |down: &'static str| {
        admin
            .post(s.web_url(&format!("/sites/{tp}")))
            .form(&[
                ("csrf", t.as_str()),
                ("name", "台北"),
                ("cidrs", "10.1.0.0/16"),
                ("disk_gb", "100"),
                ("link_up", "10"),
                ("link_down", down),
            ])
            .send()
    };
    assert_eq!(save("abc").await.unwrap().status(), 422);
    assert_eq!(save("0").await.unwrap().status(), 422);
    assert_eq!(save("100").await.unwrap().status(), 303);
    let (_, html) = s.page(&admin, &path).await;
    assert!(html.contains("先拉長報到間隔"), "{html}");
    for q in ["?hours=24", "?hours=720", "?hours=2160", "?hours=5"] {
        assert_eq!(s.page(&admin, &format!("{path}{q}")).await.0, 200);
    }

    let (_, list) = s.page(&admin, "/sites").await;
    assert!(list.contains(&path));
    assert!(list.contains(r#"id="unmapped-traffic""#));
    let (st, html) = s.page(&admin, "/sites/0/traffic").await;
    assert_eq!(st, 200);
    assert!(html.contains("未對應據點") && !html.contains(r#"id="relay-advice""#));
    assert_eq!(s.page(&admin, "/sites/999/traffic").await.0, 404);
    let viewer = s.login_as("view", Role::Viewer, &["台北"]).await;
    assert_eq!(s.page(&viewer, &path).await.0, 403);
}

#[sqlx::test(migrations = false)]
async fn link_quality_is_stored_and_shown(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let a = agent(&s).await;
    let tp = site(&s, "台北", "10.1.0.0/16").await;
    let report = |link| protocol::CheckinRequest {
        link: Some(link),
        ..checkin_body(Some("10.1.0.5"))
    };
    let good = protocol::LinkStats {
        ok: 90,
        slowest_ms: 31_000,
        ..Default::default()
    };
    // 超過上限的數字被夾限，不會毀掉整個據點
    let broken = protocol::LinkStats {
        timed_out: 4,
        interrupted: 6,
        offline: 1,
        server_busy: u32::MAX,
        slowest_ms: 5,
        ..Default::default()
    };
    for l in [good, broken] {
        let c = client(&s, Some(&a), s.addr);
        let r = c.post(s.url("/v1/checkin")).json(&report(l));
        assert_eq!(send(r).await.0, 200);
    }
    stored(&s, 3).await;
    let row: (i64, i64, i64, i64, i64, i64, i32) = sqlx::query_as(
        "SELECT sum(reports)::bigint, sum(reports_trouble)::bigint, sum(ok)::bigint, \
                sum(timed_out + interrupted)::bigint, sum(offline)::bigint, \
                sum(server_busy)::bigint, max(slowest_ms) FROM site_link WHERE site_id = $1",
    )
    .bind(tp)
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(row, (2, 1, 90, 10, 1, 10_000, 31_000));

    let admin = s.admin_client().await;
    let (_, html) = s.page(&admin, &format!("/sites/{tp}/traffic")).await;
    assert!(html.contains(r#"id="link-quality""#));
    assert!(html.contains("10.0%") && html.contains("31.0 秒"), "{html}");
    assert!(html.contains("50.0% 的回報遇到過問題"));
    let (_, list) = s.page(&admin, "/sites").await;
    assert!(list.contains(r#"<span class="tag bad">差</span>"#));
}

#[sqlx::test(migrations = false)]
async fn old_rows_are_purged_without_audit(pool: PgPool) {
    let s = TestServer::start(pool).await;
    seed(&s.pool, 1, 24 * 91, "checkin", 1, 1).await;
    seed(&s.pool, 1, 24 * 89, "checkin", 1, 1).await;
    endpoint_server::retention::purge(&s.pool).await.unwrap();
    let n: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM site_traffic), (SELECT count(*) FROM site_link), \
                (SELECT count(*) FROM audit_log WHERE action = 'retention_purge')",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(n, (1, 1, 0));
}
