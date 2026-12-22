//! 弱點比對：下載、匯入、頁面、權限與合規規則。

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use common::{TestServer, csrf_from};
use endpoint_server::compliance::{templates, worker};
use endpoint_server::vulns::fetch::{self, Sources};
use endpoint_server::vulns::store::{self, Bundle};
use endpoint_server::web::auth::Role;
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// 假的 MSRC 與 CISA：路徑 → 內容；記錄被要求過的路徑
#[derive(Clone, Default)]
struct Feed {
    files: Arc<Mutex<HashMap<String, String>>>,
    hits: Arc<Mutex<Vec<String>>>,
}

impl Feed {
    fn set(&self, path: &str, body: impl ToString) {
        let mut f = self.files.lock().unwrap();
        f.insert(path.into(), body.to_string());
    }

    fn take_hits(&self) -> Vec<String> {
        std::mem::take(&mut self.hits.lock().unwrap())
    }

    async fn serve(&self) -> Sources {
        async fn get(State(f): State<Feed>, Path(p): Path<String>) -> Response {
            f.hits.lock().unwrap().push(p.clone());
            match f.files.lock().unwrap().get(&p) {
                Some(b) => b.clone().into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let app = axum::Router::new()
            .route("/{*path}", axum::routing::get(get))
            .with_state(self.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        Sources {
            msrc: base.clone(),
            kev: format!("{base}/kev.json"),
        }
    }
}

fn day(ago: i64) -> String {
    let d = OffsetDateTime::now_utc().date() - time::Duration::days(ago);
    protocol::timefmt::format_date(d)
}

fn entry(id: &str, ago: i64, modified: &str) -> Value {
    json!({"ID": id, "InitialReleaseDate": format!("{}T08:00:00Z", day(ago)),
           "CurrentReleaseDate": modified})
}

/// (CVE, 嚴重程度, 微軟標示已遭利用, 24H2 修正, Server 2025 修正, 22H2 修正)
type V<'a> = (
    &'a str,
    &'a str,
    bool,
    Option<u32>,
    Option<u32>,
    Option<u32>,
);

fn doc(vulns: &[V]) -> Value {
    let fix = |product: &str, build: u32, ubr: Option<u32>| {
        ubr.map(|u| {
            json!({"Description": {"Value": "5135566"}, "ProductID": [product], "Type": 2,
                   "SubType": "Security Update", "FixedBuild": format!("10.0.{build}.{u}")})
        })
    };
    let vulns: Vec<Value> = vulns
        .iter()
        .map(|(cve, sev, exploited, client, server, w10)| {
            let state = if *exploited { "Yes" } else { "No" };
            let fixes: Vec<Value> = [
                fix("1", 26100, *client),
                fix("2", 26100, *server),
                fix("3", 19045, *w10),
            ]
            .into_iter()
            .flatten()
            .collect();
            json!({"CVE": cve, "Title": {"Value": format!("<b>{cve}</b> 標題")},
                   "Threats": [{"Type": 3, "Description": {"Value": sev}},
                               {"Type": 1, "Description": {"Value": format!("Exploited:{state};")}}],
                   "CVSSScoreSets": [{"BaseScore": 7.8}],
                   "Remediations": fixes})
        })
        .collect();
    json!({"ProductTree": {"FullProductName": [
               {"ProductID": "1", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
               {"ProductID": "2", "Value": "Windows Server 2025"},
               {"ProductID": "3", "Value": "Windows 10 Version 22H2 for x64-based Systems"}]},
           "Vulnerability": vulns})
}

fn kev(cves: &[&str]) -> Value {
    let mut items: Vec<Value> = (0..500)
        .map(|i| json!({"cveID": format!("CVE-2020-{}", 1000 + i), "dateAdded": "2022-01-01"}))
        .collect();
    items.extend(cves.iter().map(|c| {
        json!({"cveID": c, "dateAdded": day(3), "dueDate": "2027-01-08",
               "knownRansomwareCampaignUse": "Known"})
    }));
    json!({ "vulnerabilities": items })
}

/// 兩個月的資料：新的一份 5 天前，舊的一份 40 天前
async fn feed() -> (Feed, Sources) {
    let f = Feed::default();
    f.set(
        "updates",
        json!({"value": [entry("2026-Old", 40, "a"), entry("2026-New", 5, "a"),
                         entry("2020-Jan", 2000, "a")]}),
    );
    f.set(
        "cvrf/2026-Old",
        doc(&[(
            "CVE-2026-1001",
            "Important",
            false,
            Some(100),
            Some(900),
            Some(50),
        )]),
    );
    f.set(
        "cvrf/2026-New",
        doc(&[
            (
                "CVE-2026-1002",
                "Critical",
                false,
                Some(200),
                Some(1000),
                None,
            ),
            ("CVE-2026-1003", "Low", true, Some(200), None, None),
        ]),
    );
    f.set("kev.json", kev(&["CVE-2026-1001"]));
    let s = f.serve().await;
    (f, s)
}

async fn device(s: &TestServer, group: &str, name: &str, os: Option<(&str, &str, i32)>) -> Uuid {
    let tok = s.create_group_token(group, 1).await;
    let id = s.enroll_ok(&tok, None, None).await.device_id;
    let (caption, build, ubr) = match os {
        Some((c, b, u)) => (Some(c), Some(b), Some(u)),
        None => (None, None, None),
    };
    sqlx::query(
        "UPDATE devices SET hostname = $2, os_caption = $3, os_build = $4, os_ubr = $5, \
           status = 'active' WHERE id = $1",
    )
    .bind(id)
    .bind(name)
    .bind(caption)
    .bind(build)
    .bind(ubr)
    .execute(&s.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO inventory_sections (device_id, section, hash) VALUES ($1, 'basic', 'x')",
    )
    .bind(id)
    .execute(&s.pool)
    .await
    .unwrap();
    id
}

const W11: &str = "Microsoft Windows 11 Pro";
const SRV: &str = "Microsoft Windows Server 2025 Standard";

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrations = false)]
async fn updates_only_when_enabled_or_requested(pool: PgPool) {
    endpoint_server::db::migrate(&pool).await.unwrap();
    let (f, src) = feed().await;
    let http = fetch::client().unwrap();
    assert!(
        !fetch::tick(&pool, &http, &src).await.unwrap(),
        "預設不連外"
    );
    assert!(f.take_hits().is_empty());

    store::request(&pool, "admin").await.unwrap();
    assert!(fetch::tick(&pool, &http, &src).await.unwrap());
    let mut hits = f.take_hits();
    hits.sort();
    assert_eq!(
        hits,
        ["cvrf/2026-New", "cvrf/2026-Old", "kev.json", "updates"],
        "超過 24 個月的不下載"
    );
    assert!(!fetch::tick(&pool, &http, &src).await.unwrap(), "只做一次");
    assert_eq!(count(&pool, "SELECT count(*) FROM vulns").await, 3);
    assert_eq!(count(&pool, "SELECT count(*) FROM vuln_kev").await, 501);

    // 自動更新：開啟後馬上做一次，之後隔一天；沒有改版的文件不重抓
    store::set_auto(&pool, true, "admin").await.unwrap();
    store::set_auto(&pool, true, "admin").await.unwrap();
    f.take_hits();
    assert!(fetch::tick(&pool, &http, &src).await.unwrap());
    assert_eq!(f.take_hits(), ["updates", "kev.json"]);
    assert!(!fetch::tick(&pool, &http, &src).await.unwrap());
    let next = store::schedule(&pool).await.unwrap().next_at;
    assert!(next > OffsetDateTime::now_utc() + time::Duration::hours(23));

    // 改版：最近的馬上重抓，內容整份取代；更早的文件一週內不重抓
    f.set(
        "updates",
        json!({"value": [entry("2026-Old", 100, "b"), entry("2026-New", 5, "b")]}),
    );
    f.set(
        "cvrf/2026-New",
        doc(&[("CVE-2026-1002", "Critical", false, Some(201), None, None)]),
    );
    assert!(fetch::update(&pool, &http, &src).await.unwrap());
    let hits = f.take_hits();
    assert!(
        hits.contains(&"cvrf/2026-New".into()) && !hits.contains(&"cvrf/2026-Old".into()),
        "{hits:?}"
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM vulns").await, 2);
    sqlx::query("UPDATE vuln_docs SET fetched_at = now() - interval '8 days'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(fetch::update(&pool, &http, &src).await.unwrap());
    assert!(f.take_hits().contains(&"cvrf/2026-Old".into()));
}

/// 任何一步失敗都保留原本的資料，並記下錯誤；一個來源失敗不影響另一個
#[sqlx::test(migrations = false)]
async fn failed_updates_keep_the_old_data(pool: PgPool) {
    endpoint_server::db::migrate(&pool).await.unwrap();
    let (f, src) = feed().await;
    let http = fetch::client().unwrap();
    assert!(fetch::update(&pool, &http, &src).await.unwrap());
    let ok_at = |feeds: Vec<store::Feed>| feeds.iter().map(|x| x.ok_at).collect::<Vec<_>>();
    let before = ok_at(store::feeds(&pool).await.unwrap());

    f.set("updates", json!({"value": [entry("2026-New", 5, "c")]}));
    f.set("cvrf/2026-New", r#"{"ProductTree": {"FullProductName": ["#);
    f.set("kev.json", json!({"vulnerabilities": []}));
    store::set_auto(&pool, true, "admin").await.unwrap();
    assert!(fetch::tick(&pool, &http, &src).await.unwrap());
    let feeds = store::feeds(&pool).await.unwrap();
    assert!(feeds.iter().all(|x| !x.error.is_empty()), "{feeds:?}");
    assert_eq!(ok_at(feeds), before, "資料時間不變");
    assert_eq!(count(&pool, "SELECT count(*) FROM vulns").await, 3);
    assert_eq!(count(&pool, "SELECT count(*) FROM vuln_kev").await, 501);
    let next = store::schedule(&pool).await.unwrap().next_at;
    assert!(
        next < OffsetDateTime::now_utc() + time::Duration::hours(2),
        "失敗後一小時再試"
    );

    f.set("kev.json", kev(&[]));
    assert!(!fetch::update(&pool, &http, &src).await.unwrap());
    let feeds = store::feeds(&pool).await.unwrap();
    let error = |s: &str| feeds.iter().find(|x| x.source == s).unwrap().error.clone();
    assert!(!error("msrc").is_empty() && error("kev").is_empty());
}

#[sqlx::test(migrations = false)]
async fn pages_show_affected_devices(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let old = device(&s, "台北", "PC-OLD", Some((W11, "26100", 99))).await;
    let mid = device(&s, "台北", "PC-MID", Some((W11, "26100", 150))).await;
    let ok = device(&s, "台北", "PC-OK", Some((W11, "26100", 200))).await;
    device(&s, "高雄", "SRV-1", Some((SRV, "26100", 950))).await;
    let eol = device(
        &s,
        "高雄",
        "PC-10",
        Some(("Microsoft Windows 10 Pro", "19045", 60)),
    )
    .await;
    let blank = device(&s, "高雄", "PC-NEW", None).await;
    let admin = s.admin_client().await;

    let (st, html) = s.page(&admin, "/vulnerabilities").await;
    assert_eq!(st, 200);
    assert!(html.contains("還沒有漏洞資料"), "{html}");
    let tab = |id: Uuid| format!("/devices/{id}/tab/vulns");
    let (_, html) = s.page(&admin, &tab(ok)).await;
    assert!(
        html.contains("還沒有漏洞資料") && !html.contains("都修好了"),
        "{html}"
    );
    let (_, html) = s.page(&admin, "/").await;
    assert!(!html.contains("已遭利用的漏洞沒修"));

    let (_, src) = feed().await;
    let http = fetch::client().unwrap();
    assert!(fetch::update(&s.pool, &http, &src).await.unwrap());

    let (_, html) = s.page(&admin, "/vulnerabilities").await;
    // 已遭利用的在前（1001 由 KEV、1003 由微軟標示），同為已遭利用時看嚴重程度
    let pos = |c: &str| html.find(&format!("/vulnerabilities/{c}")).unwrap();
    assert!(pos("CVE-2026-1001") < pos("CVE-2026-1003"));
    assert!(pos("CVE-2026-1003") < pos("CVE-2026-1002"));
    assert!(
        html.contains("&#60;b&#62;CVE-2026-1001"),
        "標題要跳脫：{html}"
    );
    assert!(
        html.contains("2 台</div>") && html.contains("3 台</div>"),
        "{html}"
    );
    assert!(
        html.contains("沒有回報完整") && html.contains("2027-01-08"),
        "{html}"
    );
    assert!(!html.contains("還沒有漏洞資料"));

    for (query, yes, no) in [
        ("exploited=true", "CVE-2026-1001", "CVE-2026-1002"),
        ("severity=critical", "CVE-2026-1002", "CVE-2026-1001"),
        ("q=2026-1003", "CVE-2026-1003", "CVE-2026-1002"),
    ] {
        let (_, html) = s.page(&admin, &format!("/vulnerabilities?{query}")).await;
        let link = |c: &str| html.contains(&format!("/vulnerabilities/{c}"));
        assert!(link(yes) && !link(no), "{query}: {html}");
    }
    let taipei = s.group_id("台北").await;
    let (_, html) = s
        .page(&admin, &format!("/vulnerabilities?group={taipei}"))
        .await;
    assert!(html.contains("共 3 台 Windows"), "{html}");
    let (_, html) = s.page(&admin, "/vulnerabilities?group=none").await;
    assert!(html.contains("沒有符合的漏洞"), "{html}");

    // CVE 頁：同組建號的伺服器用自己的修正版號
    let (_, html) = s.page(&admin, "/vulnerabilities/CVE-2026-1002").await;
    for want in [
        "PC-OLD",
        "PC-MID",
        "SRV-1",
        "26100.200",
        "26100.1000",
        "KB5135566",
    ] {
        assert!(html.contains(want), "{want}: {html}");
    }
    assert!(!html.contains("PC-OK") && html.contains("3 台"), "{html}");
    let (st, _) = s.page(&admin, "/vulnerabilities/CVE-1999-0001").await;
    assert_eq!(st, 404);

    // 裝置分頁
    let (_, html) = s.page(&admin, &tab(mid)).await;
    assert!(html.contains("<b>2 個漏洞沒修</b>"), "{html}");
    assert!(
        html.contains("26100.200") && !html.contains("CVE-2026-1001"),
        "{html}"
    );
    let (_, html) = s.page(&admin, &tab(old)).await;
    assert!(html.contains("<b>至少 3 個漏洞沒修</b>"), "{html}");
    let (_, html) = s.page(&admin, &tab(ok)).await;
    assert!(html.contains("都修好了"), "{html}");
    let (_, html) = s.page(&admin, &tab(blank)).await;
    assert!(
        html.contains("無法判斷有沒有漏洞") && !html.contains("都修好了"),
        "{html}"
    );
    let (_, html) = s.page(&admin, &format!("/devices/{old}")).await;
    assert!(html.contains("2 個已遭利用的漏洞沒修"), "{html}");

    // 總覽
    let (_, html) = s.page(&admin, "/").await;
    assert!(html.contains("已遭利用的漏洞沒修"), "{html}");

    // 停止支援：最後一次修正比最新資料早很多
    sqlx::query("UPDATE vulns SET released = released - 100 WHERE cve = 'CVE-2026-1001'")
        .execute(&s.pool)
        .await
        .unwrap();
    store::changed(&mut s.pool.acquire().await.unwrap())
        .await
        .unwrap();
    let (_, html) = s.page(&admin, &tab(eol)).await;
    assert!(
        html.contains("已停止支援") && !html.contains("都修好了"),
        "{html}"
    );

    sqlx::query("UPDATE devices SET os_ubr = 40 WHERE id = $1")
        .bind(eol)
        .execute(&s.pool)
        .await
        .unwrap();
    let (_, html) = s.page(&admin, &tab(eol)).await;
    assert!(
        html.contains("至少 1 個漏洞沒修")
            && html.contains("請升級到支援中")
            && !html.contains("可以全部修好"),
        "{html}"
    );

    // 資料過舊
    sqlx::query("UPDATE vuln_feeds SET ok_at = now() - interval '8 days'")
        .execute(&s.pool)
        .await
        .unwrap();
    store::changed(&mut s.pool.acquire().await.unwrap())
        .await
        .unwrap();
    for path in ["/vulnerabilities".to_string(), tab(ok)] {
        let (_, html) = s.page(&admin, &path).await;
        assert!(
            html.contains("超過 7 天沒有更新") && !html.contains("都修好了"),
            "{html}"
        );
    }
}

#[sqlx::test(migrations = false)]
async fn viewers_only_see_their_groups(pool: PgPool) {
    let s = TestServer::start(pool).await;
    device(&s, "台北", "PC-TPE", Some((W11, "26100", 150))).await;
    let other = device(&s, "高雄", "PC-KHH", Some((W11, "26100", 1))).await;
    let (_, src) = feed().await;
    assert!(
        fetch::update(&s.pool, &fetch::client().unwrap(), &src)
            .await
            .unwrap()
    );
    let v = s.login_as("vera", Role::Viewer, &["台北"]).await;
    let (_, html) = s.page(&v, "/vulnerabilities").await;
    assert!(html.contains("共 1 台 Windows"), "{html}");
    assert!(!html.contains("CVE-2026-1001"), "只有高雄那台有：{html}");
    assert!(!html.contains("/vulnerabilities/sources"));
    let (_, html) = s.page(&v, "/vulnerabilities/CVE-2026-1002").await;
    assert!(
        html.contains("PC-TPE") && !html.contains("PC-KHH"),
        "{html}"
    );
    assert!(html.contains("1 台"), "{html}");
    // 篩選別的群組也看不到
    let khh = s.group_id("高雄").await;
    let (_, html) = s.page(&v, &format!("/vulnerabilities?group={khh}")).await;
    assert!(html.contains("共 0 台 Windows"), "{html}");
    let (st, _) = s.page(&v, &format!("/devices/{other}/tab/vulns")).await;
    assert_eq!(st, 404);
    let (st, _) = s.page(&v, "/vulnerabilities/sources").await;
    assert_eq!(st, 403);
}

async fn bundle(src: &Sources) -> Bundle {
    let http = fetch::client().unwrap();
    fetch::bundle(&http, src, OffsetDateTime::now_utc())
        .await
        .unwrap()
}

#[sqlx::test(migrations = false)]
async fn sources_page_and_offline_import(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let admin = s.admin_client().await;
    const PATH: &str = "/vulnerabilities/sources";
    let (st, html) = s.page(&admin, PATH).await;
    assert_eq!(st, 200);
    assert!(html.contains("沒有資料或超過 7 天"), "{html}");
    let csrf = csrf_from(&html);
    let post = |path: &str, form: Vec<(&'static str, String)>| {
        let r = admin.post(s.web_url(path)).form(&form);
        async move { r.send().await.unwrap().status().as_u16() }
    };
    let ok = ("csrf", csrf.clone());
    assert_eq!(post(PATH, vec![("auto", "1".into())]).await, 403, "CSRF");
    assert_eq!(
        post(PATH, vec![ok.clone(), ("auto", "1".into())]).await,
        303
    );
    let (_, html) = s.page(&admin, &format!("{PATH}?saved=true")).await;
    assert!(
        html.contains("已儲存") && html.contains("下次更新"),
        "{html}"
    );
    assert_eq!(post(PATH, vec![ok.clone()]).await, 303);
    assert!(!store::schedule(&s.pool).await.unwrap().auto_update);
    assert_eq!(post(&format!("{PATH}/fetch"), vec![ok]).await, 303);
    let (_, html) = s.page(&admin, PATH).await;
    assert!(html.contains("正在更新"), "{html}");

    let put = |c: &reqwest::Client, token: &str, body: Vec<u8>| {
        let r = c
            .put(s.web_url(&format!("{PATH}/import")))
            .header("x-csrf-token", token)
            .body(body);
        async move {
            let r = r.send().await.unwrap();
            (r.status().as_u16(), r.text().await.unwrap())
        }
    };
    let (_, src) = feed().await;
    let mut b = bundle(&src).await;
    let raw = b.to_gz().unwrap();
    assert_eq!(put(&admin, "x", raw.clone()).await.0, 403);
    let (st, msg) = put(&admin, &csrf, b"junk".to_vec()).await;
    assert!(st == 400 && msg.contains("vuln-fetch"), "{msg}");
    let (st, _) = put(&admin, &csrf, vec![0; store::MAX_BUNDLE_BYTES + 1]).await;
    assert_eq!(st, 400);
    assert_eq!(count(&s.pool, "SELECT count(*) FROM vulns").await, 0);
    let (st, msg) = put(&admin, &csrf, raw).await;
    assert_eq!((st, msg.as_str()), (204, ""));
    assert_eq!(count(&s.pool, "SELECT count(*) FROM vulns").await, 3);
    let (_, html) = s.page(&admin, &format!("{PATH}?imported=true")).await;
    assert!(
        html.contains("匯入完成") && html.contains("3 個 Windows 漏洞"),
        "{html}"
    );

    // 比現有資料舊的檔案
    b.created -= time::Duration::days(1);
    let (st, msg) = put(&admin, &csrf, b.to_gz().unwrap()).await;
    assert!(st == 400 && msg.contains("比現有的資料舊"), "{msg}");

    let (_, html) = s.page(&admin, "/audit").await;
    for want in ["匯入漏洞資料", "修改漏洞資料自動更新", "要求更新漏洞資料"]
    {
        assert!(html.contains(want), "{want}");
    }

    s.group_id("台北").await;
    let g = s.login_as("gary", Role::GroupAdmin, &["台北"]).await;
    let (_, html) = s.page(&g, "/vulnerabilities").await;
    let token = csrf_from(&html);
    assert_eq!(put(&g, &token, vec![]).await.0, 403);
    for path in [PATH.to_string(), format!("{PATH}/fetch")] {
        let r = g.post(s.web_url(&path)).form(&[("csrf", &token)]);
        assert_eq!(r.send().await.unwrap().status(), 403, "{path}");
    }
}

/// 內建範本：一台一筆違規；資料更新或日期改變後重算
#[sqlx::test(migrations = false)]
async fn compliance_rule_follows_the_feed(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let bad = device(&s, "台北", "PC-OLD", Some((W11, "26100", 99))).await;
    let mid = device(&s, "台北", "PC-MID", Some((W11, "26100", 150))).await;
    let made = templates::create(&s.pool, &["known_exploited_vulns".into()], "test")
        .await
        .unwrap();
    assert_eq!(made.created.len(), 1, "{made:?}");
    let status = |id: Uuid| {
        let pool = s.pool.clone();
        async move {
            worker::recompute_all(&pool).await.unwrap();
            let v: Vec<(String, String)> = sqlx::query_as(
                "SELECT status, detail::text FROM device_violations WHERE device_id = $1",
            )
            .bind(id)
            .fetch_all(&pool)
            .await
            .unwrap();
            assert!(v.len() <= 1, "一台一筆：{v:?}");
            v.into_iter().next()
        }
    };
    assert_eq!(status(bad).await.unwrap().0, "unknown", "還沒有資料");

    let (_, src) = feed().await;
    let http = fetch::client().unwrap();
    assert!(fetch::update(&s.pool, &http, &src).await.unwrap());
    let (st, detail) = status(bad).await.unwrap();
    assert!(
        st == "violating" && detail.contains("CVE-2026-1001"),
        "{detail}"
    );
    assert!(
        !detail.contains("CVE-2026-1003"),
        "5 天前的還在寬限期：{detail}"
    );
    assert_eq!(status(mid).await, None);

    // 沒有新資料，寬限期過了也要變成違規；同一天只觸發一次
    sqlx::query("UPDATE vulns SET released = released - 10")
        .execute(&s.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE vuln_state SET version = gen_random_uuid()")
        .execute(&s.pool)
        .await
        .unwrap();
    assert_eq!(status(mid).await, None, "還沒重算");
    let today = OffsetDateTime::now_utc().date();
    assert!(store::daily(&s.pool, today).await.unwrap());
    assert_eq!(status(mid).await.unwrap().0, "violating");
    assert!(!store::daily(&s.pool, today).await.unwrap());
}
