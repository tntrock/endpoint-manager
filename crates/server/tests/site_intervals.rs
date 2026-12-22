//! 據點覆寫的間隔與請求逾時（據點間隔規格 §8）。

mod common;

use common::{TestAgent, TestServer, csrf_from};
use endpoint_server::branch::sites::{self, SiteInput};
use endpoint_server::web::auth::Role;
use protocol::CheckinResponse;
use sqlx::PgPool;

async fn site(s: &TestServer, name: &str, cidr: &str) -> i64 {
    let input = SiteInput {
        name: name.into(),
        cidrs: vec![cidr.into()],
        fallback_to_central: true,
        bandwidth_limit_mbps: None,
        disk_limit_gb: 100,
        link_up_mbps: None,
        link_down_mbps: None,
    };
    let id = sites::create_site(&s.pool, &input, "admin").await.unwrap();
    s.state.branch.invalidate();
    id
}

async fn agent(s: &TestServer) -> TestAgent {
    let tok = s.create_token(1).await;
    s.enroll_ok(&tok, None, None).await
}

async fn checkin(s: &TestServer, a: &TestAgent, ip: &str) -> CheckinResponse {
    let body = protocol::CheckinRequest {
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
        ip_addresses: vec![ip.into()],
        section_hashes: Default::default(),
        section_errors: Default::default(),
    };
    let rb = s.client(Some(a)).post(s.url("/v1/checkin")).json(&body);
    rb.send().await.unwrap().json().await.unwrap()
}

async fn post(
    s: &TestServer,
    c: &reqwest::Client,
    site: i64,
    fields: &[(&str, &str)],
) -> (u16, String) {
    let (_, html) = s.page(c, "/devices").await;
    let csrf = csrf_from(&html);
    let mut f = vec![("csrf", csrf.as_str())];
    f.extend(fields);
    let url = s.web_url(&format!("/sites/{site}/intervals"));
    let r = c.post(url).form(&f).send().await.unwrap();
    s.state.branch.invalidate();
    (r.status().as_u16(), r.text().await.unwrap())
}

#[sqlx::test(migrations = false)]
async fn overrides_follow_the_device_to_its_site(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let a = agent(&s).await;
    let tp = site(&s, "台北", "10.1.0.0/16").await;
    let admin = s.admin_client().await;

    let r = checkin(&s, &a, "10.1.0.5").await;
    assert_eq!((r.next_checkin_seconds, r.request_timeout_secs), (60, None));

    let set = [
        ("checkin_interval_secs", "300"),
        ("software_interval_secs", "120"),
        ("request_timeout_secs", "180"),
    ];
    assert_eq!(post(&s, &admin, tp, &set).await.0, 303);
    let r = checkin(&s, &a, "10.1.0.5").await;
    assert_eq!(
        (r.next_checkin_seconds, r.request_timeout_secs),
        (300, Some(180))
    );
    assert_eq!(r.collection_intervals.software_secs, 7200);
    assert_eq!(
        r.collection_intervals.patches_secs, 3600,
        "沒覆寫的沿用全域"
    );
    let r = checkin(&s, &a, "192.168.0.5").await;
    assert_eq!((r.next_checkin_seconds, r.request_timeout_secs), (60, None));

    // 頁面：已存的值、據點清單與全域設定頁的提示
    let (_, html) = s.page(&admin, &format!("/sites/{tp}/intervals")).await;
    assert!(html.contains(r#"name="checkin_interval_secs" value="300""#));
    assert!(html.contains(r#"name="software_interval_secs" value="120""#));
    assert!(html.contains(r#"name="patches_interval_secs" value="""#));
    assert!(s.page(&admin, "/sites").await.1.contains("自訂間隔"));
    assert!(
        s.page(&admin, "/settings")
            .await
            .1
            .contains("site-overrides")
    );
    assert!(
        s.page(&admin, "/audit")
            .await
            .1
            .contains("修改據點的間隔與逾時")
    );

    // 全部清空：回到全域設定
    assert_eq!(post(&s, &admin, tp, &[]).await.0, 303);
    assert_eq!(checkin(&s, &a, "10.1.0.5").await.next_checkin_seconds, 60);
    let detail: serde_json::Value = sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE action = 'site_intervals' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(
        detail["checkin_interval_secs"],
        serde_json::json!({"old": 300, "new": null})
    );
    assert!(!s.page(&admin, "/sites").await.1.contains("自訂間隔"));
}

#[sqlx::test(migrations = false)]
async fn invalid_input_and_permissions(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let tp = site(&s, "台北", "10.1.0.0/16").await;
    let admin = s.admin_client().await;
    for (field, value, want) in [
        ("checkin_interval_secs", "10", "報到的間隔必須介於"),
        ("hardware_interval_secs", "x", "硬體的間隔必須是正整數"),
        ("request_timeout_secs", "601", "請求逾時必須介於 60 到 600"),
    ] {
        let (st, body) = post(&s, &admin, tp, &[(field, value)]).await;
        assert_eq!(st, 422);
        assert!(body.contains(want), "{body}");
        let kept = format!(r#"name="{field}" value="{value}""#);
        assert!(body.contains(&kept), "保留輸入的值：{body}");
    }
    assert_eq!(post(&s, &admin, tp + 1, &[]).await.0, 404);
    assert_eq!(
        s.page(&admin, &format!("/sites/{}/intervals", tp + 1))
            .await
            .0,
        404
    );

    s.create_group_token("台北", 1).await;
    let g = s.login_as("gary", Role::GroupAdmin, &["台北"]).await;
    let timeout = [("request_timeout_secs", "100")];
    assert_eq!(post(&s, &g, tp, &timeout).await.0, 403);
    assert_eq!(s.page(&g, &format!("/sites/{tp}/intervals")).await.0, 403);

    // 刪除據點時一起刪
    assert_eq!(post(&s, &admin, tp, &timeout).await.0, 303);
    sites::delete_site(&s.pool, tp, "admin").await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM site_overrides")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// 離線依每台自己的間隔判斷：間隔長的據點不能整片被當成離線
#[sqlx::test(migrations = false)]
async fn offline_uses_each_devices_own_interval(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (slow, fast) = (agent(&s).await, agent(&s).await);
    let tp = site(&s, "台北", "10.1.0.0/16").await;
    let admin = s.admin_client().await;
    let set = [("checkin_interval_secs", "300")];
    assert_eq!(post(&s, &admin, tp, &set).await.0, 303);
    checkin(&s, &slow, "10.1.0.5").await;
    checkin(&s, &fast, "10.2.0.5").await;
    s.state.heartbeat.flush(&s.pool).await.unwrap();
    // 兩台都在 5 分鐘前報到
    sqlx::query("UPDATE devices SET last_seen_at = last_seen_at - interval '5 minutes'")
        .execute(&s.pool)
        .await
        .unwrap();
    let online: Vec<(i32, bool)> = sqlx::query_as(
        "SELECT checkin_secs, device_online(last_seen_at, checkin_secs) FROM devices ORDER BY 1",
    )
    .fetch_all(&s.pool)
    .await
    .unwrap();
    assert_eq!(online, [(60, false), (300, true)]);

    // 清單、總覽與指標一致
    let (_, list) = s.page(&admin, "/devices").await;
    assert_eq!(
        list.matches("在線").count() - list.matches("不在線").count(),
        1
    );
    let now = endpoint_server::stats::live(&s.pool, true, &[])
        .await
        .unwrap();
    assert_eq!((now.managed, now.seen), (2, 1));
}
