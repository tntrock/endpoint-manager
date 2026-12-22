//! 維護時段：設定頁、報到下發、舊版 Agent 把關、等待中的派送與遠端指令。

mod common;

use common::{TestAgent, TestServer, csrf_from};
use endpoint_server::commands::runs::{RunInput, Target, create_run};
use endpoint_server::commands::{Actor, CmdError};
use endpoint_server::deploy::admin as dep;
use endpoint_server::deploy::store;
use endpoint_server::maintenance::admin::{self, WindowInput};
use endpoint_server::web::auth::Role;
use protocol::maintenance::{Repeat, Rule};
use protocol::{CheckinRequest, CheckinResponse, SCHEMA_VERSION};
use sqlx::PgPool;

const TPE: i32 = 480;

fn week(days: &[u8], start: u16, hours: u16) -> Rule {
    Rule {
        repeat: Repeat::Week {
            days: days.to_vec(),
        },
        start,
        minutes: hours * 60,
    }
}

/// 任何時間都在時段內（互相重疊，剩餘時間一定夠）
fn always() -> Vec<Rule> {
    [0, 6, 12, 18]
        .map(|h| week(&[1, 2, 3, 4, 5, 6, 7], h * 60, 12))
        .to_vec()
}

/// 三天後的一小時：現在一定不在時段內（不管哪個時區）
fn later() -> Vec<Rule> {
    let d = (time::OffsetDateTime::now_utc() + time::Duration::days(3)).weekday();
    vec![week(&[d.number_from_monday()], 12 * 60, 1)]
}

fn input(name: &str, rules: Vec<Rule>, groups: Vec<i64>) -> WindowInput {
    WindowInput {
        name: name.into(),
        rules,
        applies_deploy: true,
        give_up_days: None,
        auto_reboot: false,
        applies_updates: false,
        groups,
    }
}

async fn checkin(s: &TestServer, a: &TestAgent, offset: Option<i32>) -> CheckinResponse {
    s.state.maintenance.invalidate();
    s.state.deploy.invalidate();
    let r = s
        .client(Some(a))
        .post(s.url("/v1/checkin"))
        .json(&CheckinRequest {
            link: None,
            utc_offset_minutes: offset,
            os_family: None,
            signing_keys: vec![],
            journal_id: None,
            events: vec![],
            schema_version: SCHEMA_VERSION,
            agent_version: "t".into(),
            boot_time: time::OffsetDateTime::now_utc(),
            logged_on_user: None,
            ip_addresses: vec![],
            section_hashes: Default::default(),
            section_errors: Default::default(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    s.state.heartbeat.flush(&s.pool).await.unwrap();
    r.json().await.unwrap()
}

async fn deployment(s: &TestServer, name: &str, urgent: bool) -> i64 {
    let dir = tempfile::tempdir().unwrap();
    let data = futures_util::stream::iter([Ok::<_, std::io::Error>(axum::body::Bytes::from(
        format!("MZ {name}"),
    ))]);
    let stored = store::save(dir.path(), data).await.unwrap();
    let pkg = dep::create_package(
        &s.pool,
        dir.path(),
        &stored,
        "a.exe",
        None,
        &dep::PackageInput {
            name: name.into(),
            version: "1".into(),
            kind: "exe".into(),
            install_args: "/S".into(),
            uninstall_args: String::new(),
            success_codes: vec![],
            detect_name: format!("{name}*"),
            detect_publisher: String::new(),
            detect_min_version: String::new(),
        },
        "admin",
    )
    .await
    .unwrap();
    dep::create_deployment(
        &s.pool,
        &dep::DeploymentInput {
            name: name.into(),
            package_id: pkg,
            action: "install".into(),
            include: vec![],
            exclude: vec![],
            pilot_group_id: None,
            max_failure_pct: 10,
            min_samples: 20,
            ignore_maintenance: urgent,
        },
        "admin",
    )
    .await
    .unwrap()
}

/// 一台在「台北」群組的裝置
async fn device(s: &TestServer) -> (TestAgent, i64) {
    let tok = s.create_group_token("台北", 1).await;
    let a = s.enroll_ok(&tok, None, None).await;
    (a, s.group_id("台北").await)
}

fn platform() -> Actor {
    Actor {
        username: "admin".into(),
        platform: true,
        groups: vec![],
    }
}

fn run(action: &str, target: Target, wait: bool) -> RunInput {
    RunInput {
        action: action.into(),
        target,
        delay_minutes: None,
        script_id: None,
        expires_hours: 24,
        wait_window: wait,
    }
}

#[sqlx::test(migrations = false)]
async fn old_agents_are_gated_new_agents_get_rules(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (a, g) = device(&s).await;
    let normal = deployment(&s, "normal", false).await;
    let urgent = deployment(&s, "urgent", true).await;
    let ids = |r: &CheckinResponse| {
        let mut v: Vec<i64> = r.deployments.iter().map(|d| d.deployment_id).collect();
        v.sort_unstable();
        v
    };
    // 沒有維護時段：都下發
    let r = checkin(&s, &a, None).await;
    assert_eq!(ids(&r), [normal, urgent]);
    assert!(r.maintenance.is_none());

    let w = admin::create(&s.pool, &input("w", later(), vec![g]), "admin")
        .await
        .unwrap();
    // 舊版：時段外只有緊急派送，雜湊也要一致
    let r = checkin(&s, &a, None).await;
    assert_eq!(ids(&r), [urgent]);
    assert_eq!(
        r.deployments_hash.as_deref(),
        Some(protocol::deploy::assignments_hash(&r.deployments).as_str())
    );
    assert!(r.maintenance.is_none(), "舊版不認得，不下發");
    // 新版：全部下發，由 Agent 判斷
    let r = checkin(&s, &a, Some(TPE)).await;
    assert_eq!(ids(&r), [normal, urgent]);
    let m = r.maintenance.unwrap();
    assert!(m.deploy && m.rules == later());
    let flags: Vec<bool> = r.deployments.iter().map(|d| d.ignore_maintenance).collect();
    assert!(flags.contains(&true) && flags.contains(&false));
    let seen: (Option<i32>, Option<time::OffsetDateTime>) =
        sqlx::query_as("SELECT utc_offset_minutes, last_window_at FROM devices WHERE id = $1")
            .bind(a.device_id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
    assert_eq!(seen, (Some(TPE), None), "時段外報到不算");

    // 時段內：舊版也收得到，並記下在時段內報到過
    admin::update(&s.pool, w, &input("w", always(), vec![g]), Some(1), "admin")
        .await
        .unwrap();
    assert_eq!(ids(&checkin(&s, &a, None).await), [normal, urgent]);
    let at: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT last_window_at FROM devices WHERE id = $1")
            .bind(a.device_id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
    assert!(at.is_some());

    // 時段不套用到派送：舊版不受影響
    let off = WindowInput {
        applies_deploy: false,
        auto_reboot: true,
        ..input("w", later(), vec![g])
    };
    admin::update(&s.pool, w, &off, Some(2), "admin")
        .await
        .unwrap();
    assert_eq!(ids(&checkin(&s, &a, None).await), [normal, urgent]);
    let m = checkin(&s, &a, Some(TPE)).await.maintenance.unwrap();
    assert!(m.auto_reboot && !m.deploy);

    // 自動重新開機的事件出現在裝置的時間軸
    let up = protocol::EventsUpload {
        journal_id: uuid::Uuid::new_v4(),
        events: vec![protocol::AgentEvent {
            seq: 1,
            at: time::OffsetDateTime::now_utc(),
            kind: protocol::AgentEvent::MAINTENANCE_REBOOT.into(),
            data: serde_json::json!({"reasons": ["updates"], "notice_minutes": 15}),
        }],
    };
    let r = s
        .client(Some(&a))
        .post(s.url("/v1/events"))
        .json(&up)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let c = s.admin_client().await;
    let (_, html) = s
        .page(&c, &format!("/devices/{}/tab/timeline", a.device_id))
        .await;
    assert!(html.contains("維護時段：自動重新開機"), "{html}");
}

#[sqlx::test(migrations = false)]
async fn commands_can_wait_for_the_window(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (a, g) = device(&s).await;
    let kind = |e: anyhow::Error| match e.downcast_ref::<CmdError>() {
        Some(CmdError::Invalid(m)) => m.clone(),
        _ => panic!("{e:#}"),
    };
    let t = || Target::Device(a.device_id);
    let e = create_run(&s.pool, &run("reboot", t(), true), &platform())
        .await
        .unwrap_err();
    assert!(kind(e).contains("沒有設定維護時段"));
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM command_runs")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(n, 0, "失敗時不留下指令");

    let w = admin::create(&s.pool, &input("w", later(), vec![g]), "admin")
        .await
        .unwrap();
    let e = create_run(&s.pool, &run("collect", t(), true), &platform())
        .await
        .unwrap_err();
    assert!(kind(e).contains("只有重新開機"));
    let (waiting, ..) = create_run(&s.pool, &run("reboot", t(), true), &platform())
        .await
        .unwrap();
    create_run(
        &s.pool,
        &run("collect", Target::Group(g), false),
        &platform(),
    )
    .await
    .unwrap();
    for offset in [None, Some(TPE)] {
        let r = checkin(&s, &a, offset).await;
        assert_eq!(r.commands.len(), 1, "時段外只有馬上執行的");
        assert_eq!(
            r.commands[0].action,
            protocol::command::CommandAction::Collect
        );
    }
    // 過期（24 小時）前沒有時段：詳細頁提醒；裝置頁列出等待中的項目
    let c = s.admin_client().await;
    let (_, html) = s.page(&c, &format!("/commands/{waiting}")).await;
    assert!(
        html.contains("等到裝置的維護時段") && html.contains("有 1 台裝置在指令過期前沒有維護時段"),
        "{html}"
    );
    let (_, html) = s.page(&c, &format!("/devices/{}", a.device_id)).await;
    assert!(
        html.contains("等待中：1 個遠端指令") && html.contains("w：下一次"),
        "{html}"
    );

    admin::update(&s.pool, w, &input("w", always(), vec![g]), None, "admin")
        .await
        .unwrap();
    assert_eq!(checkin(&s, &a, Some(TPE)).await.commands.len(), 2);
    let (_, html) = s.page(&c, &format!("/commands/{waiting}")).await;
    assert!(!html.contains("過期前沒有維護時段"));
}

#[sqlx::test(migrations = false)]
async fn waiting_status_and_missed_windows(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (a, g) = device(&s).await;
    let tok = s.create_group_token("高雄", 1).await;
    let other = s.enroll_ok(&tok, None, None).await;
    let d = deployment(&s, "normal", false).await;
    admin::create(&s.pool, &input("w", later(), vec![g]), "admin")
        .await
        .unwrap();
    let c = s.admin_client().await;
    let (_, html) = s.page(&c, &format!("/deployments/{d}")).await;
    assert!(
        html.contains("等待中：2") && html.contains("等待維護時段：0"),
        "派送後還沒報到：{html}"
    );
    checkin(&s, &a, Some(TPE)).await;
    checkin(&s, &other, Some(TPE)).await;
    let (_, html) = s.page(&c, &format!("/deployments/{d}")).await;
    assert!(
        html.contains("等待中：1") && html.contains("等待維護時段：1"),
        "{html}"
    );
    let host = |id: uuid::Uuid| id.to_string();
    let (_, html) = s.page(&c, &format!("/deployments/{d}?status=window")).await;
    assert!(html.contains(&host(a.device_id)) && !html.contains(&host(other.device_id)));
    let (_, html) = s
        .page(&c, &format!("/deployments/{d}?status=pending"))
        .await;
    assert!(!html.contains(&host(a.device_id)) && html.contains(&host(other.device_id)));
    let (_, html) = s
        .page(&c, &format!("/devices/{}/tab/deployments", a.device_id))
        .await;
    assert!(html.contains("等待維護時段"), "{html}");
    let (_, html) = s.page(&c, "/deployments").await;
    assert!(html.contains("等待維護時段"), "{html}");

    // 一直沒趕上：派送與時段都超過 30 天、最近有報到
    let missed = "一直沒趕上維護時段";
    assert!(!s.page(&c, "/").await.1.contains(missed));
    for sql in [
        "UPDATE deployments SET updated_at = now() - interval '31 days'",
        "UPDATE maintenance_windows SET updated_at = now() - interval '31 days'",
    ] {
        sqlx::query(sql).execute(&s.pool).await.unwrap();
    }
    assert!(s.page(&c, "/").await.1.contains(missed));
    let (_, html) = s.page(&c, "/devices?status=missed_window").await;
    assert!(html.contains(&host(a.device_id)) && !html.contains(&host(other.device_id)));
    // 群組管理員只看得到自己範圍內的
    let gm = s.login_as("kh", Role::GroupAdmin, &["高雄"]).await;
    assert!(!s.page(&gm, "/").await.1.contains(missed));
    // 每月一次的時段最長間隔 35 天：31 天還不算
    let monthly = r#"[{"every":"month","nth":1,"day":1,"start":0,"minutes":60}]"#;
    sqlx::query("UPDATE maintenance_windows SET rules = $1::jsonb")
        .bind(monthly)
        .execute(&s.pool)
        .await
        .unwrap();
    assert!(!s.page(&c, "/").await.1.contains(missed));
    sqlx::query("UPDATE maintenance_windows SET rules = $1::jsonb")
        .bind(serde_json::to_string(&later()).unwrap())
        .execute(&s.pool)
        .await
        .unwrap();
    assert!(s.page(&c, "/").await.1.contains(missed));
    sqlx::query("UPDATE devices SET last_window_at = now() - interval '2 days'")
        .execute(&s.pool)
        .await
        .unwrap();
    assert!(
        !s.page(&c, "/").await.1.contains(missed),
        "最近在時段內開機過"
    );
}

async fn post(
    s: &TestServer,
    c: &reqwest::Client,
    path: &str,
    form: &[(&str, &str)],
) -> (u16, String) {
    let r = c.post(s.web_url(path)).form(form).send().await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

#[sqlx::test(migrations = false)]
async fn pages_create_edit_delete_and_permissions(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let tp = s.group_id("台北").await;
    s.group_id("高雄").await;
    let c = s.admin_client().await;
    let (st, html) = s.page(&c, "/maintenance/new").await;
    assert_eq!(st, 200);
    assert_eq!(html.matches("mw-rule").count(), 1);
    let csrf = csrf_from(&html);
    let g = tp.to_string();
    let base = [
        ("csrf", csrf.as_str()),
        ("name", "夜間"),
        ("groups", &g),
        ("deploy", "1"),
        ("give_up_days", "14"),
        ("r0_kind", "week"),
        ("r0_days", "2"),
        ("r0_days", "4"),
        ("r0_start", "23:00"),
        ("r0_hours", "3"),
    ];
    // 再加一條時間：保留已填的內容，不寫入
    let (st, html) = post(
        &s,
        &c,
        "/maintenance",
        &[&base[..], &[("op", "add")]].concat(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(html.matches("mw-rule").count(), 2);
    assert!(html.contains(r#"value="夜間""#) && html.contains(r#"value="23:00""#));
    // 預覽
    let (st, html) = post(&s, &c, "/maintenance/preview", &base).await;
    assert_eq!(st, 200);
    assert_eq!(html.matches("23:00–隔天 02:00").count(), 5, "{html}");

    let bad = [
        &base[..],
        &[
            ("r1_kind", "week"),
            ("r1_start", "01:00"),
            ("r1_hours", "1"),
        ],
    ]
    .concat();
    let (st, html) = post(&s, &c, "/maintenance", &bad).await;
    assert_eq!(st, 422);
    assert!(html.contains("第 2 條時間：每週至少選一天"), "{html}");
    let (st, html) = post(
        &s,
        &c,
        "/maintenance",
        &[&base[..], &[("give_up_days", "3")]].concat(),
    )
    .await;
    assert!(st == 422 && html.contains("7–90 天"), "{html}");

    // Windows 更新只接受一組排程
    let updates = [&base[..], &[("updates", "1")]].concat();
    let (st, html) = post(&s, &c, "/maintenance", &updates).await;
    assert!(
        st == 422
            && html.contains("每週只能選一天")
            && html.contains(r#"name="updates" value="1" checked"#),
        "{html}"
    );

    assert_eq!(post(&s, &c, "/maintenance", &base).await.0, 303);
    let id: i64 = sqlx::query_scalar("SELECT id FROM maintenance_windows")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    let (_, html) = s.page(&c, "/maintenance").await;
    assert!(
        html.contains("每週二、四 23:00–隔天 02:00") && html.contains("等 14 天就不再等"),
        "{html}"
    );
    // 名稱重複、群組已屬於別的時段
    let (st, html) = post(&s, &c, "/maintenance", &base).await;
    assert!(st == 422 && html.contains("名稱已存在"), "{html}");
    let mut dup = base;
    dup[1].1 = "另一個";
    let (st, html) = post(&s, &c, "/maintenance", &dup).await;
    assert!(
        st == 422 && html.contains("群組「台北」已屬於維護時段「夜間」"),
        "{html}"
    );

    // 編輯：帶入目前的值；過期的 revision 回 409
    let path = format!("/maintenance/{id}/edit");
    let (_, html) = s.page(&c, &path).await;
    assert!(html.contains(r#"name="revision" value="1""#) && html.contains(r#"value="23:00""#));
    assert!(!html.contains(r#"name="auto_reboot" value="1" checked"#));
    let edit = [&base[..], &[("revision", "1"), ("auto_reboot", "1")]].concat();
    assert_eq!(post(&s, &c, &path, &edit).await.0, 303);
    assert_eq!(post(&s, &c, &path, &edit).await.0, 409);
    assert_eq!(post(&s, &c, "/maintenance/999/edit", &edit).await.0, 404);
    let (_, html) = s.page(&c, &path).await;
    assert!(html.contains(r#"name="auto_reboot" value="1" checked"#));
    assert!(
        s.page(&c, "/maintenance")
            .await
            .1
            .contains("<div>自動重新開機</div>")
    );
    // 使用中的群組不能刪除
    let e = endpoint_server::groups::delete(&s.pool, tp, "admin")
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("維護時段引用"), "{e:#}");

    // 群組管理員：只看得到自己群組的，不能修改
    let kh_admin = s.login_as("kh", Role::GroupAdmin, &["高雄"]).await;
    assert!(!s.page(&kh_admin, "/maintenance").await.1.contains("夜間"));
    let tp_admin = s.login_as("tp", Role::GroupAdmin, &["台北"]).await;
    let (st, html) = s.page(&tp_admin, "/maintenance").await;
    assert!(st == 200 && html.contains("夜間") && !html.contains("/edit"));
    assert_eq!(s.page(&tp_admin, &path).await.0, 403);
    let gc = csrf_from(&html);
    let mut f = base;
    f[0].1 = &gc;
    for p in ["/maintenance", "/maintenance/preview", &path] {
        assert_eq!(post(&s, &tp_admin, p, &f).await.0, 403, "{p}");
    }
    let del = format!("/maintenance/{id}/delete");
    assert_eq!(post(&s, &tp_admin, &del, &[("csrf", &gc)]).await.0, 403);
    assert_eq!(post(&s, &c, &del, &[("csrf", "x")]).await.0, 403);
    assert_eq!(post(&s, &c, &del, &[("csrf", &csrf)]).await.0, 303);
    let audits: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_log WHERE action LIKE 'maintenance%' ORDER BY id",
    )
    .fetch_all(&s.pool)
    .await
    .unwrap();
    assert_eq!(
        audits,
        [
            "maintenance_create",
            "maintenance_update",
            "maintenance_delete"
        ]
    );
}

/// Windows 更新的排程：下發、回報衝突、頁面顯示與期限提醒
#[sqlx::test(migrations = false)]
async fn update_schedule_is_sent_and_reported(pool: PgPool) {
    use endpoint_server::updates::admin::{PolicyInput, create_policy};
    use endpoint_server::updates::policy::{Deadline, PolicySettings};
    use protocol::update::{ApplyState, PolicyData, ScheduleStatus, UpdateStatus};

    let s = TestServer::start(pool).await;
    let (a, g) = device(&s).await;
    let mut w = WindowInput {
        applies_updates: true,
        ..input("夜間", vec![week(&[7], 120, 4)], vec![g])
    };
    let id = admin::create(&s.pool, &w, "admin").await.unwrap();
    let plan = checkin(&s, &a, Some(TPE))
        .await
        .maintenance
        .unwrap()
        .update_schedule
        .unwrap();
    assert_eq!((plan.id, plan.revision), (id, 1));
    assert!(
        plan.values
            .iter()
            .any(|v| v.name == "ScheduledInstallDay" && v.data == PolicyData::Dword(1))
    );

    let c = s.admin_client().await;
    let tab = format!("/devices/{}/tab/updates", a.device_id);
    let (_, html) = s.page(&c, &tab).await;
    assert!(
        html.contains("夜間：尚未回報") && html.contains("ScheduledInstallTime = 2"),
        "{html}"
    );
    let status = UpdateStatus {
        policy_id: None,
        revision: None,
        state: ApplyState::Unmanaged,
        detail: String::new(),
        reboot_pending: false,
        reboot_pending_since: None,
        last_patch_date: None,
        schedule: Some(ScheduleStatus {
            state: ApplyState::Conflict,
            detail: "AUOptions".into(),
        }),
    };
    let r = s
        .client(Some(&a))
        .put(s.url("/v1/update-status"))
        .json(&status)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);
    let (_, html) = s.page(&c, &tab).await;
    assert!(html.contains("夜間：衝突（AUOptions）"), "{html}");
    let (_, html) = s.page(&c, "/maintenance").await;
    assert!(
        html.contains("1 台衝突或失敗") && !html.contains("設有期限"),
        "{html}"
    );
    let policy = PolicyInput {
        name: "p".into(),
        settings: PolicySettings {
            quality_deadline: Some(Deadline { days: 3, grace: 2 }),
            ..Default::default()
        },
        groups: vec![g],
    };
    create_policy(&s.pool, &policy, "admin").await.unwrap();
    let (_, html) = s.page(&c, "/maintenance").await;
    assert!(html.contains("「台北」的更新原則設有期限"), "{html}");

    // 取消勾選：不再下發排程，頁面也不再提醒
    w.applies_updates = false;
    admin::update(&s.pool, id, &w, Some(1), "admin")
        .await
        .unwrap();
    let m = checkin(&s, &a, Some(TPE)).await.maintenance.unwrap();
    assert!(m.update_schedule.is_none());
    let (_, html) = s.page(&c, "/maintenance").await;
    assert!(
        !html.contains("台衝突") && !html.contains("設有期限"),
        "{html}"
    );
}
