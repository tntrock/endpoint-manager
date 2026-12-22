mod common;

use common::TestServer;
use endpoint_server::commands::Actor;
use endpoint_server::commands::scripts::{self, ScriptInput};
use sqlx::PgPool;

fn platform(name: &str) -> Actor {
    Actor {
        username: name.into(),
        platform: true,
        groups: vec![],
    }
}

fn input(content: &str) -> ScriptInput {
    ScriptInput {
        name: "清暫存".into(),
        description: "刪除 Temp".into(),
        content: content.into(),
        timeout_minutes: 30,
        language: Default::default(),
    }
}

async fn script_row(pool: &PgPool, id: i64) -> (String, String, Option<String>) {
    sqlx::query_as("SELECT status, sha256, approved_by FROM scripts WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn sha(s: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

fn err(e: anyhow::Error) -> String {
    format!("{e:#}")
}

#[sqlx::test(migrations = false)]
async fn script_validation_and_permissions(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let group_admin = Actor {
        username: "gary".into(),
        platform: false,
        groups: vec![1],
    };
    assert!(
        scripts::create_script(&s.pool, &input("dir"), &group_admin)
            .await
            .is_err()
    );
    let alice = platform("alice");
    for bad in [
        ScriptInput {
            name: " ".into(),
            ..input("dir")
        },
        input(""),
        input("a\0b"),
        input(&"a".repeat(65537)),
        ScriptInput {
            timeout_minutes: 0,
            language: Default::default(),
            ..input("dir")
        },
        ScriptInput {
            timeout_minutes: 121,
            language: Default::default(),
            ..input("dir")
        },
    ] {
        assert!(
            scripts::create_script(&s.pool, &bad, &alice).await.is_err(),
            "{:?}",
            bad.name
        );
    }
    assert!(
        scripts::create_script(&s.pool, &input(&"a".repeat(65536)), &alice)
            .await
            .is_ok()
    );
    let e = err(scripts::create_script(&s.pool, &input("dir"), &alice)
        .await
        .unwrap_err());
    assert!(e.contains("名稱已存在"), "{e}");
}

#[sqlx::test(migrations = false)]
async fn two_person_approval(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (alice, bob) = (platform("alice"), platform("bob"));
    let id = scripts::create_script(&s.pool, &input("Remove-Item $env:TEMP\\* -Recurse"), &alice)
        .await
        .unwrap();
    let (status, hash, by) = script_row(&s.pool, id).await;
    assert_eq!(
        (status.as_str(), hash, by),
        ("pending", sha("Remove-Item $env:TEMP\\* -Recurse"), None)
    );
    let e = err(
        scripts::approve_script(&s.pool, id, &sha_of(&s.pool, id).await, &alice)
            .await
            .unwrap_err(),
    );
    assert!(e.contains("自己"), "{e}");
    scripts::approve_script(&s.pool, id, &sha_of(&s.pool, id).await, &bob)
        .await
        .unwrap();
    assert_eq!(script_row(&s.pool, id).await.0, "approved");

    // 只改說明：不用重新核准
    scripts::update_script(
        &s.pool,
        id,
        &ScriptInput {
            description: "新的說明".into(),
            ..input("Remove-Item $env:TEMP\\* -Recurse")
        },
        &alice,
    )
    .await
    .unwrap();
    assert_eq!(script_row(&s.pool, id).await.0, "approved");
    // 改內容：回到待核准
    scripts::update_script(&s.pool, id, &input("dir"), &alice)
        .await
        .unwrap();
    let (status, hash, by) = script_row(&s.pool, id).await;
    assert_eq!((status.as_str(), hash, by), ("pending", sha("dir"), None));
    // bob 也改了內容：上次核准後的修改者（alice、bob）都不能核准，由 carol 核准
    scripts::update_script(&s.pool, id, &input("dir /s"), &bob)
        .await
        .unwrap();
    for who in [&bob, &alice] {
        assert!(
            scripts::approve_script(&s.pool, id, &sha_of(&s.pool, id).await, who)
                .await
                .is_err()
        );
    }
    let carol = platform("carol");
    scripts::approve_script(&s.pool, id, &sha_of(&s.pool, id).await, &carol)
        .await
        .unwrap();
    assert_eq!(script_row(&s.pool, id).await.2.as_deref(), Some("carol"));
    // 已核准的不能再核准
    assert!(
        scripts::approve_script(&s.pool, id, &sha_of(&s.pool, id).await, &bob)
            .await
            .is_err()
    );

    // 停用：不能改內容；啟用後回到待核准
    scripts::set_disabled(&s.pool, id, true, &alice)
        .await
        .unwrap();
    let e = err(scripts::update_script(&s.pool, id, &input("x"), &alice)
        .await
        .unwrap_err());
    assert!(e.contains("停用"), "{e}");
    scripts::set_disabled(&s.pool, id, false, &alice)
        .await
        .unwrap();
    assert_eq!(script_row(&s.pool, id).await.0, "pending");
    scripts::delete_script(&s.pool, id, &alice).await.unwrap();
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action LIKE 'script_%'")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert!(n >= 9, "{n}");
}

#[sqlx::test(migrations = false)]
async fn single_person_mode(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let carol = platform("carol");
    assert!(scripts::require_second_approver(&s.pool).await.unwrap());
    scripts::set_require_second_approver(&s.pool, false, &carol)
        .await
        .unwrap();
    assert!(!scripts::require_second_approver(&s.pool).await.unwrap());
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action = 'setting_scripts_second_approver'",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
    let id = scripts::create_script(&s.pool, &input("dir"), &carol)
        .await
        .unwrap();
    let (status, _, by) = script_row(&s.pool, id).await;
    assert_eq!(
        (status.as_str(), by.as_deref()),
        ("approved", Some("carol"))
    );
    // 設定被改壞：當成需要雙人核准
    sqlx::query(
        "UPDATE settings SET value = '\"x\"' WHERE key = 'scripts_require_second_approver'",
    )
    .execute(&s.pool)
    .await
    .unwrap();
    assert!(scripts::require_second_approver(&s.pool).await.unwrap());
}

use endpoint_server::commands::runs::{self, RunInput, Target};

fn run(action: &str, target: Target) -> RunInput {
    RunInput {
        action: action.into(),
        target,
        delay_minutes: None,
        script_id: None,
        expires_hours: 24,
        wait_window: false,
    }
}

async fn targets(pool: &PgPool, run: i64) -> Vec<String> {
    sqlx::query_scalar("SELECT status FROM command_targets WHERE run_id = $1 ORDER BY id")
        .bind(run)
        .fetch_all(pool)
        .await
        .unwrap()
}

struct Fleet {
    tp: i64,
    ks: i64,
    tp_dev: Vec<common::TestAgent>,
    ks_dev: common::TestAgent,
}

async fn fleet(s: &TestServer) -> Fleet {
    let tok = s.create_group_token("台北", 3).await;
    let mut tp_dev = vec![];
    for _ in 0..3 {
        tp_dev.push(s.enroll_ok(&tok, None, None).await);
    }
    let ks_dev = s
        .enroll_ok(&s.create_group_token("高雄", 1).await, None, None)
        .await;
    Fleet {
        tp: s.group_id("台北").await,
        ks: s.group_id("高雄").await,
        tp_dev,
        ks_dev,
    }
}

#[sqlx::test(migrations = false)]
async fn create_runs_with_scope_and_validation(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let admin = platform("admin");
    let (id, n, _) = runs::create_run(&s.pool, &run("collect", Target::Group(f.tp)), &admin)
        .await
        .unwrap();
    assert_eq!(n, 3);
    assert_eq!(targets(&s.pool, id).await, vec!["pending"; 3]);
    let (id, n, _) = runs::create_run(
        &s.pool,
        &run("reboot", Target::Device(f.ks_dev.device_id)),
        &admin,
    )
    .await
    .unwrap();
    assert_eq!(n, 1);
    let (delay, label): (Option<i32>, String) =
        sqlx::query_as("SELECT delay_minutes, target_label FROM command_runs WHERE id = $1")
            .bind(id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
    assert_eq!(delay, Some(10));
    assert!(label.starts_with("裝置 "), "{label}");
    for bad in [
        RunInput {
            delay_minutes: Some(61),
            ..run("reboot", Target::Group(f.tp))
        },
        RunInput {
            expires_hours: 0,
            wait_window: false,
            ..run("collect", Target::Group(f.tp))
        },
        RunInput {
            expires_hours: 721,
            wait_window: false,
            ..run("collect", Target::Group(f.tp))
        },
        run("format", Target::Group(f.tp)),
        run("collect", Target::Device(uuid::Uuid::new_v4())),
    ] {
        assert!(runs::create_run(&s.pool, &bad, &admin).await.is_err());
    }
    // 群組內沒有使用中的裝置：不留下 run
    let empty = s.group_id("空的").await;
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM command_runs")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    let e = err(
        runs::create_run(&s.pool, &run("collect", Target::Group(empty)), &admin)
            .await
            .unwrap_err(),
    );
    assert!(e.contains("沒有使用中的裝置"), "{e}");
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM command_runs")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(before, after);

    // 群組管理員（只管台北）
    let gary = Actor {
        username: "gary".into(),
        platform: false,
        groups: vec![f.tp],
    };
    for t in [Target::Group(f.ks), Target::Device(f.ks_dev.device_id)] {
        let e = err(runs::create_run(&s.pool, &run("collect", t), &gary)
            .await
            .unwrap_err());
        assert!(e.contains("管理範圍"), "{e}");
    }
    let sid = scripts::create_script(&s.pool, &input("dir"), &admin)
        .await
        .unwrap();
    let e = err(runs::create_run(
        &s.pool,
        &RunInput {
            script_id: Some(sid),
            ..run("script", Target::Group(f.tp))
        },
        &gary,
    )
    .await
    .unwrap_err());
    assert!(e.contains("平台管理員"), "{e}");
    runs::create_run(
        &s.pool,
        &run("collect", Target::Device(f.tp_dev[0].device_id)),
        &gary,
    )
    .await
    .unwrap();
}

#[sqlx::test(migrations = false)]
async fn script_runs_snapshot_content(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let (alice, bob) = (platform("alice"), platform("bob"));
    let sid = scripts::create_script(&s.pool, &input("Write-Output v1"), &alice)
        .await
        .unwrap();
    let script_run = |sid| RunInput {
        script_id: Some(sid),
        ..run("script", Target::Group(f.tp))
    };
    let e = err(runs::create_run(&s.pool, &script_run(sid), &alice)
        .await
        .unwrap_err());
    assert!(e.contains("核准"), "{e}");
    scripts::approve_script(&s.pool, sid, &sha_of(&s.pool, sid).await, &bob)
        .await
        .unwrap();
    let (id, _, _) = runs::create_run(&s.pool, &script_run(sid), &alice)
        .await
        .unwrap();
    scripts::update_script(&s.pool, sid, &input("Write-Output v2"), &alice)
        .await
        .unwrap();
    let (content, hash): (String, String) =
        sqlx::query_as("SELECT script_content, script_sha256 FROM command_runs WHERE id = $1")
            .bind(id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
    assert_eq!(
        (content.as_str(), hash),
        ("Write-Output v1", sha("Write-Output v1"))
    );
    let e = err(scripts::delete_script(&s.pool, sid, &alice)
        .await
        .unwrap_err());
    assert!(e.contains("只能停用"), "{e}");
}

#[sqlx::test(migrations = false)]
async fn cancel_rules(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let gary = Actor {
        username: "gary".into(),
        platform: false,
        groups: vec![f.tp],
    };
    let other = Actor {
        username: "olga".into(),
        platform: false,
        groups: vec![f.tp],
    };
    let (id, _, _) = runs::create_run(&s.pool, &run("collect", Target::Group(f.tp)), &gary)
        .await
        .unwrap();
    let not_mine = runs::cancel_run(&s.pool, id, &other).await.unwrap_err();
    let missing = runs::cancel_run(&s.pool, 999_999, &other)
        .await
        .unwrap_err();
    assert!(endpoint_server::commands::is_forbidden(&not_mine));
    assert!(
        endpoint_server::commands::is_forbidden(&missing),
        "{missing:#}"
    );
    assert_eq!(err(not_mine), err(missing), "不能藉錯誤得知指令是否存在");
    runs::cancel_run(&s.pool, id, &gary).await.unwrap();
    assert_eq!(targets(&s.pool, id).await, vec!["canceled"; 3]);
    let e = err(runs::cancel_run(&s.pool, id, &platform("admin"))
        .await
        .unwrap_err());
    assert!(e.contains("已取消"), "{e}");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_log WHERE action IN ('command_create', 'command_cancel')",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(n, 2);
}

async fn checkin(s: &TestServer, a: &common::TestAgent) -> protocol::CheckinResponse {
    s.client(Some(a))
        .post(s.url("/v1/checkin"))
        .json(&protocol::CheckinRequest {
            link: None,
            utc_offset_minutes: None,
            os_family: None,
            signing_keys: vec![],
            journal_id: None,
            events: vec![],
            schema_version: protocol::SCHEMA_VERSION,
            agent_version: "0.6.0".into(),
            boot_time: time::OffsetDateTime::now_utc(),
            logged_on_user: None,
            ip_addresses: vec![],
            section_hashes: Default::default(),
            section_errors: Default::default(),
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn report(s: &TestServer, a: &common::TestAgent, id: i64, body: serde_json::Value) -> u16 {
    s.client(Some(a))
        .post(s.url(&format!("/v1/commands/{id}/result")))
        .json(&body)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn target_state(pool: &PgPool, id: i64) -> (String, Option<i32>, String) {
    sqlx::query_as("SELECT status, exit_code, output FROM command_targets WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrations = false)]
async fn checkin_delivers_and_resends(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let a = &f.tp_dev[0];
    let admin = platform("admin");
    assert!(checkin(&s, a).await.commands.is_empty());
    for _ in 0..12 {
        runs::create_run(
            &s.pool,
            &run("collect", Target::Device(a.device_id)),
            &admin,
        )
        .await
        .unwrap();
    }
    let r = checkin(&s, a).await;
    let ids: Vec<i64> = r.commands.iter().map(|c| c.id).collect();
    assert_eq!(ids.len(), 10);
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "由舊到新");
    let sent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM command_targets WHERE device_id = $1 AND status = 'sent'",
    )
    .bind(a.device_id)
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(sent, 10);
    let again: Vec<i64> = checkin(&s, a).await.commands.iter().map(|c| c.id).collect();
    assert_eq!(again, ids, "收到結果前重送");

    // 腳本：下發建立當時的內容
    let bob = platform("bob");
    let sid = scripts::create_script(&s.pool, &input("Write-Output hi"), &admin)
        .await
        .unwrap();
    scripts::approve_script(&s.pool, sid, &sha_of(&s.pool, sid).await, &bob)
        .await
        .unwrap();
    let b = &f.tp_dev[1];
    runs::create_run(
        &s.pool,
        &RunInput {
            script_id: Some(sid),
            ..run("script", Target::Device(b.device_id))
        },
        &admin,
    )
    .await
    .unwrap();
    let c = &checkin(&s, b).await.commands[0];
    assert_eq!(c.action, protocol::command::CommandAction::Script);
    let spec = c.script.as_ref().unwrap();
    assert_eq!(
        (
            spec.content.as_str(),
            spec.sha256.clone(),
            spec.timeout_minutes
        ),
        ("Write-Output hi", sha("Write-Output hi"), 30)
    );

    // 取消、過期、停用的裝置
    let d = &f.tp_dev[2];
    let (canceled, _, _) =
        runs::create_run(&s.pool, &run("apply", Target::Device(d.device_id)), &admin)
            .await
            .unwrap();
    runs::cancel_run(&s.pool, canceled, &admin).await.unwrap();
    assert!(checkin(&s, d).await.commands.is_empty());
    let (old, _, _) = runs::create_run(&s.pool, &run("apply", Target::Device(d.device_id)), &admin)
        .await
        .unwrap();
    sqlx::query("UPDATE command_runs SET expires_at = now() - interval '1 minute' WHERE id = $1")
        .bind(old)
        .execute(&s.pool)
        .await
        .unwrap();
    assert!(checkin(&s, d).await.commands.is_empty());
    assert_eq!(
        endpoint_server::commands::worker::expire(&s.pool)
            .await
            .unwrap(),
        1
    );
    assert_eq!(targets(&s.pool, old).await, vec!["expired"]);
    runs::create_run(
        &s.pool,
        &run("apply", Target::Device(f.ks_dev.device_id)),
        &admin,
    )
    .await
    .unwrap();
    sqlx::query("UPDATE devices SET status = 'retired' WHERE id = $1")
        .bind(f.ks_dev.device_id)
        .execute(&s.pool)
        .await
        .unwrap();
    assert!(checkin(&s, &f.ks_dev).await.commands.is_empty());
}

#[sqlx::test(migrations = false)]
async fn results_are_recorded_once(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let (a, b) = (&f.tp_dev[0], &f.tp_dev[1]);
    let admin = platform("admin");
    runs::create_run(&s.pool, &run("collect", Target::Group(f.tp)), &admin)
        .await
        .unwrap();
    let id = checkin(&s, a).await.commands[0].id;
    let ok =
        serde_json::json!({"status": "succeeded", "exit_code": 0, "output": "line1\nbeep\u{7}"});
    assert_eq!(report(&s, a, id, ok).await, 204);
    assert_eq!(
        target_state(&s.pool, id).await,
        ("succeeded".into(), Some(0), "line1\nbeep".into())
    );
    let fail = serde_json::json!({"status": "failed", "exit_code": 1, "output": "x"});
    assert_eq!(report(&s, a, id, fail.clone()).await, 204);
    assert_eq!(target_state(&s.pool, id).await.0, "succeeded", "不覆寫");
    assert_eq!(report(&s, b, id, fail.clone()).await, 404, "別台的指令");
    let big = serde_json::json!({"status": "failed", "output": "a".repeat(65537)});
    let bid = checkin(&s, b).await.commands[0].id;
    assert_eq!(report(&s, b, bid, big).await, 400);
    // 取消後才回報：忽略
    let (run2, _, _) =
        runs::create_run(&s.pool, &run("apply", Target::Device(b.device_id)), &admin)
            .await
            .unwrap();
    let t2: i64 = sqlx::query_scalar("SELECT id FROM command_targets WHERE run_id = $1")
        .bind(run2)
        .fetch_one(&s.pool)
        .await
        .unwrap();
    runs::cancel_run(&s.pool, run2, &admin).await.unwrap();
    assert_eq!(report(&s, b, t2, fail).await, 204);
    assert_eq!(target_state(&s.pool, t2).await.0, "canceled");
}

// ---- 審查修正 ----

async fn sha_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT sha256 FROM scripts WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// 核准者看到的內容在核准前被改掉：不能核准沒看過的版本
#[sqlx::test(migrations = false)]
async fn approve_requires_the_reviewed_hash(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (alice, bob) = (platform("alice"), platform("bob"));
    let id = scripts::create_script(&s.pool, &input("Write-Output ok"), &alice)
        .await
        .unwrap();
    let seen = sha_of(&s.pool, id).await;
    scripts::update_script(&s.pool, id, &input(r"Remove-Item C:\ -Recurse"), &alice)
        .await
        .unwrap();
    let e = err(scripts::approve_script(&s.pool, id, &seen, &bob)
        .await
        .unwrap_err());
    assert!(e.contains("內容已變更"), "{e}");
    assert_eq!(script_row(&s.pool, id).await.0, "pending");
    let now = sha_of(&s.pool, id).await;
    scripts::approve_script(&s.pool, id, &now, &bob)
        .await
        .unwrap();
}

/// 別人只改逾時（或改一點點內容）不能讓原作者自己核准
#[sqlx::test(migrations = false)]
async fn every_editor_since_approval_is_excluded(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (alice, bob, carol) = (platform("alice"), platform("bob"), platform("carol"));
    let id = scripts::create_script(&s.pool, &input("evil"), &alice)
        .await
        .unwrap();
    scripts::update_script(
        &s.pool,
        id,
        &ScriptInput {
            timeout_minutes: 31,
            language: Default::default(),
            ..input("evil")
        },
        &bob,
    )
    .await
    .unwrap();
    let h = sha_of(&s.pool, id).await;
    for who in [&alice, &bob] {
        let e = err(scripts::approve_script(&s.pool, id, &h, who)
            .await
            .unwrap_err());
        assert!(e.contains("自己"), "{e}");
    }
    scripts::approve_script(&s.pool, id, &h, &carol)
        .await
        .unwrap();
    // 核准後重新計算：之後的修改者才被排除
    scripts::update_script(&s.pool, id, &input("fixed"), &carol)
        .await
        .unwrap();
    let h = sha_of(&s.pool, id).await;
    scripts::approve_script(&s.pool, id, &h, &alice)
        .await
        .unwrap();
}

/// 單人模式下自己核准的腳本，切回雙人模式後不能直接執行，要由另一位重新核准
#[sqlx::test(migrations = false)]
async fn self_approved_scripts_need_review_after_mode_switch(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let (alice, bob) = (platform("alice"), platform("bob"));
    scripts::set_require_second_approver(&s.pool, false, &alice)
        .await
        .unwrap();
    let id = scripts::create_script(&s.pool, &input("dir"), &alice)
        .await
        .unwrap();
    scripts::set_require_second_approver(&s.pool, true, &alice)
        .await
        .unwrap();
    let script_run = RunInput {
        script_id: Some(id),
        ..run("script", Target::Group(f.tp))
    };
    let e = err(runs::create_run(&s.pool, &script_run, &alice)
        .await
        .unwrap_err());
    assert!(e.contains("核准"), "{e}");
    let h = sha_of(&s.pool, id).await;
    assert!(
        scripts::approve_script(&s.pool, id, &h, &alice)
            .await
            .is_err()
    );
    scripts::approve_script(&s.pool, id, &h, &bob)
        .await
        .unwrap();
    runs::create_run(&s.pool, &script_run, &alice)
        .await
        .unwrap();
}

/// 取消與報到同時發生：取消先完成時，報到不能送出已取消的指令
#[sqlx::test(migrations = false)]
async fn canceled_while_checking_in_is_not_delivered(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let a = &f.tp_dev[0];
    let (run_id, _, _) = runs::create_run(
        &s.pool,
        &run("reboot", Target::Device(a.device_id)),
        &platform("admin"),
    )
    .await
    .unwrap();
    // 模擬取消的交易：已改好狀態但還沒 commit
    let mut tx = s.pool.begin().await.unwrap();
    sqlx::query("UPDATE command_targets SET status = 'canceled' WHERE run_id = $1")
        .bind(run_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE command_runs SET canceled_at = now() WHERE id = $1")
        .bind(run_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let checkin = {
        let s = &s;
        async move { checkin(s, a).await }
    };
    let commit = async move {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        tx.commit().await.unwrap();
    };
    let (r, _) = tokio::join!(checkin, commit);
    assert!(r.commands.is_empty(), "{:?}", r.commands);
}

/// 權限錯誤是 Forbidden（網頁回 403），輸入或狀態錯誤不是
#[sqlx::test(migrations = false)]
async fn permission_errors_are_typed(pool: PgPool) {
    use endpoint_server::commands::is_forbidden;
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let (alice, bob) = (platform("alice"), platform("bob"));
    let gary = Actor {
        username: "gary".into(),
        platform: false,
        groups: vec![f.tp],
    };
    let e = scripts::create_script(&s.pool, &input("dir"), &gary)
        .await
        .unwrap_err();
    assert!(is_forbidden(&e), "{e:#}");
    let id = scripts::create_script(&s.pool, &input("dir"), &alice)
        .await
        .unwrap();
    let h = sha_of(&s.pool, id).await;
    let e = scripts::approve_script(&s.pool, id, &h, &alice)
        .await
        .unwrap_err();
    assert!(is_forbidden(&e), "{e:#}");
    let e = scripts::approve_script(&s.pool, id, &"0".repeat(64), &bob)
        .await
        .unwrap_err();
    assert!(!is_forbidden(&e), "內容已變更是狀態錯誤：{e:#}");
    let e = runs::create_run(&s.pool, &run("collect", Target::Group(f.ks)), &gary)
        .await
        .unwrap_err();
    assert!(is_forbidden(&e), "{e:#}");
    let e = runs::create_run(
        &s.pool,
        &RunInput {
            script_id: Some(id),
            ..run("script", Target::Group(f.tp))
        },
        &gary,
    )
    .await
    .unwrap_err();
    assert!(is_forbidden(&e), "{e:#}");
    let e = runs::create_run(
        &s.pool,
        &RunInput {
            delay_minutes: Some(61),
            ..run("reboot", Target::Group(f.tp))
        },
        &alice,
    )
    .await
    .unwrap_err();
    assert!(!is_forbidden(&e), "{e:#}");
    let (rid, _, _) = runs::create_run(&s.pool, &run("collect", Target::Group(f.tp)), &alice)
        .await
        .unwrap();
    let e = runs::cancel_run(&s.pool, rid, &gary).await.unwrap_err();
    assert!(is_forbidden(&e), "{e:#}");
}

/// 裝置分頁依 device_id 查最近的指令：要有對應的索引（否則每次都掃整張表）
#[sqlx::test(migrations = false)]
async fn device_targets_index_exists(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_indexes WHERE tablename = 'command_targets' \
         AND indexdef LIKE '%(device_id, id DESC)%'",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(n, 1);
}

fn kind(e: &anyhow::Error) -> &'static str {
    use endpoint_server::commands::{CmdError, cmd_error_kind};
    match cmd_error_kind(e) {
        Some(CmdError::Forbidden(_)) => "forbidden",
        Some(CmdError::Invalid(_)) => "invalid",
        Some(CmdError::NotFound(_)) => "not_found",
        Some(CmdError::Conflict(_)) => "conflict",
        None => "other",
    }
}

/// 權限先於驗證與存在檢查；錯誤有型別（網頁依此決定狀態碼）
#[sqlx::test(migrations = false)]
async fn errors_are_typed_and_scope_comes_first(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let admin = platform("admin");
    let gary = Actor {
        username: "gary".into(),
        platform: false,
        groups: vec![f.tp],
    };
    // 群組管理員送腳本：不論其他欄位，一律 403
    let e = runs::create_run(
        &s.pool,
        &RunInput {
            script_id: Some(99_999),
            expires_hours: 0,
            wait_window: false,
            ..run("script", Target::Group(99_999))
        },
        &gary,
    )
    .await
    .unwrap_err();
    assert_eq!(kind(&e), "forbidden", "{e:#}");
    // 不存在與範圍外的群組：同樣的 403 與訊息
    let missing = runs::create_run(&s.pool, &run("collect", Target::Group(99_999)), &gary)
        .await
        .unwrap_err();
    let outside = runs::create_run(&s.pool, &run("collect", Target::Group(f.ks)), &gary)
        .await
        .unwrap_err();
    assert_eq!((kind(&missing), kind(&outside)), ("forbidden", "forbidden"));
    assert_eq!(err(missing), err(outside), "訊息不洩漏群組是否存在");
    let e = runs::create_run(
        &s.pool,
        &run("collect", Target::Device(uuid::Uuid::new_v4())),
        &gary,
    )
    .await
    .unwrap_err();
    assert_eq!(kind(&e), "forbidden");
    // 平台管理員才看得到「不存在」
    let e = runs::create_run(&s.pool, &run("collect", Target::Group(99_999)), &admin)
        .await
        .unwrap_err();
    assert_eq!(kind(&e), "not_found", "{e:#}");
    // 輸入錯誤
    let e = runs::create_run(
        &s.pool,
        &RunInput {
            delay_minutes: Some(61),
            ..run("reboot", Target::Group(f.tp))
        },
        &admin,
    )
    .await
    .unwrap_err();
    assert_eq!(kind(&e), "invalid", "{e:#}");
    // 全部完成的指令不能取消
    let (id, _, _) = runs::create_run(&s.pool, &run("collect", Target::Group(f.tp)), &admin)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE command_targets SET status = 'succeeded', finished_at = now() WHERE run_id = $1",
    )
    .bind(id)
    .execute(&s.pool)
    .await
    .unwrap();
    let e = runs::cancel_run(&s.pool, id, &admin).await.unwrap_err();
    assert_eq!(kind(&e), "conflict", "{e:#}");
    // 腳本：找不到是 not_found，內容格式是 invalid
    let e = scripts::update_script(&s.pool, 99_999, &input("dir"), &admin)
        .await
        .unwrap_err();
    assert_eq!(kind(&e), "not_found", "{e:#}");
    let e = scripts::create_script(&s.pool, &input(""), &admin)
        .await
        .unwrap_err();
    assert_eq!(kind(&e), "invalid", "{e:#}");
}

#[sqlx::test(migrations = false)]
async fn data_integrity_audit_and_format_chars(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let admin = platform("admin");
    // CHECK：延遲只用於重新開機／關機；腳本快照欄位只用於腳本
    let bad = sqlx::query(
        "INSERT INTO command_runs (action, delay_minutes, target_label, created_by, expires_at) \
         VALUES ('collect', 5, 'x', 'admin', now() + interval '1 day')",
    )
    .execute(&s.pool)
    .await;
    assert!(bad.is_err(), "collect 不能有延遲");
    let bad = sqlx::query(
        "INSERT INTO command_runs (action, script_content, target_label, created_by, expires_at) \
         VALUES ('collect', 'x', 'x', 'admin', now() + interval '1 day')",
    )
    .execute(&s.pool)
    .await;
    assert!(bad.is_err(), "只有腳本有快照欄位");
    // 稽核：更新腳本記錄舊的 sha256；切換雙人核准記錄舊值
    let id = scripts::create_script(&s.pool, &input("dir"), &admin)
        .await
        .unwrap();
    scripts::update_script(&s.pool, id, &input("dir C:\\"), &admin)
        .await
        .unwrap();
    let detail: serde_json::Value = sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE action = 'script_update' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(detail["old_sha256"], sha("dir"), "{detail}");
    scripts::set_require_second_approver(&s.pool, false, &admin)
        .await
        .unwrap();
    let detail: serde_json::Value = sqlx::query_scalar(
        "SELECT detail FROM audit_log WHERE action = 'setting_scripts_second_approver' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(detail["old"], true, "{detail}");
    // Agent 回報的輸出移除格式字元（例如 U+202E 反轉方向）
    let a = &f.tp_dev[0];
    let (_rid, _, _) = runs::create_run(
        &s.pool,
        &run("collect", Target::Device(a.device_id)),
        &admin,
    )
    .await
    .unwrap();
    let cmd = checkin(&s, a).await.commands[0].id;
    let st = report(
        &s,
        a,
        cmd,
        serde_json::json!({"status": "succeeded", "exit_code": 0, "output": "ok\u{202E}txt.exe\n第二行\t😀"}),
    )
    .await;
    assert_eq!(st, 204);
    let (_, _, output) = target_state(&s.pool, cmd).await;
    assert_eq!(output, "oktxt.exe\n第二行\t😀");
}

/// 2：先過濾格式字元再修剪空白，名稱開頭不會留下空白
#[sqlx::test(migrations = false)]
async fn script_name_is_stripped_then_trimmed(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let id = scripts::create_script(
        &s.pool,
        &ScriptInput {
            name: "\u{FEFF} 清暫存 \u{200B}".into(),
            ..input("Write-Output 1")
        },
        &platform("admin"),
    )
    .await
    .unwrap();
    let name: String = sqlx::query_scalar("SELECT name FROM scripts WHERE id = $1")
        .bind(id)
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(name, "清暫存");
}

/// 4：另一個交易正在改設定時，稽核記錄的舊值是它改完的值
#[sqlx::test(migrations = false)]
async fn second_approver_old_value_is_read_under_lock(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let admin = platform("admin");
    scripts::set_require_second_approver(&s.pool, false, &admin)
        .await
        .unwrap();
    let mut other = s.pool.begin().await.unwrap();
    sqlx::query(
        "SELECT value FROM settings WHERE key = 'scripts_require_second_approver' FOR UPDATE",
    )
    .execute(&mut *other)
    .await
    .unwrap();
    let pool = s.pool.clone();
    let task = tokio::spawn(async move {
        scripts::set_require_second_approver(&pool, false, &platform("bob")).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    sqlx::query("UPDATE settings SET value = 'true' WHERE key = 'scripts_require_second_approver'")
        .execute(&mut *other)
        .await
        .unwrap();
    other.commit().await.unwrap();
    task.await.unwrap().unwrap();
    let old: serde_json::Value = sqlx::query_scalar(
        "SELECT detail->'old' FROM audit_log WHERE action = 'setting_scripts_second_approver' \
         AND actor = 'bob'",
    )
    .fetch_one(&s.pool)
    .await
    .unwrap();
    assert_eq!(old, serde_json::json!(true));
}

/// 6：群組管理員選到自己群組裡未啟用的裝置：訊息不能說成「不在範圍」
#[sqlx::test(migrations = false)]
async fn inactive_device_message_is_neutral(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let gary = Actor {
        username: "gary".into(),
        platform: false,
        groups: vec![f.tp],
    };
    let d = f.tp_dev[0].device_id;
    endpoint_server::devices::retire(&s.pool, d, "admin")
        .await
        .unwrap();
    let e = err(
        runs::create_run(&s.pool, &run("collect", Target::Device(d)), &gary)
            .await
            .unwrap_err(),
    );
    assert!(e.contains("不存在、未啟用或不在你的管理範圍"), "{e}");
}

use protocol::command::ScriptLanguage;

async fn sh_script(s: &TestServer) -> i64 {
    let admin = platform("alice");
    scripts::set_require_second_approver(&s.pool, false, &admin)
        .await
        .unwrap();
    scripts::create_script(
        &s.pool,
        &ScriptInput {
            language: ScriptLanguage::Sh,
            ..input("echo hi")
        },
        &admin,
    )
    .await
    .unwrap()
}

fn script_run(sid: i64, target: Target) -> RunInput {
    RunInput {
        script_id: Some(sid),
        ..run("script", target)
    }
}

/// 群組：2 台 windows（其中 1 台停用）、2 台 linux
async fn mixed_group(s: &TestServer) -> (i64, Vec<uuid::Uuid>) {
    let tok = s.create_group_token("混合", 4).await;
    let mut ids = vec![];
    for _ in 0..4 {
        ids.push(s.enroll_ok(&tok, None, None).await.device_id);
    }
    for d in &ids[2..] {
        sqlx::query("UPDATE devices SET os_family = 'linux' WHERE id = $1")
            .bind(d)
            .execute(&s.pool)
            .await
            .unwrap();
    }
    endpoint_server::devices::retire(&s.pool, ids[1], "admin")
        .await
        .unwrap();
    (s.group_id("混合").await, ids)
}

#[sqlx::test(migrations = false)]
async fn script_language_is_stored(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let alice = platform("alice");
    let id = sh_script(&s).await;
    let pool = s.pool.clone();
    let lang = |id| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT language FROM scripts WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(lang(id).await, "sh");
    // update_script 不改語言
    scripts::update_script(
        &s.pool,
        id,
        &ScriptInput {
            language: ScriptLanguage::PowerShell,
            ..input("echo bye")
        },
        &alice,
    )
    .await
    .unwrap();
    assert_eq!(lang(id).await, "sh");
}

#[sqlx::test(migrations = false)]
async fn group_run_skips_mismatched_os(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (g, ids) = mixed_group(&s).await;
    let sid = sh_script(&s).await;
    let (run_id, count, skipped) = runs::create_run(
        &s.pool,
        &script_run(sid, Target::Group(g)),
        &platform("alice"),
    )
    .await
    .unwrap();
    assert_eq!((count, skipped), (2, 1));
    let row: (i32, String) =
        sqlx::query_as("SELECT skipped_os, script_language FROM command_runs WHERE id = $1")
            .bind(run_id)
            .fetch_one(&s.pool)
            .await
            .unwrap();
    assert_eq!(row, (1, "sh".to_string()));
    let devs: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT device_id FROM command_targets WHERE run_id = $1 ORDER BY device_id",
    )
    .bind(run_id)
    .fetch_all(&s.pool)
    .await
    .unwrap();
    let mut want = ids[2..].to_vec();
    want.sort();
    assert_eq!(devs, want);
}

#[sqlx::test(migrations = false)]
async fn group_run_with_no_matching_os_is_rejected(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let f = fleet(&s).await;
    let sid = sh_script(&s).await;
    let e = err(runs::create_run(
        &s.pool,
        &script_run(sid, Target::Group(f.tp)),
        &platform("alice"),
    )
    .await
    .unwrap_err());
    assert!(e.contains("群組內沒有作業系統相符的使用中裝置"), "{e}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM command_runs")
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[sqlx::test(migrations = false)]
async fn device_run_with_mismatched_os_is_rejected(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (_, ids) = mixed_group(&s).await;
    let (win, linux) = (ids[0], ids[2]);
    let alice = platform("alice");
    let sh = sh_script(&s).await;
    let ps = scripts::create_script(
        &s.pool,
        &ScriptInput {
            name: "ps".into(),
            ..input("dir")
        },
        &alice,
    )
    .await
    .unwrap();
    for (rin, who) in [
        (script_run(ps, Target::Device(linux)), "Linux"),
        (run("apply", Target::Device(linux)), "Linux"),
        (script_run(sh, Target::Device(win)), "Windows"),
    ] {
        let e = err(runs::create_run(&s.pool, &rin, &alice).await.unwrap_err());
        assert!(e.contains(&format!("這台裝置是 {who}，不支援")), "{e}");
    }
    // 相符的可以
    runs::create_run(&s.pool, &script_run(sh, Target::Device(linux)), &alice)
        .await
        .unwrap();
    // 群組管理員：範圍外的裝置仍是範圍錯誤，不洩漏作業系統
    let gary = Actor {
        username: "gary".into(),
        platform: false,
        groups: vec![],
    };
    let e = err(
        runs::create_run(&s.pool, &run("apply", Target::Device(linux)), &gary)
            .await
            .unwrap_err(),
    );
    assert!(e.contains("不在你的管理範圍"), "{e}");
}

#[sqlx::test(migrations = false)]
async fn collect_goes_to_all_os(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (g, _) = mixed_group(&s).await;
    let (_, count, skipped) =
        runs::create_run(&s.pool, &run("collect", Target::Group(g)), &platform("a"))
            .await
            .unwrap();
    assert_eq!((count, skipped), (3, 0));
}

#[sqlx::test(migrations = false)]
async fn pending_for_carries_language(pool: PgPool) {
    let s = TestServer::start(pool).await;
    let (_, ids) = mixed_group(&s).await;
    let sid = sh_script(&s).await;
    runs::create_run(
        &s.pool,
        &script_run(sid, Target::Device(ids[2])),
        &platform("alice"),
    )
    .await
    .unwrap();
    let cmds = endpoint_server::commands::api::pending_for(&s.pool, ids[2], false)
        .await
        .unwrap();
    assert_eq!(
        cmds[0].script.as_ref().unwrap().language,
        ScriptLanguage::Sh
    );
}
