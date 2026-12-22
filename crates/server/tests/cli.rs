//! 直接執行 endpoint-server 的命令列。

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_endpoint-server"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn server_certificate_is_renewed_from_the_command_line() {
    let dir = tempfile::tempdir().unwrap();
    let pki = dir.path().to_str().unwrap();
    let pem = || std::fs::read_to_string(dir.path().join("server.pem")).unwrap();
    assert!(run(&["ca-init", pki, "em.example.com"]).status.success());
    let old = pem();

    let r = run(&["server-cert-renew", pki]);
    let out = String::from_utf8(r.stdout).unwrap();
    assert!(r.status.success() && out.contains("有效至"), "{out}");
    assert_ne!(pem(), old);
    let names = || endpoint_server::ca::server_names(dir.path()).unwrap();
    assert_eq!(names(), ["em.example.com"]);

    assert!(
        run(&["server-cert-renew", pki, "a.example.com", "10.0.0.5"])
            .status
            .success()
    );
    assert_eq!(names(), ["a.example.com", "10.0.0.5"]);

    // 目錄裡沒有 CA：失敗，不產生檔案
    let empty = tempfile::tempdir().unwrap();
    let r = run(&["server-cert-renew", empty.path().to_str().unwrap()]);
    assert!(!r.status.success());
    assert_eq!(std::fs::read_dir(empty.path()).unwrap().count(), 0);
}

/// 沒給檔名：失敗並顯示用法，不連外
#[test]
fn vuln_fetch_requires_a_file() {
    let r = run(&["vuln-fetch"]);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("vuln-fetch <out.json.gz>"));
}
