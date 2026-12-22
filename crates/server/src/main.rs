use std::path::Path;

use anyhow::{Context, bail};
use endpoint_server::{config::Config, tokens};

const USAGE: &str = "usage:
  endpoint-server serve
  endpoint-server ca-init <dir> <server-dns-name>...
  endpoint-server server-cert-renew <dir> [server-dns-name...]   (keeps the current names if none given)
  endpoint-server token-create <name> <max_uses> [group_name] [valid_days]
  endpoint-server admin-create <username>   (password from stdin)
  endpoint-server admin-reset-mfa <username>   (clears two-step verification)
  endpoint-server agent-msi <template.msi> <out.msi> <server_url> <token>
  endpoint-server vuln-fetch <out.json.gz>   (downloads vulnerability data for an offline server)";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env().add_directive("info".parse()?),
        )
        .init();
    #[allow(deprecated)] // ring 沒有後量子演算法，專案目前統一使用 ring
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("crypto provider already installed"))?;

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => endpoint_server::serve(Config::from_env()?).await,
        Some("admin-create") if args.len() >= 2 => {
            let cfg = Config::from_env()?;
            let pool = sqlx::PgPool::connect(&cfg.database_url).await?;
            endpoint_server::db::migrate(&pool).await?;
            eprintln!(
                "輸入密碼（至少 {} 字元）：",
                endpoint_server::web::auth::MIN_PASSWORD_LEN
            );
            let mut pw = String::new();
            std::io::stdin().read_line(&mut pw)?;
            let id = endpoint_server::accounts::create(
                &pool,
                &endpoint_server::accounts::NewAdmin {
                    username: args[1].clone(),
                    password: pw.trim_end_matches(['\r', '\n']).to_string(),
                    role: endpoint_server::web::auth::Role::Platform,
                    groups: vec![],
                },
                "cli",
            )
            .await?;
            println!("platform admin id {id} created");
            Ok(())
        }
        Some("admin-reset-mfa") if args.len() >= 2 => {
            let cfg = Config::from_env()?;
            let pool = sqlx::PgPool::connect(&cfg.database_url).await?;
            endpoint_server::db::migrate(&pool).await?;
            endpoint_server::mfa::reset_by_username(&pool, &args[1]).await?;
            println!(
                "two-step verification cleared for {}; all of its sessions were signed out",
                args[1]
            );
            Ok(())
        }
        Some("ca-init") if args.len() >= 3 => {
            endpoint_server::ca::init_ca(Path::new(&args[1]), args[2..].to_vec())?;
            println!(
                "CA 已建立於 {}。請將 root.key 移到離線儲存媒體後從伺服器刪除。",
                args[1]
            );
            Ok(())
        }
        Some("server-cert-renew") if args.len() >= 2 => {
            let until = endpoint_server::ca::renew_server_cert(
                Path::new(&args[1]),
                args[2..].to_vec(),
                time::OffsetDateTime::now_utc(),
            )?;
            println!(
                "已更新 {}/server.pem，有效至 {}。重新啟動伺服器後生效；舊檔保留為 *.old。",
                args[1],
                until.date()
            );
            Ok(())
        }
        Some("token-create") if args.len() >= 3 => {
            let cfg = Config::from_env()?;
            let pool = sqlx::PgPool::connect(&cfg.database_url).await?;
            endpoint_server::db::migrate(&pool).await?;
            let max_uses: i32 = args[2].parse().context("max_uses")?;
            let days: Option<i64> = args
                .get(4)
                .map(|d| d.parse())
                .transpose()
                .context("valid_days")?;
            let (id, token) = tokens::create_token_cli(
                &pool,
                &args[1],
                max_uses,
                args.get(3).map(String::as_str),
                days,
            )
            .await?;
            println!("token id {id}：{token}\n（明碼只顯示這一次）");
            Ok(())
        }
        Some("agent-msi") if args.len() >= 5 => {
            let ca_dir = std::path::PathBuf::from(
                std::env::var("EM_CA_DIR").unwrap_or_else(|_| "./pki".into()),
            );
            let names = endpoint_server::ca::server_names(&ca_dir)?;
            let url = endpoint_server::installer::normalize_server_url(&args[3], &names)
                .map_err(|m| anyhow::anyhow!(m))?;
            let root = std::fs::read_to_string(ca_dir.join("root.pem")).context("root.pem")?;
            let template = std::fs::read(&args[1]).context("template")?;
            let msi = endpoint_server::installer::build_msi(&template, &url, &args[4], &root)?;
            std::fs::write(&args[2], msi)?;
            println!("已產生 {}（內含註冊金鑰，請妥善保管）", args[2]);
            Ok(())
        }
        Some("vuln-fetch") if args.len() == 2 => {
            use endpoint_server::vulns::fetch;
            let now = time::OffsetDateTime::now_utc();
            let b = fetch::bundle(&fetch::client()?, &fetch::Sources::default(), now).await?;
            std::fs::write(&args[1], b.to_gz()?).with_context(|| args[1].clone())?;
            println!(
                "已寫入 {}，請到管理網頁的「弱點 → 資料來源」匯入。",
                args[1]
            );
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
}
