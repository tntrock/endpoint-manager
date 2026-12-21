//! 私有 CA：根 CA（應離線保存）→ 中繼 CA（伺服器持有）→ 裝置／伺服器憑證。

use std::path::Path;

use anyhow::Context;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::Duration;
use uuid::Uuid;

pub const DEVICE_CERT_DAYS: i64 = 365;
const SERVER_CERT_DAYS: i64 = 825;
/// 到期前這麼多天開始提醒
pub const EXPIRY_WARN_DAYS: i64 = 60;

/// 伺服器自己的憑證與到期日。伺服器憑證過期時，所有 Agent 會同時連不上
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertExpiry {
    /// 檔名去掉 .pem：server、intermediate、root
    pub name: &'static str,
    pub label: &'static str,
    pub not_after: time::OffsetDateTime,
}

impl CertExpiry {
    /// 剩下幾天；已過期是負數或 0
    pub fn days_left(&self, now: time::OffsetDateTime) -> i64 {
        (self.not_after - now).whole_days()
    }

    pub fn expires_soon(&self, now: time::OffsetDateTime) -> bool {
        self.days_left(now) < EXPIRY_WARN_DAYS
    }
}

/// 快到期的憑證寫進日誌；回傳有幾張
pub fn warn_expiring(certs: &[CertExpiry], now: time::OffsetDateTime) -> usize {
    let soon = certs.iter().filter(|c| c.expires_soon(now));
    soon.inspect(
        |c| tracing::warn!(cert = c.name, not_after = %c.not_after, "certificate expires soon"),
    )
    .count()
}

/// 檔案裡第一張憑證
fn first_cert(path: &Path) -> anyhow::Result<rustls::pki_types::CertificateDer<'static>> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    CertificateDer::pem_file_iter(path)
        .with_context(|| format!("reading {}", path.display()))?
        .next()
        .with_context(|| format!("{} is empty", path.display()))?
        .with_context(|| format!("parsing {}", path.display()))
}

fn not_after(path: &Path) -> anyhow::Result<time::OffsetDateTime> {
    let der = first_cert(path)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)?;
    Ok(cert.validity().not_after.to_datetime())
}

pub fn expiries(dir: &Path) -> anyhow::Result<Vec<CertExpiry>> {
    [
        ("server", "伺服器憑證"),
        ("intermediate", "中繼 CA"),
        ("root", "根 CA"),
    ]
    .into_iter()
    .map(|(name, label)| {
        Ok(CertExpiry {
            name,
            label,
            not_after: not_after(&dir.join(format!("{name}.pem")))?,
        })
    })
    .collect()
}

pub struct IssuedCert {
    pub serial: String,
    pub fingerprint: String,
    pub pem: String,
    pub not_after: time::OffsetDateTime,
}

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    chain_pem: String,
    root_pem: String,
}

/// server.pem 第一張（伺服器）憑證的 SAN：DNS 名稱與 IP。
pub fn server_names(dir: &Path) -> anyhow::Result<Vec<String>> {
    use x509_parser::extensions::GeneralName;
    let der = first_cert(&dir.join("server.pem"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der)?;
    let mut names = Vec::new();
    if let Some(san) = cert.subject_alternative_name()? {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(d) => names.push(d.to_string()),
                GeneralName::IPAddress(b) => {
                    if let Ok(v4) = <[u8; 4]>::try_from(*b) {
                        names.push(std::net::Ipv4Addr::from(v4).to_string());
                    } else if let Ok(v6) = <[u8; 16]>::try_from(*b) {
                        names.push(std::net::Ipv6Addr::from(v6).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    Ok(names)
}

/// 憑證時間以秒為單位：去掉小數秒
fn to_time(dt: time::OffsetDateTime) -> time::OffsetDateTime {
    dt.replace_nanosecond(0).expect("valid nanosecond")
}

fn cn(name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn
}

/// 128-bit 隨機序號；首位元組確保 1..=0x7f，DER 編碼後長度固定、不會補零。
fn random_serial() -> [u8; 16] {
    let mut s = Uuid::new_v4().into_bytes();
    s[0] = (s[0] & 0x7f).max(1);
    s
}

pub fn fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

pub fn device_id_of(der: &[u8]) -> Option<Uuid> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let cn = cert.subject().iter_common_name().next()?.as_str().ok()?;
    Uuid::parse_str(cn).ok()
}

fn write_secret(path: &Path, contents: &str) -> anyhow::Result<()> {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

pub fn init_ca(dir: &Path, server_names: Vec<String>) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    let now = time::OffsetDateTime::now_utc();

    let mut root_params = CertificateParams::default();
    root_params.distinguished_name = cn("Endpoint Manager Root CA");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    root_params.not_before = to_time(now - Duration::minutes(5));
    root_params.not_after = to_time(now + Duration::days(3650));
    let root_key = KeyPair::generate()?;
    let root_cert = root_params.self_signed(&root_key)?;
    let root_key_pem = root_key.serialize_pem();
    let root_issuer = Issuer::new(root_params, root_key);

    let mut int_params = CertificateParams::default();
    int_params.distinguished_name = cn("Endpoint Manager Intermediate CA");
    int_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    int_params.use_authority_key_identifier_extension = true;
    int_params.not_before = to_time(now - Duration::minutes(5));
    int_params.not_after = to_time(now + Duration::days(1825));
    let int_key = KeyPair::generate()?;
    let int_cert = int_params.signed_by(&int_key, &root_issuer)?;
    let int_key_pem = int_key.serialize_pem();
    let int_issuer = Issuer::new(int_params, int_key);

    let (srv_cert, srv_key) = issue_server_cert(
        server_names,
        &int_issuer,
        now,
        now + Duration::days(SERVER_CERT_DAYS),
    )?;

    std::fs::write(dir.join("root.pem"), root_cert.pem())?;
    write_secret(&dir.join("root.key"), &root_key_pem)?;
    std::fs::write(dir.join("intermediate.pem"), int_cert.pem())?;
    write_secret(&dir.join("intermediate.key"), &int_key_pem)?;
    std::fs::write(
        dir.join("server.pem"),
        format!("{}{}", srv_cert, int_cert.pem()),
    )?;
    write_secret(&dir.join("server.key"), &srv_key)?;
    Ok(())
}

/// 簽發伺服器憑證；回傳（憑證, 私鑰）的 PEM
fn issue_server_cert(
    names: Vec<String>,
    issuer: &Issuer<'_, KeyPair>,
    now: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> anyhow::Result<(String, String)> {
    let mut params = CertificateParams::new(names)?;
    params.distinguished_name = cn("Endpoint Manager Server");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.not_before = to_time(now - Duration::minutes(5));
    params.not_after = to_time(not_after);
    let key = KeyPair::generate()?;
    let cert = params.signed_by(&key, issuer)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// 重新簽發伺服器憑證（新的金鑰）。`names` 空白時沿用現有憑證的名稱；舊檔改名為 `*.old`。
/// Agent 只信任根憑證，所以不必更新 Agent。回傳新的到期日，伺服器重新啟動後生效
pub fn renew_server_cert(
    dir: &Path,
    names: Vec<String>,
    now: time::OffsetDateTime,
) -> anyhow::Result<time::OffsetDateTime> {
    let int_path = dir.join("intermediate.pem");
    let int_pem = std::fs::read_to_string(&int_path).context("reading intermediate.pem")?;
    let int_der = first_cert(&int_path)?;
    let old = first_cert(&dir.join("server.pem"))?;
    {
        let (_, int) = x509_parser::parse_x509_certificate(&int_der)?;
        let (_, old) = x509_parser::parse_x509_certificate(&old)?;
        anyhow::ensure!(
            old.issuer() == int.subject(),
            "server.pem was not issued by this CA; renew it where it came from"
        );
    }
    let int_expiry = not_after(&int_path)?;
    anyhow::ensure!(int_expiry > now, "the intermediate CA has expired");
    let names = if names.is_empty() {
        server_names(dir)?
    } else {
        names
    };
    // 不能比簽發它的中繼 CA 晚到期
    let expiry = to_time((now + Duration::days(SERVER_CERT_DAYS)).min(int_expiry));
    let ca = Ca::load(dir)?;
    let (cert, key) = issue_server_cert(names, &ca.issuer, now, expiry)?;
    // 先寫好新檔再換：寫到一半失敗時，現有的憑證還在
    std::fs::write(dir.join("server.pem.new"), format!("{cert}{int_pem}"))?;
    write_secret(&dir.join("server.key.new"), &key)?;
    for f in ["server.pem", "server.key"] {
        std::fs::rename(dir.join(f), dir.join(format!("{f}.old")))?;
        std::fs::rename(dir.join(format!("{f}.new")), dir.join(f))?;
    }
    Ok(expiry)
}

impl Ca {
    pub fn load(dir: &Path) -> anyhow::Result<Ca> {
        let read =
            |f: &str| std::fs::read_to_string(dir.join(f)).with_context(|| format!("reading {f}"));
        let int_pem = read("intermediate.pem")?;
        let int_key = KeyPair::from_pem(&read("intermediate.key")?)?;
        let issuer = Issuer::from_ca_cert_pem(&int_pem, int_key)?;
        let root_pem = read("root.pem")?;
        let chain_pem = format!("{int_pem}{root_pem}");
        Ok(Ca {
            issuer,
            chain_pem,
            root_pem,
        })
    }

    pub fn chain_pem(&self) -> &str {
        &self.chain_pem
    }

    pub fn root_pem(&self) -> &str {
        &self.root_pem
    }

    /// 只取 CSR 的公鑰；主體、用途、效期一律由伺服器決定。
    pub fn sign_device_csr(
        &self,
        csr_pem: &str,
        device_id: Uuid,
        now: time::OffsetDateTime,
    ) -> anyhow::Result<IssuedCert> {
        let mut params = CertificateParams::default();
        params.distinguished_name = cn(&device_id.to_string());
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        self.sign(params, csr_pem, now)
    }

    /// 分點快取：同一張憑證當 HTTPS 伺服器（給端點連）也當用戶端（連中央）。
    /// SAN 是快取對外的主機名稱與 IP（rcgen 會把 IP 字串寫成 IP 類型）。
    pub fn sign_cache_csr(
        &self,
        csr_pem: &str,
        cache_id: i64,
        dns_names: &[String],
        now: time::OffsetDateTime,
    ) -> anyhow::Result<IssuedCert> {
        let mut params = CertificateParams::new(dns_names.to_vec()).context("invalid DNS name")?;
        params.distinguished_name = cn(&format!("cache-{cache_id}"));
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        self.sign(params, csr_pem, now)
    }

    /// 只取 CSR 的公鑰，序號與效期由這裡決定
    fn sign(
        &self,
        mut params: CertificateParams,
        csr_pem: &str,
        now: time::OffsetDateTime,
    ) -> anyhow::Result<IssuedCert> {
        let csr = CertificateSigningRequestParams::from_pem(csr_pem).context("invalid CSR")?;
        let serial = random_serial();
        let not_after = now + Duration::days(DEVICE_CERT_DAYS);
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.not_before = to_time(now - Duration::minutes(5));
        params.not_after = to_time(not_after);
        params.use_authority_key_identifier_extension = true;

        let cert = params.signed_by(&csr.public_key, &self.issuer)?;
        Ok(IssuedCert {
            serial: hex::encode(serial),
            fingerprint: fingerprint(cert.der()),
            pem: cert.pem(),
            not_after: to_time(not_after),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};

    fn csr() -> String {
        let key = KeyPair::generate().unwrap();
        CertificateParams::default()
            .serialize_request(&key)
            .unwrap()
            .pem()
            .unwrap()
    }

    #[test]
    fn init_then_sign_device_cert() {
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), vec!["localhost".into()]).unwrap();
        for f in [
            "root.pem",
            "root.key",
            "intermediate.pem",
            "intermediate.key",
            "server.pem",
            "server.key",
        ] {
            assert!(dir.path().join(f).exists(), "{f} missing");
        }

        let ca = Ca::load(dir.path()).unwrap();
        let id = Uuid::new_v4();
        let now = time::OffsetDateTime::now_utc();
        let issued = ca.sign_device_csr(&csr(), id, now).unwrap();

        let der = pem_to_der(&issued.pem);
        assert_eq!(device_id_of(&der), Some(id));
        assert_eq!(fingerprint(&der), issued.fingerprint);
        assert_eq!(issued.serial.len(), 32);
        assert!(
            (issued.not_after - now - time::Duration::days(DEVICE_CERT_DAYS))
                .whole_seconds()
                .abs()
                < 5
        );
        assert_eq!(ca.chain_pem().matches("BEGIN CERTIFICATE").count(), 2);
    }

    #[test]
    fn server_cert_can_be_renewed() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        init_ca(d, vec!["em.example.com".into(), "10.0.0.5".into()]).unwrap();
        let before = expiries(d).unwrap();
        let old_key = std::fs::read(d.join("server.key")).unwrap();
        let later = time::OffsetDateTime::now_utc() + Duration::days(800);
        assert_eq!(before[0].days_left(later), 24);
        assert_eq!(warn_expiring(&before, later), 1, "只有伺服器憑證");
        assert_eq!(warn_expiring(&before, later - Duration::days(100)), 0);

        // 沒指定名稱：沿用；不需要離線保存的 root.key
        std::fs::remove_file(d.join("root.key")).unwrap();
        let until = renew_server_cert(d, vec![], later).unwrap();
        assert_eq!(server_names(d).unwrap(), ["em.example.com", "10.0.0.5"]);
        let after = expiries(d).unwrap();
        assert_eq!(after[0].not_after, until);
        assert_eq!(after[0].days_left(later), 824);
        assert_eq!(after[1..], before[1..]);
        assert_eq!(std::fs::read(d.join("server.key.old")).unwrap(), old_key);
        assert_ne!(std::fs::read(d.join("server.key")).unwrap(), old_key);

        // 不會比中繼 CA 晚到期；中繼 CA 過期就不能簽
        let near_end = before[1].not_after - Duration::days(10);
        let until = renew_server_cert(d, vec!["new.example.com".into()], near_end).unwrap();
        assert_eq!(until, before[1].not_after);
        assert_eq!(server_names(d).unwrap(), ["new.example.com"]);
        assert!(renew_server_cert(d, vec![], before[1].not_after).is_err());
    }

    /// 換成其他 CA 簽發的憑證後，不能用自己的蓋掉
    #[test]
    fn foreign_server_cert_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), vec!["localhost".into()]).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::default().self_signed(&key).unwrap();
        std::fs::write(dir.path().join("server.pem"), cert.pem()).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let e = renew_server_cert(dir.path(), vec![], now).unwrap_err();
        assert!(e.to_string().contains("not issued by this CA"), "{e}");
    }

    #[test]
    fn serials_are_unique() {
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), vec!["localhost".into()]).unwrap();
        let ca = Ca::load(dir.path()).unwrap();
        let a = ca
            .sign_device_csr(&csr(), Uuid::new_v4(), time::OffsetDateTime::now_utc())
            .unwrap();
        let b = ca
            .sign_device_csr(&csr(), Uuid::new_v4(), time::OffsetDateTime::now_utc())
            .unwrap();
        assert_ne!(a.serial, b.serial);
    }

    #[test]
    fn garbage_csr_is_error() {
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), vec!["localhost".into()]).unwrap();
        let ca = Ca::load(dir.path()).unwrap();
        assert!(
            ca.sign_device_csr("not a csr", Uuid::new_v4(), time::OffsetDateTime::now_utc())
                .is_err()
        );
    }

    #[test]
    fn server_names_and_root_pem() {
        let dir = tempfile::tempdir().unwrap();
        init_ca(dir.path(), vec!["em.example.com".into(), "10.1.2.3".into()]).unwrap();
        assert_eq!(
            server_names(dir.path()).unwrap(),
            vec!["em.example.com", "10.1.2.3"]
        );
        let ca = Ca::load(dir.path()).unwrap();
        assert_eq!(
            ca.root_pem(),
            std::fs::read_to_string(dir.path().join("root.pem")).unwrap()
        );
    }

    fn pem_to_der(pem: &str) -> Vec<u8> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        CertificateDer::from_pem_slice(pem.as_bytes())
            .unwrap()
            .to_vec()
    }
}
