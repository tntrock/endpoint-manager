//! 弱點比對（規格 `2026-12-22-vulnerabilities-design.md`）：第一期是 Windows 系統漏洞。
//!
//! 全部漏洞資料放在記憶體（[`VulnSet`]），以「版本 → 修正版號」判斷。
//! 結果只跟裝置的 Windows 版本有關，所以不逐台存進資料庫。

pub mod fetch;
pub mod kev;
pub mod msrc;
pub mod store;

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};
use uuid::Uuid;

/// 超過這麼久沒有更新就算資料過舊
pub const STALE: time::Duration = time::Duration::days(7);
/// 只留最近幾天的微軟文件（24 個月）
pub const KEEP_DAYS: i64 = 731;
/// 某個 Windows 版本最近一次修正比全部資料最新的修正早這麼多，就是已停止支援
/// （微軟每個月都會發佈修正，留兩個月的餘裕）
const UNSUPPORTED_AFTER: time::Duration = time::Duration::days(75);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// 微軟沒有評等
    Unrated,
    Low,
    Moderate,
    Important,
    Critical,
}

impl Severity {
    pub const RATED: [Severity; 4] = [
        Severity::Critical,
        Severity::Important,
        Severity::Moderate,
        Severity::Low,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Unrated => "",
            Severity::Low => "low",
            Severity::Moderate => "moderate",
            Severity::Important => "important",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Severity {
        Severity::RATED
            .into_iter()
            .find(|x| x.as_str().eq_ignore_ascii_case(s))
            .unwrap_or(Severity::Unrated)
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Unrated => "未評等",
            Severity::Low => "低",
            Severity::Moderate => "中",
            Severity::Important => "重要",
            Severity::Critical => "重大",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Vuln {
    pub cve: String,
    pub title: String,
    pub severity: Severity,
    pub cvss: Option<f32>,
    /// 微軟標示已遭利用，或列在 KEV
    pub exploited: bool,
    /// 修正發佈日
    pub released: Date,
    /// KEV 要求的修正期限
    pub due: Option<Date>,
    pub ransomware: bool,
}

impl Vuln {
    /// 排序：已遭利用 → 嚴重程度 → CVSS → 新的在前
    pub fn rank(&self) -> impl Ord + use<> {
        (
            self.exploited,
            self.severity,
            self.cvss.map(|c| (c * 10.0) as i32),
            self.released,
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Fix {
    /// [`VulnSet::vulns`] 的索引
    pub vuln: usize,
    pub ubr: u32,
    pub hotpatch: Option<u32>,
    pub kb: String,
}

/// 一個 Windows 版本：用戶端與伺服器可能是同一個組建號（24H2 與 Server 2025 都是 26100），
/// 修正版號卻不同
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Product {
    pub server: bool,
    pub build: u32,
}

#[derive(Debug, Default, PartialEq)]
pub struct WinBuild {
    pub fixes: Vec<Fix>,
    /// 已知的 Hotpatch 版號。只有版號剛好在這裡的裝置適用 Hotpatch 的標準：
    /// Hotpatch 的版號比同月的一般更新小，用「大於等於」會把裝了預覽更新的裝置誤判為已修正
    hotpatches: HashSet<u32>,
    last_fix: Option<Date>,
}

impl WinBuild {
    fn affects(&self, f: &Fix, ubr: u32) -> bool {
        match f.hotpatch {
            Some(h) if self.hotpatches.contains(&ubr) => ubr < h.min(f.ubr),
            _ => ubr < f.ubr,
        }
    }

    /// 修好全部需要的版號與 KB
    pub fn latest(&self) -> Option<&Fix> {
        self.fixes.iter().max_by_key(|f| f.ubr)
    }
}

/// 為什麼判斷不完整；不能當成「沒有漏洞」
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    Known,
    /// 還沒有漏洞資料
    NoFeed,
    /// Agent 沒有回報完整的 Windows 版號
    NoVersion,
    /// 漏洞資料沒有這個 Windows 版本
    UnknownBuild,
    /// 微軟已停止提供修正
    Unsupported,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Known => "",
            State::NoFeed => "還沒有漏洞資料",
            State::NoVersion => "Agent 沒有回報完整的 Windows 版號",
            State::UnknownBuild => "漏洞資料沒有這個 Windows 版本（太舊、太新或預覽版）",
            State::Unsupported => "這個 Windows 版本已停止支援，微軟不再提供修正",
        }
    }
}

pub struct Assessment<'a> {
    pub state: State,
    /// 沒修正的漏洞
    pub open: Vec<&'a Fix>,
}

#[derive(Default)]
pub struct VulnSet {
    pub version: Uuid,
    pub vulns: Vec<Vuln>,
    windows: HashMap<Product, WinBuild>,
    /// 全部資料中最新的修正
    newest: Option<Date>,
    /// 微軟資料的時間
    pub updated: Option<OffsetDateTime>,
}

/// 內容很大：記錄只印筆數
impl std::fmt::Debug for VulnSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VulnSet")
            .field("version", &self.version)
            .field("vulns", &self.vulns.len())
            .finish_non_exhaustive()
    }
}

/// 版本相同內容就相同
impl PartialEq for VulnSet {
    fn eq(&self, other: &Self) -> bool {
        self.version == other.version
    }
}

impl VulnSet {
    pub fn new(version: Uuid, vulns: Vec<Vuln>, updated: Option<OffsetDateTime>) -> Self {
        Self {
            version,
            vulns,
            updated,
            ..Self::default()
        }
    }

    pub fn add(&mut self, p: Product, fix: Fix) {
        let released = Some(self.vulns[fix.vuln].released);
        self.newest = self.newest.max(released);
        let b = self.windows.entry(p).or_default();
        b.hotpatches.extend(fix.hotpatch);
        b.last_fix = b.last_fix.max(released);
        b.fixes.push(fix);
    }

    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    pub fn is_stale(&self, now: OffsetDateTime) -> bool {
        self.updated.is_none_or(|t| now - t > STALE)
    }

    pub fn build(&self, p: Product) -> Option<&WinBuild> {
        self.windows.get(&p)
    }

    /// 有修正這個漏洞的 Windows 版本
    pub fn fixed_in(&self, vuln: usize) -> Vec<(Product, &Fix)> {
        let mut out: Vec<_> = self
            .windows
            .iter()
            .flat_map(|(p, b)| {
                b.fixes
                    .iter()
                    .filter(|f| f.vuln == vuln)
                    .map(move |f| (*p, f))
            })
            .collect();
        out.sort_by_key(|(p, _)| *p);
        out
    }

    pub fn assess(&self, version: Option<(Product, u32)>) -> Assessment<'_> {
        let none = |state| Assessment {
            state,
            open: vec![],
        };
        if self.is_empty() {
            return none(State::NoFeed);
        }
        let Some((p, ubr)) = version else {
            return none(State::NoVersion);
        };
        let Some(b) = self.windows.get(&p) else {
            return none(State::UnknownBuild);
        };
        let supported = b
            .last_fix
            .zip(self.newest)
            .is_some_and(|(last, newest)| newest - last <= UNSUPPORTED_AFTER);
        Assessment {
            state: if supported {
                State::Known
            } else {
                State::Unsupported
            },
            open: b.fixes.iter().filter(|f| b.affects(f, ubr)).collect(),
        }
    }
}

/// 裝置回報的版本；作業系統名稱含 Server 就是伺服器版
pub fn device_version(
    server: bool,
    build: Option<&str>,
    ubr: Option<u32>,
) -> Option<(Product, u32)> {
    let build = build?.trim().parse().ok()?;
    Some((Product { server, build }, ubr?))
}

/// Windows 版本給人看的名稱
pub fn product_label(p: Product) -> String {
    let name = match (p.server, p.build) {
        (true, 14393) => "Windows Server 2016",
        (true, 17763) => "Windows Server 2019",
        (true, 20348) => "Windows Server 2022",
        (true, 25398) => "Windows Server 23H2",
        (true, 26100) => "Windows Server 2025",
        (false, 10240) => "Windows 10 1507",
        (false, 14393) => "Windows 10 1607",
        (false, 17763) => "Windows 10 1809",
        (false, 19043) => "Windows 10 21H1",
        (false, 19044) => "Windows 10 21H2",
        (false, 19045) => "Windows 10 22H2",
        (false, 22621) => "Windows 11 22H2",
        (false, 22631) => "Windows 11 23H2",
        (false, 26100) => "Windows 11 24H2",
        (false, 26200) => "Windows 11 25H2",
        (false, 26300) => "Windows 11 26H2",
        (false, 28000) => "Windows 11 26H1",
        (true, b) => return format!("Windows Server（組建 {b}）"),
        (false, b) => return format!("Windows（組建 {b}）"),
    };
    name.into()
}

/// 匯入檔的日期（`YYYY-MM-DD`）
pub(crate) mod iso_date {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use time::Date;

    pub fn serialize<S: Serializer>(d: &Date, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&protocol::timefmt::format_date(*d))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Date, D::Error> {
        let s = String::deserialize(d)?;
        protocol::timefmt::parse_date(&s).map_err(D::Error::custom)
    }
}

/// CVE 編號：年份四碼、流水號四碼以上
pub fn valid_cve(s: &str) -> bool {
    let digits = |x: &str| x.bytes().all(|b| b.is_ascii_digit());
    s.strip_prefix("CVE-")
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(y, n)| y.len() == 4 && (4..=12).contains(&n.len()) && digits(y) && digits(n))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use time::macros::{date, datetime};

    pub(crate) fn vuln(cve: &str, severity: Severity, exploited: bool, released: Date) -> Vuln {
        Vuln {
            cve: cve.into(),
            title: format!("{cve} title"),
            severity,
            cvss: None,
            exploited,
            released,
            due: None,
            ransomware: false,
        }
    }

    pub(crate) fn fix(vuln: usize, ubr: u32, hotpatch: Option<u32>) -> Fix {
        Fix {
            vuln,
            ubr,
            hotpatch,
            kb: "5000001".into(),
        }
    }

    const CLIENT: Product = Product {
        server: false,
        build: 26100,
    };
    const SERVER: Product = Product {
        server: true,
        build: 26100,
    };
    const OLD: Product = Product {
        server: false,
        build: 19044,
    };

    fn set() -> VulnSet {
        let mut s = VulnSet::new(
            Uuid::nil(),
            vec![
                vuln(
                    "CVE-2026-1001",
                    Severity::Critical,
                    true,
                    date!(2026 - 11 - 10),
                ),
                vuln(
                    "CVE-2026-1002",
                    Severity::Important,
                    false,
                    date!(2026 - 12 - 08),
                ),
                vuln("CVE-2026-1003", Severity::Low, false, date!(2026 - 09 - 08)),
            ],
            Some(datetime!(2026-12-20 0:00 UTC)),
        );
        s.add(CLIENT, fix(0, 10187, Some(10100)));
        s.add(CLIENT, fix(1, 10248, Some(10185)));
        s.add(SERVER, fix(1, 34029, Some(33917)));
        s.add(OLD, fix(2, 7725, None));
        s
    }

    fn open(s: &VulnSet, p: Product, ubr: u32) -> Vec<&str> {
        s.assess(Some((p, ubr)))
            .open
            .iter()
            .map(|f| s.vulns[f.vuln].cve.as_str())
            .collect()
    }

    #[test]
    fn compares_the_fixed_revision() {
        let s = set();
        assert_eq!(
            open(&s, CLIENT, 9999),
            ["CVE-2026-1001", "CVE-2026-1002"],
            "低於修正版號"
        );
        assert_eq!(open(&s, CLIENT, 10247), ["CVE-2026-1002"]);
        assert!(open(&s, CLIENT, 10248).is_empty(), "剛好等於就是已修正");
        assert!(open(&s, CLIENT, 11000).is_empty());
        assert_eq!(
            open(&s, SERVER, 30000),
            ["CVE-2026-1002"],
            "同組建號的伺服器版用自己的修正版號"
        );
    }

    /// 預覽更新的版號落在 Hotpatch 與一般更新之間：沒有當月的修正，不能算已修正
    #[test]
    fn hotpatch_applies_only_to_hotpatched_devices() {
        let s = set();
        assert!(open(&s, CLIENT, 10185).is_empty(), "裝了當月 Hotpatch");
        assert_eq!(open(&s, CLIENT, 10229), ["CVE-2026-1002"], "預覽更新");
        assert_eq!(
            open(&s, CLIENT, 10100),
            ["CVE-2026-1002"],
            "上個月 Hotpatch"
        );
    }

    #[test]
    fn incomplete_results_are_not_reported_as_clean() {
        let s = set();
        let state = |v| s.assess(v).state;
        assert_eq!(state(Some((CLIENT, 1))), State::Known);
        assert_eq!(state(None), State::NoVersion);
        assert_eq!(
            state(Some((
                Product {
                    server: false,
                    build: 7601
                },
                1
            ))),
            State::UnknownBuild
        );
        let a = s.assess(Some((OLD, 1)));
        assert_eq!((a.state, a.open.len()), (State::Unsupported, 1));
        assert_eq!(
            VulnSet::default().assess(Some((CLIENT, 1))).state,
            State::NoFeed
        );
        for st in [
            State::NoFeed,
            State::NoVersion,
            State::UnknownBuild,
            State::Unsupported,
        ] {
            assert!(!st.label().is_empty());
        }
    }

    #[test]
    fn staleness_and_latest() {
        let s = set();
        assert!(!s.is_stale(datetime!(2026-12-27 0:00 UTC)));
        assert!(s.is_stale(datetime!(2026-12-27 0:01 UTC)));
        assert!(VulnSet::default().is_stale(datetime!(2026-12-27 0:00 UTC)));
        assert_eq!(s.build(CLIENT).unwrap().latest().unwrap().ubr, 10248);
        assert_eq!(s.fixed_in(1).len(), 2);
        assert!(format!("{s:?}").contains("vulns: 3"));
    }

    #[test]
    fn device_versions_and_labels() {
        assert_eq!(
            device_version(true, Some("26100"), Some(5)),
            Some((SERVER, 5))
        );
        assert_eq!(device_version(true, Some("26100"), None), None);
        assert_eq!(device_version(true, Some("x"), Some(5)), None);
        assert_eq!(device_version(true, None, Some(5)), None);
        assert_eq!(product_label(SERVER), "Windows Server 2025");
        assert_eq!(product_label(CLIENT), "Windows 11 24H2");
        assert!(
            product_label(Product {
                server: true,
                build: 1
            })
            .contains("組建 1")
        );
        assert!(
            product_label(Product {
                server: false,
                build: 1
            })
            .contains("組建 1")
        );
    }

    #[test]
    fn cve_ids_and_severity() {
        assert!(valid_cve("CVE-2026-1234") && valid_cve("CVE-2026-1234567"));
        for bad in [
            "",
            "CVE-26-1234",
            "CVE-2026-123",
            "ADV990001",
            "CVE-2026-12a4",
            "CVE-2026-1234/x",
        ] {
            assert!(!valid_cve(bad), "{bad}");
        }
        for s in Severity::RATED {
            assert_eq!(Severity::parse(s.as_str()), s);
            assert!(!s.label().is_empty());
        }
        assert_eq!(Severity::parse("Critical"), Severity::Critical);
        assert_eq!(Severity::parse("None"), Severity::Unrated);
        assert!(Severity::Critical > Severity::Important);
    }
}
