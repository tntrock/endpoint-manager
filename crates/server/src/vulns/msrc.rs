//! 微軟 MSRC 的 CVRF 文件：每月一份，列出每個 CVE 在各產品的修正版號。

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use time::Date;

use super::{Product, Severity, valid_cve};

/// 標題最長幾個字
const MAX_TITLE: usize = 300;

/// 文件清單的一筆
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DocInfo {
    #[serde(rename = "ID")]
    pub id: String,
    initial_release_date: String,
    /// 內容改版時會變
    #[serde(rename = "CurrentReleaseDate")]
    pub modified: String,
}

impl DocInfo {
    pub fn released(&self) -> Option<Date> {
        date_of(&self.initial_release_date)
    }

    /// 編號會放進網址
    pub fn valid(&self) -> bool {
        !self.id.is_empty()
            && self.id.len() <= 40
            && self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && self.modified.len() <= 40
            && self.released().is_some()
    }
}

#[derive(Deserialize)]
struct DocList {
    value: Vec<DocInfo>,
}

pub fn parse_list(raw: &[u8]) -> anyhow::Result<Vec<DocInfo>> {
    let list: DocList = serde_json::from_slice(raw)?;
    let out: Vec<DocInfo> = list.value.into_iter().filter(DocInfo::valid).collect();
    anyhow::ensure!(!out.is_empty(), "the document list is empty");
    Ok(out)
}

/// 匯入用的一份文件；離線匯入檔也是這個格式
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Doc {
    pub id: String,
    #[serde(with = "super::iso_date")]
    pub released: Date,
    pub modified: String,
    pub vulns: Vec<DocVuln>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocVuln {
    pub cve: String,
    pub title: String,
    pub severity: Severity,
    pub cvss: Option<f32>,
    pub exploited: bool,
    #[serde(with = "super::iso_date")]
    pub released: Date,
    pub fixes: Vec<DocFix>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocFix {
    pub server: bool,
    pub build: u32,
    pub ubr: u32,
    pub hotpatch: Option<u32>,
    pub kb: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Raw {
    product_tree: ProductTree,
    #[serde(default)]
    vulnerability: Vec<RawVuln>,
}

#[derive(Deserialize)]
struct ProductTree {
    #[serde(rename = "FullProductName")]
    names: Vec<RawProduct>,
}

#[derive(Deserialize)]
struct RawProduct {
    #[serde(rename = "ProductID")]
    id: String,
    #[serde(rename = "Value")]
    name: String,
}

#[derive(Default, Deserialize)]
struct Text {
    #[serde(rename = "Value")]
    value: Option<String>,
}

#[derive(Deserialize)]
struct RawVuln {
    #[serde(rename = "CVE")]
    cve: String,
    #[serde(rename = "Title")]
    title: Option<Text>,
    #[serde(rename = "Threats", default)]
    threats: Vec<RawThreat>,
    #[serde(rename = "CVSSScoreSets", default)]
    scores: Vec<RawScore>,
    #[serde(rename = "Remediations", default)]
    remediations: Vec<RawFix>,
    #[serde(rename = "RevisionHistory", default)]
    revisions: Vec<RawRevision>,
}

#[derive(Deserialize)]
struct RawThreat {
    #[serde(rename = "Description")]
    description: Option<Text>,
    #[serde(rename = "ProductID", default)]
    products: Vec<String>,
    #[serde(rename = "Type")]
    kind: i32,
}

#[derive(Deserialize)]
struct RawScore {
    #[serde(rename = "BaseScore")]
    base: f32,
    #[serde(rename = "ProductID", default)]
    products: Vec<String>,
}

#[derive(Deserialize)]
struct RawFix {
    #[serde(rename = "Description")]
    description: Option<Text>,
    #[serde(rename = "ProductID", default)]
    products: Vec<String>,
    #[serde(rename = "Type")]
    kind: i32,
    #[serde(rename = "SubType")]
    sub_type: Option<String>,
    #[serde(rename = "FixedBuild")]
    fixed_build: Option<String>,
}

#[derive(Deserialize)]
struct RawRevision {
    #[serde(rename = "Date")]
    date: String,
}

const THREAT_EXPLOIT: i32 = 1;
const THREAT_SEVERITY: i32 = 3;
const VENDOR_FIX: i32 = 2;

/// `2026-12-08T08:00:00` 的日期
fn date_of(s: &str) -> Option<Date> {
    protocol::timefmt::parse_date(s.get(..10)?).ok()
}

/// 只收 x64 用戶端與伺服器版；Agent 沒有回報架構，一律以 x64 判斷。
/// 回傳是不是伺服器版
fn windows_product(name: &str) -> Option<bool> {
    if name.starts_with("Windows Server") {
        Some(true)
    } else if name.starts_with("Windows 1") && name.contains("x64") {
        Some(false)
    } else {
        None
    }
}

/// `10.0.26100.10248` → (26100, 10248)
fn fixed_build(s: &str) -> Option<(u32, u32)> {
    let (build, ubr) = s.trim().strip_prefix("10.0.")?.split_once('.')?;
    let (build, ubr): (u32, u32) = (build.parse().ok()?, ubr.parse().ok()?);
    // 資料庫欄位是 INTEGER
    (build <= 1_000_000 && ubr <= 10_000_000).then_some((build, ubr))
}

/// 同一版本整理中的修正
#[derive(Default)]
struct Pending {
    regular: Option<(u32, String)>,
    hotpatch: Option<(u32, String)>,
}

fn lowest(slot: &mut Option<(u32, String)>, ubr: u32, kb: &str) {
    if slot.as_ref().is_none_or(|(u, _)| ubr < *u) {
        *slot = Some((ubr, kb.to_string()));
    }
}

/// 解析一份文件；只留有 Windows 修正版號的 CVE
pub fn parse_doc(info: &DocInfo, raw: &[u8]) -> anyhow::Result<Doc> {
    let raw: Raw = serde_json::from_slice(raw)?;
    let released = info
        .released()
        .ok_or_else(|| anyhow::anyhow!("invalid release date"))?;
    let windows: HashMap<&str, bool> = raw
        .product_tree
        .names
        .iter()
        .filter_map(|p| Some((p.id.as_str(), windows_product(&p.name)?)))
        .collect();
    let vulns = raw
        .vulnerability
        .iter()
        .filter(|v| valid_cve(&v.cve))
        .filter_map(|v| convert(v, &windows, released))
        .collect();
    Ok(Doc {
        id: info.id.clone(),
        released,
        modified: info.modified.clone(),
        vulns,
    })
}

fn convert(v: &RawVuln, windows: &HashMap<&str, bool>, doc_released: Date) -> Option<DocVuln> {
    let mut builds: BTreeMap<Product, Pending> = BTreeMap::new();
    for r in v.remediations.iter().filter(|r| r.kind == VENDOR_FIX) {
        let sub = r.sub_type.as_deref().unwrap_or("");
        // 服務堆疊更新的版號不是系統的 UBR
        if sub.contains("Servicing Stack") {
            continue;
        }
        let Some((build, ubr)) = r.fixed_build.as_deref().and_then(fixed_build) else {
            continue;
        };
        let kb: String = r
            .description
            .as_ref()
            .and_then(|d| d.value.as_deref())
            .filter(|k| (6..=8).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or("")
            .into();
        for server in r.products.iter().filter_map(|p| windows.get(p.as_str())) {
            let slot = builds
                .entry(Product {
                    server: *server,
                    build,
                })
                .or_default();
            if sub.contains("Hotpatch") {
                lowest(&mut slot.hotpatch, ubr, &kb);
            } else {
                lowest(&mut slot.regular, ubr, &kb);
            }
        }
    }
    if builds.is_empty() {
        return None;
    }
    let relevant =
        |ps: &[String]| ps.is_empty() || ps.iter().any(|p| windows.contains_key(p.as_str()));
    let severity = v
        .threats
        .iter()
        .filter(|t| t.kind == THREAT_SEVERITY && relevant(&t.products))
        .filter_map(|t| t.description.as_ref()?.value.as_deref())
        .map(Severity::parse)
        .max()
        .unwrap_or(Severity::Unrated);
    let exploited = v
        .threats
        .iter()
        .filter(|t| t.kind == THREAT_EXPLOIT)
        .filter_map(|t| t.description.as_ref()?.value.as_deref())
        .any(|d| d.contains("Exploited:Yes"));
    let cvss = v
        .scores
        .iter()
        .filter(|s| relevant(&s.products) && (0.0..=10.0).contains(&s.base))
        .map(|s| s.base)
        .reduce(f32::max);
    let title = v.title.as_ref().and_then(|t| t.value.as_deref());
    Some(DocVuln {
        cve: v.cve.clone(),
        title: title
            .unwrap_or(&v.cve)
            .trim()
            .chars()
            .take(MAX_TITLE)
            .collect(),
        severity,
        cvss,
        exploited,
        released: v
            .revisions
            .iter()
            .filter_map(|r| date_of(&r.date))
            .min()
            .unwrap_or(doc_released),
        fixes: builds
            .into_iter()
            .filter_map(|(p, f)| {
                let hotpatch = f.hotpatch.as_ref().map(|h| h.0);
                // 只有 Hotpatch、沒有一般更新：以它當修正版號
                let (ubr, kb) = f.regular.or(f.hotpatch)?;
                Some(DocFix {
                    server: p.server,
                    build: p.build,
                    ubr,
                    hotpatch,
                    kb,
                })
            })
            .collect(),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{Value, json};
    use time::macros::date;

    /// 依真實文件的結構縮小
    pub(crate) fn sample() -> Value {
        let fix = |kb: &str, products: Value, sub: &str, build: &str| {
            json!({"Description": {"Value": kb}, "ProductID": products, "Type": 2,
                   "SubType": sub, "FixedBuild": build})
        };
        json!({
            "ProductTree": {"FullProductName": [
                {"ProductID": "1", "Value": "Windows 11 Version 24H2 for x64-based Systems"},
                {"ProductID": "2", "Value": "Windows 11 Version 24H2 for ARM64-based Systems"},
                {"ProductID": "3", "Value": "Windows Server 2025"},
                {"ProductID": "4", "Value": "Microsoft Office 2021"},
            ]},
            "Vulnerability": [
                {"CVE": "CVE-2026-1001", "Title": {"Value": " Hyper-V Vulnerability "},
                 "Threats": [
                    {"Description": {"Value": "Important"}, "ProductID": ["1"], "Type": 3},
                    {"Description": {"Value": "Critical"}, "ProductID": ["4"], "Type": 3},
                    {"Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;Latest"}, "Type": 1},
                    {"Description": {}, "ProductID": ["3"], "Type": 0}],
                 "CVSSScoreSets": [{"BaseScore": 7.8, "ProductID": ["1"]},
                                   {"BaseScore": 9.9, "ProductID": ["4"]}],
                 "Remediations": [
                    fix("5135566", json!(["1", "2"]), "Security Update", "10.0.26100.10248"),
                    fix("5135659", json!(["1"]), "Security Hotpatch Update", "10.0.26100.10185"),
                    fix("5134635", json!(["3"]), "Security Update", "10.0.26100.34029"),
                    fix("5134635", json!(["3"]), "Servicing Stack Update", "10.0.26100.1"),
                    {"ProductID": ["1"], "Type": 3, "SubType": "5135566"}],
                 "RevisionHistory": [{"Date": "2026-12-10T08:00:00"}, {"Date": "2026-12-09T08:00:00"}]},
                {"CVE": "CVE-2026-1002", "Title": {},
                 "Remediations": [fix("Release Notes", json!(["4"]), "Security Update", "16.0.1.2")]},
                {"CVE": "ADV990001",
                 "Remediations": [fix("5135566", json!(["1"]), "Security Update", "10.0.26100.9")]},
                {"CVE": "CVE-2026-1003",
                 "Remediations": [fix("Click", json!(["1"]), "Security Hotpatch Update", "10.0.26100.10185")]},
            ]
        })
    }

    pub(crate) fn info(id: &str) -> DocInfo {
        DocInfo {
            id: id.into(),
            initial_release_date: "2026-12-08T08:00:00Z".into(),
            modified: "2026-12-21T01:04:40Z".into(),
        }
    }

    #[test]
    fn reads_windows_fixes() {
        let d = parse_doc(&info("2026-Dec"), sample().to_string().as_bytes()).unwrap();
        assert_eq!(d.released, date!(2026 - 12 - 08));
        assert_eq!(d.vulns.len(), 2, "只留 Windows 的 CVE");
        let v = &d.vulns[0];
        assert_eq!(v.title, "Hyper-V Vulnerability");
        assert_eq!(v.severity, Severity::Important, "不看 Office 的評等");
        assert_eq!(v.cvss, Some(7.8));
        assert!(v.exploited);
        assert_eq!(v.released, date!(2026 - 12 - 09), "最早的版本");
        let f = |server, ubr, hotpatch, kb: &str| DocFix {
            server,
            build: 26100,
            ubr,
            hotpatch,
            kb: kb.into(),
        };
        assert_eq!(
            v.fixes,
            [
                f(false, 10248, Some(10185), "5135566"),
                f(true, 34029, None, "5134635")
            ]
        );
        let v = &d.vulns[1];
        assert_eq!((v.title.as_str(), v.cvss), ("CVE-2026-1003", None));
        assert_eq!(v.released, date!(2026 - 12 - 08), "沒有版本紀錄用文件日期");
        assert_eq!(v.fixes, [f(false, 10185, Some(10185), "")]);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_doc(&info("x"), b"{").is_err());
        assert!(parse_doc(&info("x"), b"{}").is_err());
        assert!(parse_list(b"{\"value\": []}").is_err());
        assert_eq!(fixed_build("10.0.14393.9512"), Some((14393, 9512)));
        for bad in ["6.3.9600.1", "10.0.1", "10.0.x.1", "10.0.1.99999999", ""] {
            assert_eq!(fixed_build(bad), None, "{bad}");
        }
    }

    #[test]
    fn list_skips_unusable_ids() {
        let e = |id: &str, d: &str| json!({"ID": id, "InitialReleaseDate": d, "CurrentReleaseDate": "2026-12-21T01:04:40Z"});
        let raw = json!({"value": [
            e("2026-Dec", "2026-12-08T08:00:00Z"),
            e("Dec-2026", "2026-12-03T08:00:00Z"),
            e("../x", "2026-12-03T08:00:00Z"),
            e("2026-Nov", "bad"),
        ]});
        let ids: Vec<String> = parse_list(raw.to_string().as_bytes())
            .unwrap()
            .into_iter()
            .map(|d| d.id)
            .collect();
        assert_eq!(ids, ["2026-Dec", "Dec-2026"]);
    }
}
