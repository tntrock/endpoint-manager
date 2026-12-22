//! CISA 已遭利用漏洞清單（Known Exploited Vulnerabilities）。

use serde::{Deserialize, Serialize};
use time::Date;

use super::valid_cve;

/// 清單一直有一千多筆：少於這個數字代表內容不對，不能拿來取代舊資料
const MIN_ENTRIES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevItem {
    pub cve: String,
    #[serde(with = "super::iso_date")]
    pub added: Date,
    #[serde(with = "protocol::timefmt::date_option")]
    pub due: Option<Date>,
    pub ransomware: bool,
}

#[derive(Deserialize)]
struct Raw {
    vulnerabilities: Vec<RawItem>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawItem {
    #[serde(rename = "cveID")]
    cve: String,
    date_added: String,
    #[serde(default)]
    due_date: String,
    #[serde(default)]
    known_ransomware_campaign_use: String,
}

pub fn parse(raw: &[u8]) -> anyhow::Result<Vec<KevItem>> {
    let raw: Raw = serde_json::from_slice(raw)?;
    let out: Vec<KevItem> = raw
        .vulnerabilities
        .into_iter()
        .filter(|v| valid_cve(&v.cve))
        .filter_map(|v| {
            Some(KevItem {
                added: protocol::timefmt::parse_date(&v.date_added).ok()?,
                due: protocol::timefmt::parse_date(&v.due_date).ok(),
                ransomware: v
                    .known_ransomware_campaign_use
                    .eq_ignore_ascii_case("known"),
                cve: v.cve,
            })
        })
        .collect();
    check(&out)?;
    Ok(out)
}

pub fn check(items: &[KevItem]) -> anyhow::Result<()> {
    anyhow::ensure!(
        items.len() >= MIN_ENTRIES,
        "only {} entries, expected at least {MIN_ENTRIES}",
        items.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use time::macros::date;

    #[test]
    fn reads_entries_and_rejects_short_lists() {
        let mut items = vec![
            json!({"cveID": "CVE-2026-1001", "dateAdded": "2026-12-18", "dueDate": "2027-01-08",
                   "knownRansomwareCampaignUse": "Known"}),
            json!({"cveID": "CVE-2026-1002", "dateAdded": "2026-12-18"}),
            json!({"cveID": "nope", "dateAdded": "2026-12-18"}),
        ];
        let short = json!({ "vulnerabilities": items }).to_string();
        assert!(parse(short.as_bytes()).is_err());
        items.extend((0..500).map(
            |i| json!({"cveID": format!("CVE-2020-{:04}", 1000 + i), "dateAdded": "2022-01-01"}),
        ));
        let v = parse(json!({ "vulnerabilities": items }).to_string().as_bytes()).unwrap();
        assert_eq!(v.len(), 502);
        assert_eq!(
            v[0],
            KevItem {
                cve: "CVE-2026-1001".into(),
                added: date!(2026 - 12 - 18),
                due: Some(date!(2027 - 01 - 08)),
                ransomware: true,
            }
        );
        assert_eq!((v[1].due, v[1].ransomware), (None, false));
    }
}
