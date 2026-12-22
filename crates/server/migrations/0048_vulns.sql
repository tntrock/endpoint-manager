-- 弱點比對第一期：Windows 系統漏洞（微軟 MSRC）與已遭利用清單（CISA KEV）
CREATE TABLE vulns (
    cve       TEXT PRIMARY KEY,
    title     TEXT NOT NULL,
    -- critical／important／moderate／low；空字串：微軟沒有評等
    severity  TEXT NOT NULL,
    cvss      REAL,
    -- 微軟標示已遭利用（KEV 另外存）
    exploited BOOLEAN NOT NULL,
    released  DATE NOT NULL
);

-- 微軟每月一份文件；modified 改變才重新下載
CREATE TABLE vuln_docs (
    id         TEXT PRIMARY KEY,
    released   DATE NOT NULL,
    modified   TEXT NOT NULL,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 每個 CVE 在各 Windows 版本的修正版號。裝置不展開存：版本相同的裝置共用結果
CREATE TABLE vuln_windows (
    doc          TEXT NOT NULL REFERENCES vuln_docs(id) ON DELETE CASCADE,
    cve          TEXT NOT NULL,
    server       BOOLEAN NOT NULL,
    build        INTEGER NOT NULL,
    fixed_ubr    INTEGER NOT NULL,
    -- 只對版號剛好是 Hotpatch 版號的裝置有效
    hotpatch_ubr INTEGER,
    kb           TEXT NOT NULL,
    PRIMARY KEY (doc, cve, server, build)
);

CREATE TABLE vuln_kev (
    cve        TEXT PRIMARY KEY,
    added      DATE NOT NULL,
    due        DATE,
    ransomware BOOLEAN NOT NULL
);

CREATE TABLE vuln_feeds (
    source     TEXT PRIMARY KEY CHECK (source IN ('msrc', 'kev')),
    checked_at TIMESTAMPTZ,
    -- 資料的時間：下載成功的時間，或匯入檔的產生時間
    ok_at      TIMESTAMPTZ,
    error      TEXT NOT NULL DEFAULT ''
);
INSERT INTO vuln_feeds (source) VALUES ('msrc'), ('kev');

-- 單列。version 每次匯入都換新，記憶體快取以它判斷是否過期
CREATE TABLE vuln_state (
    id           BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    version      UUID NOT NULL DEFAULT gen_random_uuid(),
    auto_update  BOOLEAN NOT NULL DEFAULT false,
    requested_at TIMESTAMPTZ,
    next_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- 「已知漏洞」規則上次因為日期改變而重算的日子
    evaluated_on DATE
);
INSERT INTO vuln_state DEFAULT VALUES;

ALTER TABLE compliance_rules DROP CONSTRAINT compliance_rules_kind_check;
ALTER TABLE compliance_rules ADD CONSTRAINT compliance_rules_kind_check CHECK (kind IN (
    'forbidden_software', 'required_software', 'software_allowlist', 'os_build', 'required_kb',
    'registry_value', 'service_state', 'firewall', 'bitlocker', 'defender', 'password_policy',
    'local_admins', 'patch_age', 'reboot_pending', 'update_policy', 'dual_homed',
    'forbidden_image', 'container_privilege', 'unpinned_image',
    'unquoted_service_path', 'extra_root_account', 'open_share',
    'exposed_service', 'firewall_allow_all', 'ssh_config', 'rdp_users', 'account_flags',
    'weak_permissions', 'known_vulns'));
