# 負載測試（30,000 台模擬）

規格 §7 的兩項驗收標準，以 `tools/loadsim` 透過真實 API 測試（每次請求都新建 TLS 連線，與真實 Agent 相同；0.16.0 起兩者都會重用 TLS 工作階段）。

## 結果（2026-09-28）

| 項目 | 標準 | 結果 | |
|---|---|---|---|
| 註冊 30,000 台（同一把金鑰、並行 50） | — | 2 分 13 秒，0 錯誤 | |
| 心跳 500 次／秒，持續 120 秒 | p99 < 200ms、0 錯誤 | 59,999 次，p50 3.9ms、**p99 24ms**、最大 184ms，0 錯誤 | ✅ |
| 30,000 台各上傳 150 筆軟體清單 | 10 分鐘內、0 錯誤、無資料遺失 | **64 秒**，p50 138ms、p99 778ms，0 錯誤；30,000 台報到皆確認已存入，`device_software` = 4,500,000 列 | ✅ |

伺服器記錄：無 ERROR。WARN 為 sqlx 的慢查詢提示——註冊時 169 次（所有裝置共用同一把金鑰，`enroll_tokens.used_count` 同一列鎖住排隊）、上傳時 32 次 COMMIT 與 80 次取得連線超過 2 秒（連線池 32 條用滿）、心跳批次寫入 12,931 列一次 1.2 秒。

## 合規（2026-09-29）

30,000 台各有 150 筆軟體（未上傳修補與基本資料），套用 `tools/loadsim/rules.sql` 的 50 條規則：

- 禁止軟體 20 條：每台都命中。
- 必要軟體 20 條：約六成命中。
- 必要 KB 8 條、最低組建號 1 條：因為沒有資料，結果都是「未知」。
- 白名單 1 條：全部通過。

規則上線後共產生 870,000 筆違規、270,000 筆未知，並寫入 1,140,000 筆歷程。

| 項目 | 標準 | 結果 | |
|---|---|---|---|
| 規則上線後全量重算 30,000 台 | 5 分鐘內 | **258 秒** | ✅ |
| 重算期間心跳 500 次／秒，持續 120 秒 | p99 < 100ms | p50 4.8ms、**p99 19.8ms**、0 錯誤 | ✅ |
| 有 50 條規則時，上傳觸發的單台評估 | p99 < 20ms | p50 9.8ms、**p99 18.3ms**、最大 31ms | ✅ |

**先前的版本沒有達標。** 當時違規與歷程是逐筆寫入：規則上線時每台約有 38 筆結果，每台要跑約 80 次資料庫往返。結果重算 15 分鐘只完成 22,000 台，評估 p99 為 99ms。改成每種寫入一次批次送出（`UNNEST`）後才達標。

**餘裕不大。** 重算 258 秒接近 5 分鐘上限，評估 p99 18.3ms 也接近 20ms。規則或裝置再增加時，可考慮讓重算平行處理多台裝置，目前只用一條連線依序處理（計畫 11 已改為平行，見下方「組態基準」）。

評估耗時取自伺服器 debug 日誌（`compliance refresh elapsed_us`），不含 HTTP 與 TLS。沒有規則時同一項約為 p99 14ms，主要是寫入盤點資料本身的時間。

## 組態基準（第三期，2026-09-29）

30,000 台各有 150 筆軟體，套用 `tools/loadsim/config_rules.sql`：1,000 條登錄檔規則（每條一個值），加上防火牆、密碼原則規則各一條。`loadsim config` 讓每台先報到取得查詢清單，再上傳 `security` 與 1,000 個登錄檔值，最後以新雜湊報到確認。偶數台的值與規則不符、公用防火牆關閉；所有台的密碼最短長度都不足。

### 改善前（計畫 10）

| 項目 | 標準 | 結果 | |
|---|---|---|---|
| 規則上線後全量重算 30,000 台 | 5 分鐘內 | **1,280 秒（21 分 20 秒）** | ❌ |
| 重算期間心跳 500 次／秒，持續 120 秒 | p99 < 100ms | p50 5.6ms、p99 20.4ms、0 錯誤 | ✅ |
| 30,000 台上傳 `security` ＋ 1,000 個登錄檔值 | 0 錯誤、無資料遺失 | 1,286 秒，0 錯誤；全部確認已存入，`device_registry` = 30,000,000 列（6.5 GB） | ✅ |
| 上傳期間心跳 500 次／秒，持續 180 秒 | p99 < 100ms | p50 10.5ms、**p99 82.8ms**、最大 950ms、0 錯誤 | ✅ |
| 上傳觸發的單台評估（第一次上傳，每台約 1,000 筆結果由未知轉為符合或違規） | p99 < 20ms | p50 53ms、**p99 796ms**、最大 14.6 秒 | ❌ |
| 同上，資料不變時再上傳一次（5,000 台） | p99 < 20ms | p50 23ms、**p99 201ms** | ❌ |

結果數量正確：15,045,000 筆違規（15,000 台 × 1,000 個值＋15,000 台防火牆＋30,000 台密碼原則），沒有殘留的未知。

**兩項未達標，原因如下：**

- **全量重算慢。** 規則剛上線時，每台都還沒有這些值，所以每台產生 1,002 筆「未知」，共 30,060,000 筆結果與同樣數量的歷程事件。重算只用一條連線、一台一台處理，每秒約寫 23,000 筆。瓶頸在資料庫寫入，伺服器本身幾乎閒置（0.06 核）。
- **單台評估慢。** 每次上傳要重寫 1,000 列 `device_registry`，第一次上傳還要把 1,000 筆結果由未知改成符合或違規，並寫入 1,000 筆歷程。上傳期間有 469 次 COMMIT 超過 1 秒（sqlx 慢查詢警告），資料庫在 Docker Desktop 內，寫入量大時 COMMIT 會排隊。

**實測可承受的量（以 5 分鐘重算為準，同一台電腦）：** 全量重算的時間大致和「裝置數 × 規則數」成正比，約每秒 23,000 筆。5 分鐘內約能處理 700 萬筆，也就是三萬台搭配約 230 條規則，或每台 1,000 個值時約 7,000 台。

### 效能改善後（計畫 11，2026-09-30）

改善了三處：
- 全量重算平行處理多台裝置（`EM_RECOMPUTE_CONCURRENCY`，預設 4）。
- 「未知」的出現與消失不寫歷程。
- 登錄檔只寫入有變動的值。

| 項目 | 標準 | 改善前 | 改善後 | |
|---|---|---|---|---|
| 規則上線後全量重算 30,000 台 | 5 分鐘內 | 1,280 秒 | **446 秒（7 分 26 秒）** | ❌ |
| 重算期間心跳 500 次／秒，持續 120 秒 | p99 < 100ms | p99 20.4ms | p50 6.3ms、**p99 29.6ms**、0 錯誤 | ✅ |
| 30,000 台上傳 `security` ＋ 1,000 個登錄檔值 | 0 錯誤、無資料遺失 | 1,286 秒 | **1,220 秒**，0 錯誤；全部確認已存入，`device_registry` = 30,000,000 列 | ✅ |
| 上傳期間心跳 500 次／秒，持續 180 秒 | p99 < 100ms | p99 82.8ms | p50 8.8ms、**p99 40.8ms**、0 錯誤 | ✅ |
| 上傳觸發的單台評估：第一次上傳（每台約 1,000 筆結果由未知轉為符合或違規） | p99 < 20ms | p99 796ms | p50 38ms、**p99 684ms** | ❌ |
| 同上：資料不變時再上傳（5,000 台，並行 100） | p99 < 20ms | p99 201ms | p50 25ms、**p99 49ms** | ❌ |
| 同上：資料不變時再上傳（200 台，一次一台） | p99 < 20ms | — | p50 11.8ms、**p99 20.9ms** | ❌ |

歷程事件從 60,120,000 筆降為 15,045,000 筆，只剩「未知 → 違規」。違規數量與改善前相同，也是 15,045,000 筆。

**重算並行數的取捨（同一台電腦）：**

| `EM_RECOMPUTE_CONCURRENCY` | 全量重算 | 重算期間心跳 p99 |
|---|---|---|
| 1（改善前） | 1,280 秒 | 20.4ms |
| 4（預設） | 446 秒 | 29.6ms |
| 8 | 349 秒 | **594ms**（超過 100ms 標準） |

8 路時資料庫被佔滿，報到延遲會超標。報到延遲影響所有 Agent，所以預設用 4 路。

**仍未達標的部分：**

- **全量重算 446 秒。** 在這台電腦上，要壓到 5 分鐘內就得犧牲報到延遲。資料庫獨立一台、磁碟較快時可以把並行數調高。
- **單台評估。** 一次只處理一台時 p99 為 20.9ms，仍略超過 20ms 標準。並行 100 時，時間主要花在排隊：連線池只有 32 條，而且資料庫跟負載工具在同一台電腦。第一次上傳時每台有 1,000 筆結果同時改變，屬於一次性的尖峰。

**實測可承受的量（重算 5 分鐘、預設 4 路、同一台電腦）：** 全量重算每秒約寫 67,000 筆結果（裝置數 × 規則數），5 分鐘約 2,000 萬筆。以三萬台計，約可承受 670 條規則；每台 1,000 個值時約 20,000 台。

## 軟體派送（第四期，2026-09-30）

30,000 台，1 個 10 MB 套件、10 個派送（全部裝置），伺服器 `EM_DOWNLOAD_CONCURRENCY=50`。`loadsim deploy`（並行 60）讓每台報到取得 10 個指派，下載並驗證第一個套件的大小與 SHA-256（不寫磁碟），再回報 10 筆結果。

| 項目 | 標準 | 結果 | |
|---|---|---|---|
| 有 10 個派送時，心跳 500 次／秒，持續 60 秒 | p99 < 100ms | p50 6.0ms、**p99 22.2ms**、0 錯誤 | ✅ |
| 30,000 台各下載 10 MB 並回報 | 超過同時下載上限只回 503、沒有其他 5xx、全部回報成功 | **332 秒**，0 錯誤；503 重試 2 次；伺服器日誌沒有 ERROR；`deployment_status` = 30,000 筆成功＋270,000 筆已符合 | ✅ |
| 同時進行的心跳 500 次／秒，持續 180 秒（參考，非標準） | — | p99 1.35 秒 | |
| 同上，loadsim 並行 300（壓測同時下載上限） | 超過上限只回 503、沒有其他 5xx | **293 秒**，0 錯誤；503 重試 131 次，全部依 Retry-After 重試成功；伺服器日誌沒有 ERROR；300,000 筆結果正確 | ✅ |

下載期間的報到延遲變差：332 秒內傳輸約 300 GB（TLS），loadsim 與伺服器在同一台電腦搶 CPU。實際部署時伺服器與端點不在同一台，而且分點快取（之後的子專案）會分擔下載；需要時可以調低 `EM_DOWNLOAD_CONCURRENCY`，犧牲派送速度換取報到延遲。

## Windows Update 控制（第五期，2026-09-30）

30,000 台（每台 150 筆軟體），5 個群組各一個更新原則（品質更新延後 7 天、期限 3／寬限 2、使用中時段 8–18），所有裝置平均分到這 5 個群組；合規規則為 `rules.sql` 的 50 條。`loadsim updates`（並行 60）讓每台報到取得原則，再以 `PUT /v1/update-status` 回報一次狀態。

| 項目 | 標準 | 結果 | |
|---|---|---|---|
| 有 5 個原則時，心跳 500 次／秒，持續 120 秒 | p99 < 100ms | p50 5.0ms、**p99 17.8ms**、0 錯誤 | ✅ |
| 30,000 台報到並上傳狀態 | 沒有 5xx，全部寫入 | **46.6 秒**（644 台／秒），0 錯誤；`update_policy_status` = 30,000 筆；伺服器日誌沒有 ERROR | ✅ |
| 加入 3 條更新規則（`patch_age`、`reboot_pending`、`update_policy`）前後的全量重算 | 增加不超過 10% | 50 條 **58.0 秒** → 53 條 **57.9 秒**（沒有增加） | ✅ |

每次上傳狀態都會重新評估這台（和盤點上傳相同）；`loadsim updates` 量到的每台耗時（報到＋上傳狀態，含評估）p99 為 114ms，僅供參考。三種新規則只讀 `update_policy_status` 一列，重算成本可忽略。

## 遠端指令（第六期，2026-10-02）

30,000 台；用 `tools/loadsim/commands_setup.sql` 把前 5,000 台放進群組「load cmd」，對這個群組下一個「重新收集」（與 `commands::runs::create_run` 相同的兩個 INSERT），再以 `loadsim commands`（並行 60）讓三萬台報到，收到指令的 5,000 台回報成功。

| 項目 | 標準 | 結果 | |
|---|---|---|---|
| 對 5,000 台的群組展開指令 | ≤ 5 秒 | INSERT 56.6ms＋COMMIT 1.7ms | ✅ |
| 有 5,000 筆待下發時，心跳 500 次／秒，持續 120 秒 | p99 < 100ms | p50 8.5ms、**p99 25.6ms**、0 錯誤（沒有指令時 p99 24.7ms） | ✅ |
| 三萬台報到，5,000 台回報結果 | 0 錯誤、結果全部寫入 | **24.3 秒**，0 錯誤；`command_targets` 5,000 筆 succeeded；伺服器日誌沒有 ERROR | ✅ |

報到時查詢待下發指令走部分索引 `command_targets_open_idx`，沒有指令的裝置只多一次索引查詢、不寫入，所以報到延遲與沒有指令時相同。

## 分點快取（第七期，2026-10-02）

30,000 台；用 `tools/loadsim/cache_setup.sql` 建立據點 `10.0.0.0/8`（loadsim 回報 `10.0.0.1`）、1 個 10 MB 套件與 1 個派送（全部裝置）。一台 `endpoint-cache`（同一台電腦，`max_downloads` 200）註冊並核准到這個據點。`loadsim cache-deploy` 讓前 N 台報到取得 `package_source`，向快取下載並驗證第一個套件的大小與 SHA-256（不寫磁碟），再回報結果與來源。

| 項目 | 標準 | 結果 | |
|---|---|---|---|
| 5,000 台從快取下載（loadsim 並行 300） | 快取從中央只下載 1 次；全部驗證成功；除了同時連線上限的 503 外沒有 5xx | **64.6 秒**，0 錯誤；快取向中央下載 **1 次**（預先下載）；`deployment_status` 5,000 筆 `source = cache`；快取與伺服器日誌沒有 ERROR／WARN | ✅ |
| 同上期間，報到 500 次／秒 | p99 < 100ms | p50 916ms、**p99 2.60 秒**、0 錯誤 | ❌ |
| 同上，loadsim 並行 60（參考） | — | 下載 83.9 秒；報到 p50 188ms、p99 546ms | |
| 沒有下載時的報到 500 次／秒（基準） | — | p50 8.7ms、p99 28.0ms | |
| 再跑一次並行 300（檔案已在快取） | 超過同時下載上限只回 503 | 73.1 秒，0 錯誤；503 重試 29 次，全部依 Retry-After 成功 | ✅ |
| 快取停機、據點允許改向中央（500 台） | 全部改向中央完成 | 500 台全部改向中央成功（`source = central`），0 錯誤 | ✅ |
| 快取停機、據點不允許改向中央（100 台） | 快取恢復後完成 | 停機時 100 台都是「連不上」，沒有向中央下載、沒有回報失敗；重新啟動快取後 100 台全部從快取完成，快取沒有再向中央下載 | ✅ |
| 未被指派的裝置得到 403；撤銷的裝置最晚 5 分鐘失去存取 | — | 由整合測試涵蓋：`crates/agent/tests/e2e.rs` 的 `real_cache_serves_and_falls_back`、`crates/cache/tests/serve.rs` 的 `revoked_device_loses_access_after_ttl` | ✅ |

報到延遲未達標的原因是**同一台電腦**：下載期間快取以 TLS 送出約 50 GB、loadsim 解密並計算 SHA-256，CPU 使用率 99～100%（12 個邏輯處理器全滿），中央的報到處理只能分到很少的 CPU。降低下載並行數後延遲隨之下降（並行 60 時 p99 546ms），沒有下載時 p99 28ms，與之前各期相同。第四期直接向中央下載時同樣的量測是 p99 1.35 秒。實際部署時快取在各據點自己的主機上，下載流量不經過中央；依規則照實記錄，不調整目標。

## 測試環境與限制

- Intel Core i5-12400（6 核 12 緒）、24GB、Windows 11 Home。
- 伺服器（release 版）、loadsim、PostgreSQL 17.11（Docker Desktop 容器）**全部在同一台電腦**：loadsim 的 TLS 交握與伺服器搶同一顆 CPU，資料庫也跑在 Docker Desktop 的虛擬機內，實際 Linux 伺服器的表現應該更好。
- 網路是本機迴路，沒有真實網路延遲。
- 模擬的軟體清單每台 150 筆、名稱在各台之間共用；心跳不帶區段 hash（伺服器每次都要求上傳，但 loadsim 不上傳，只量報到延遲）。

## 重跑方法

```bash
docker exec em-postgres psql -U postgres -c "CREATE DATABASE em_load"
cargo build --release -p endpoint-server -p loadsim
cd target/release
./endpoint-server ca-init pki 127.0.0.1
export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/em_load EM_CA_DIR=pki \
       EM_AGENT_LISTEN=127.0.0.1:18443 EM_WEB_LISTEN=127.0.0.1:18444 EM_ENROLL_PER_IP_PER_MINUTE=1000000
./endpoint-server token-create loadsim 30000        # 記下金鑰
./endpoint-server serve &                            # 另開視窗亦可

./loadsim enroll    --server https://127.0.0.1:18443 --root pki/root.pem --token <金鑰> --count 30000 --out devices.json
./loadsim heartbeat --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --rate 500 --secs 120
./loadsim upload    --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --items 150 --concurrency 100
```

合規部分：伺服器以 `RUST_LOG=info,endpoint_server::compliance=debug` 啟動並把日誌寫到檔案，完成一次 `upload` 後執行下面的指令：

```bash
docker exec -i em-postgres psql -U postgres -d em_load < ../../tools/loadsim/rules.sql   # 建立 50 條規則，觸發全量重算
./loadsim heartbeat --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --rate 500 --secs 120 --max-p99-ms 100
grep -a "compliance recompute finished" server.log        # elapsed_secs 為重算耗時
./loadsim upload    --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --items 150 --concurrency 100
sed -E "s/\x1b\[[0-9;]*m//g" server.log | grep "compliance refresh" | tail -n 30000 \
  | sed -E 's/.*elapsed_us=([0-9]+).*/\1/' | sort -n | awk '{a[NR]=$1} END {print "p99_us", a[int(NR*0.99)]}'
```

`heartbeat` 與 `upload` 未達標準時以非 0 結束（`--max-p99-ms`、`--max-secs` 可調）。`EM_ENROLL_PER_IP_PER_MINUTE` 只在測試環境調高；正式環境維持預設 60。

組態部分：在上面的步驟完成一次 `upload` 後執行下面的指令：

```bash
docker exec -i em-postgres psql -U postgres -d em_load < ../../tools/loadsim/config_rules.sql   # 1,002 條規則，觸發全量重算
./loadsim heartbeat --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --rate 500 --secs 120 --max-p99-ms 100
grep -a "compliance recompute finished" server.log        # 等重算完成，elapsed_secs 為重算耗時
./loadsim heartbeat ... --rate 500 --secs 180 --max-p99-ms 100 &                  # 同時量報到
./loadsim config    --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --concurrency 100 --max-secs 3600
```

`config` 的 `--max-secs 3600` 只是防止卡住的上限，不是效能目標：3 萬台各上傳 1,000 個登錄檔值，且同時有全量重算占用資料庫，所以給一小時。實際耗時看輸出的 `elapsed`。

單台評估的 p99 用和合規部分相同的指令，從 `config` 開始後的日誌計算。

派送部分：

```bash
./loadsim make-package --out pkg.bin --size-mb 10            # 印出 sha256 與大小
cp pkg.bin packages/<sha256>                                  # 伺服器的 EM_PACKAGE_DIR
docker exec -i em-postgres psql -U postgres -d em_load -v sha=<sha256> -v size=<大小> < ../../tools/loadsim/deploy_setup.sql
./loadsim heartbeat --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --rate 500 --secs 60 --max-p99-ms 100
./loadsim deploy    --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --concurrency 60
```

遠端指令部分（`enroll` 之後即可）：

```bash
docker exec -i em-postgres psql -U postgres -d em_load -v ON_ERROR_STOP=1 < ../../tools/loadsim/commands_setup.sql   # 印出展開時間
./loadsim heartbeat --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --rate 500 --secs 120 --max-p99-ms 100
./loadsim commands  --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --concurrency 60
```

Windows Update 部分：在完成 `upload` 與 `rules.sql` 的重算後執行下面的指令：

```bash
docker exec -i em-postgres psql -U postgres -d em_load -v ON_ERROR_STOP=1 < ../../tools/loadsim/updates_setup.sql
./loadsim heartbeat --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --rate 500 --secs 120 --max-p99-ms 100
./loadsim updates   --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --concurrency 60
# 重算比較：先只 bump generation 量基準，再加入 3 條更新規則量一次
docker exec em-postgres psql -U postgres -d em_load -c "UPDATE compliance_state SET generation = generation + 1"
grep -a "compliance recompute finished" server.log
```

分點快取部分（`enroll` 之後即可；需要 `endpoint-cache` 的 release 版）：

```bash
./loadsim make-package --out pkg.bin --size-mb 10            # 印出 sha256 與大小
cp pkg.bin packages/<sha256>
docker exec -i em-postgres psql -U postgres -d em_load -v sha=<sha256> -v size=<大小> -v token=<自訂快取金鑰> < ../../tools/loadsim/cache_setup.sql
# 註冊快取（url 的主機不能是中央憑證的名稱，所以用 localhost）。
# Windows 上 enroll 會把資料目錄限制為 SYSTEM 與 Administrators，請在系統管理員的命令列執行
./endpoint-cache enroll --data-dir cache-data --server https://127.0.0.1:18443 --root pki/root.pem \
    --token <自訂快取金鑰> --name loadsim --url https://localhost:18445 --dns localhost
# 在管理網頁的「快取」頁核准並選擇據點 loadsim，把 cache-data/config.json 的 listen 改成 127.0.0.1:18445
./endpoint-cache run --data-dir cache-data > cache.log 2>&1 &
./loadsim heartbeat --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --rate 500 --secs 120 --max-p99-ms 100 &
./loadsim cache-deploy --server https://127.0.0.1:18443 --root pki/root.pem --devices devices.json --count 5000 --concurrency 300
grep -c "package downloaded from central" cache.log            # 應為 1
```

## 據點流量計數與 TCP_NODELAY（2026-12-22）

1,000 台、每秒 500 次報到、20 秒，伺服器與 loadsim 在同一台電腦（WSL），資料庫在記憶體。每次請求都新建 TLS 連線。

| 版本 | p50 | p99 | 錯誤 |
|---|---|---|---|
| 加上據點流量計數、連線品質與據點覆寫之前（c75c653） | 48.7 ms | 54.3 ms | 0 |
| 之後（9b181c7） | 48.7 ms | 53.9 ms | 0 |
| 再加上 `TCP_NODELAY` | **6.4 ms** | **8.9 ms** | 0 |

流量計數沒有可量到的影響，伺服器的 CPU 時間也相同。

原本的 48 ms 大多在等：握手後的工作階段票證與回應是兩次小量寫入，Nagle 演算法讓回應等到對方的延遲確認（約 40 ms）才送出。

## 重用 TLS 工作階段（2026-12-22）

條件同上一節（1,000 台、每秒 500 次、20 秒）。每台報到 10 次，第一次是完整握手，之後每次都是新連線但恢復上次的工作階段。兩版在同一時段先後執行。

| | 之前（623e6ce） | 之後 | |
|---|---|---|---|
| 每次報到的上行 | 2,475 B | 1,138 B | −54% |
| 每次報到的下行 | 2,982 B | 1,835 B | −38% |
| 合計 | 5,457 B | 2,973 B | **−46%** |
| p50 | 7.1 ms | **2.2 ms** | |
| p99 | 11.2 ms | 8.9 ms | |
| 伺服器 CPU 時間（20 秒內） | 30.9 秒 | **13.6 秒** | −56% |
| 錯誤 | 0 | 0 | |

流量取自伺服器的據點流量統計，已平均攤入每台一次的註冊與完整握手。扣掉這些，恢復的報到約 2.2 KB，比完整握手少約 56%。
