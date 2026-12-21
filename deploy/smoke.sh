#!/usr/bin/env bash
# 建置映像 → 建立 CA → 啟動 → 檢查兩個監聽埠 → 更新伺服器憑證 → docker stop 應以 0 結束。
set -euo pipefail
cd "$(dirname "$0")"
export EM_DB_PASSWORD=smoke-test-password
export EM_METRICS_TOKEN=smoke-metrics-token-0123456789abcdef
# CI 主機的 443 有時已被佔用
export EM_WEB_PORT=9443
docker compose build
mkdir -p pki agent
sudo chown 65532:65532 pki
docker run --rm -v "$PWD/pki:/pki" endpoint-manager-server ca-init /pki localhost
docker compose up -d
for _ in $(seq 60); do
  curl -skf --max-time 5 https://localhost:8443/healthz && break
  sleep 2
done
curl -skf --max-time 5 https://localhost:8443/healthz
test "$(curl -sk --max-time 5 -o /dev/null -w '%{http_code}' https://localhost:$EM_WEB_PORT/login)" = 200
metrics=$(curl -skf --max-time 5 -H "Authorization: Bearer $EM_METRICS_TOKEN" https://localhost:$EM_WEB_PORT/metrics)
grep -qx "em_metrics_db_up 1" <<<"$metrics"
test "$(curl -sk --max-time 5 -o /dev/null -w '%{http_code}' https://localhost:$EM_WEB_PORT/metrics)" = 401
# 更新伺服器憑證：重新啟動後用新憑證，原本的根憑證仍然驗得過
before=$(sha256sum pki/server.pem)
docker run --rm -v "$PWD/pki:/pki" endpoint-manager-server server-cert-renew /pki
test "$before" != "$(sha256sum pki/server.pem)"
docker compose restart server
for _ in $(seq 30); do
  curl -sf --cacert pki/root.pem --max-time 5 https://localhost:8443/healthz && break
  sleep 2
done
curl -sf --cacert pki/root.pem --max-time 5 https://localhost:8443/healthz
docker compose stop server
id=$(docker compose ps -aq server)
test "$(docker inspect -f '{{.State.ExitCode}}' "$id")" = 0
docker compose logs server | grep -q "shutting down"
docker compose down -v
sudo rm -rf pki agent
echo "smoke ok"
