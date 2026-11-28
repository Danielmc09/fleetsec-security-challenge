#!/usr/bin/env bash
set -euo pipefail

TARGET_URL="${1:-http://127.0.0.1:8000}"
OPERATOR_USER="${OPERATOR_USERNAME:-operator}"
OPERATOR_PASS="${OPERATOR_PASSWORD:-LocalDevOperator#2026!}"
OUT_DIR="$(pwd)/zap-reports"

mkdir -p "$OUT_DIR"

echo "[*] Esperando disponibilidad de ${TARGET_URL}/health ..."
for i in $(seq 1 30); do
  if curl -sf "${TARGET_URL}/health" > /dev/null; then
    echo "[+] API disponible."
    break
  fi
  sleep 1
done

echo "[*] Obteniendo Bearer JWT desde /api/v1/auth/login ..."
TOKEN=$(curl -sf -X POST "${TARGET_URL}/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${OPERATOR_USER}\",\"password\":\"${OPERATOR_PASS}\"}" | python3 -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

if [ -z "$TOKEN" ]; then
  echo "[-] No se pudo obtener el JWT."
  exit 1
fi

sed "s|\${FLEETSEC_JWT_TOKEN}|${TOKEN}|g" .zap/zap-baseline-plan.yaml > "${OUT_DIR}/active-plan.yaml"

echo "[*] Ejecutando OWASP ZAP Automation Framework..."
set +e
docker run --rm --network host \
  -v "${OUT_DIR}:/zap/wrk/zap-reports:rw" \
  ghcr.io/zaproxy/zaproxy:stable \
  zap.sh -cmd -autorun /zap/wrk/zap-reports/active-plan.yaml
ZAP_RC=$?
set -e

if [ "$ZAP_RC" -ne 0 ] && [ "$ZAP_RC" -ne 2 ]; then
  echo "[-] ZAP falló con código de salida $ZAP_RC"
  exit "$ZAP_RC"
fi

echo "[*] Evaluando severidades en zap-report.json..."
python3 - << 'PYEOF'
import json
import os
import sys

report_path = os.path.join("zap-reports", "zap-report.json")
if not os.path.exists(report_path):
    print("[-] No se generó zap-report.json")
    sys.exit(1)

with open(report_path, encoding="utf-8") as f:
    data = json.load(f)

alerts = []
for site in data.get("site", []):
    alerts.extend(site.get("alerts", []))

high_or_crit = [a for a in alerts if a.get("riskcode") in {"3", "4"}]
medium = [a for a in alerts if a.get("riskcode") == "2"]

print(f"[+] Hallazgos HIGH/CRITICAL: {len(high_or_crit)} | MEDIUM: {len(medium)}")

with open(os.path.join("zap-reports", "medium_findings.json"), "w", encoding="utf-8") as mf:
    json.dump(medium, mf, indent=2)

if high_or_crit:
    print("[-] Bloqueando pipeline por hallazgos HIGH o CRITICAL de ZAP:")
    for item in high_or_crit:
        print(f" - [{item.get('riskdesc')}] {item.get('name')} ({item.get('count')} inst.)")
    sys.exit(1)
PYEOF
