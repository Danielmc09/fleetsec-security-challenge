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

echo "[*] Descargando OpenAPI spec para medir cobertura luego del escaneo ..."
curl -sf "${TARGET_URL}/openapi.json" -o "${OUT_DIR}/openapi.json"

echo "[*] Obteniendo Bearer JWT desde /api/v1/auth/login ..."
TOKEN=$(curl -sf -X POST "${TARGET_URL}/api/v1/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"${OPERATOR_USER}\",\"password\":\"${OPERATOR_PASS}\"}" | python3 -c "import sys, json; print(json.load(sys.stdin)['access_token'])")

if [ -z "$TOKEN" ]; then
  echo "[-] No se pudo obtener el JWT."
  exit 1
fi

sed "s|\${FLEETSEC_JWT_TOKEN}|${TOKEN}|g" .zap/zap-baseline-plan.yaml > "${OUT_DIR}/active-plan.yaml"

SCAN_START_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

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

echo "[*] Capturando tráfico real hacia la API durante el escaneo (access log de uvicorn) ..."
API_PORT="${TARGET_URL##*:}"
API_CONTAINER="$(docker ps -q --filter "publish=${API_PORT}" | head -n1)"
if [ -n "$API_CONTAINER" ]; then
  docker logs "$API_CONTAINER" --since "$SCAN_START_TS" > "${OUT_DIR}/api-access.log" 2>&1 || true
else
  echo "[!] No se encontró contenedor publicando el puerto ${API_PORT}."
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

print("[*] Calculando cobertura DAST vs. OpenAPI spec...")
openapi_path = os.path.join("zap-reports", "openapi.json")
if not os.path.exists(openapi_path):
    print("[-] No se encontró openapi.json, no se puede calcular cobertura.")
else:
    import re
    from urllib.parse import urlparse

    with open(openapi_path, encoding="utf-8") as f:
        spec_paths = list(json.load(f).get("paths", {}).keys())

    # Cada path del spec (ej. /api/v1/vehicles/{id}) se vuelve una regex,
    # reemplazando los parámetros {x} por un segmento cualquiera.
    def path_to_regex(path):
        escaped = re.escape(path)
        escaped = re.sub(r"\\\{[^}]+\\\}", r"[^/]+", escaped)
        return re.compile(f"^{escaped}/?$")

    patterns = {p: path_to_regex(p) for p in spec_paths}

    # Universo de URIs vistas: tráfico REAL hacia la API durante el escaneo,
    # leído del access log de uvicorn (docker compose logs api). Las alertas
    # de ZAP subcuentan cobertura porque el passive scan solo marca una
    # instancia cuando algo le llama la atención -- con los headers de
    # seguridad de V-11 ya limpios, la mayoría de las respuestas no generan
    # ninguna alerta aunque el endpoint sí fue ejercitado.
    seen_paths = set()
    for alert in alerts:
        for instance in alert.get("instances", []):
            uri = instance.get("uri", "")
            if uri:
                seen_paths.add(urlparse(uri).path)

    access_log_path = os.path.join("zap-reports", "api-access.log")
    if os.path.exists(access_log_path):
        request_line = re.compile(
            r'"(?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD) (\S+) HTTP/'
        )
        with open(access_log_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                match = request_line.search(line)
                if match:
                    seen_paths.add(urlparse(match.group(1)).path)
    else:
        print("[!] No se encontró api-access.log; cobertura basada solo en alertas de ZAP.")

    covered = {p for p, rx in patterns.items() if any(rx.match(sp) for sp in seen_paths)}
    total = len(spec_paths)
    pct = (len(covered) / total * 100) if total else 0.0

    print(f"[+] Cobertura DAST: {len(covered)}/{total} endpoints del OpenAPI spec ({pct:.1f}%)")
    if total and pct < 80.0:
        missing = sorted(set(spec_paths) - covered)
        print(f"[!] ADVERTENCIA: cobertura por debajo del umbral requerido (80%). Sin cubrir: {missing}")

if high_or_crit:
    print("[-] Bloqueando pipeline por hallazgos HIGH o CRITICAL de ZAP:")
    for item in high_or_crit:
        print(f" - [{item.get('riskdesc')}] {item.get('name')} ({item.get('count')} inst.)")
    sys.exit(1)
PYEOF
