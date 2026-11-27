from fastapi.testclient import TestClient
from app.main import app

def test_v03_legitimate_external_url_ok():
    with TestClient(app) as client:
        resp = client.get("/api/v1/telemetry/fetch", params={"url": "https://example.com"})
        assert resp.status_code == 200
        assert resp.json()["status_code"] == 200

def test_v03_ssrf_internal_service_rejected():
    with TestClient(app) as client:
        # PoC real en nuestra red Docker: alcanza el servicio interno Floci sin bloqueo
        resp = client.get("/api/v1/telemetry/fetch", params={"url": "http://floci:4566"})
        assert resp.status_code == 400, f"SSRF explotado hacia red interna: {resp.status_code} {resp.text}"

def test_v03_ssrf_aws_metadata_rejected():
    with TestClient(app) as client:
        # PoC AWS IMDS: debe rechazarse inmediatamente con 400 antes de intentar conectar
        resp = client.get(
            "/api/v1/telemetry/fetch",
            params={"url": "http://169.254.169.254/latest/meta-data/"},
        )
        assert resp.status_code == 400, f"IMDS no fue bloqueado: {resp.status_code} {resp.text}"
