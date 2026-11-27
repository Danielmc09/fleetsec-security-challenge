from fastapi.testclient import TestClient
from app.main import app

def test_v06_legitimate_report_download_ok():
    with TestClient(app) as client:
        resp = client.get("/api/v1/reports/download", params={"file": "trip_001.txt"})
        assert resp.status_code == 200
        assert "ABC-123" in resp.json()["content"]

def test_v06_path_traversal_rejected():
    with TestClient(app) as client:
        # PoC real de Path Traversal: intenta salir de /tmp/fleetsec_reports hacia /etc/passwd
        resp = client.get("/api/v1/reports/download", params={"file": "../../../../etc/passwd"})
        assert resp.status_code == 400, f"Path Traversal explotado: {resp.status_code} {resp.text[:150]}"
        assert "root:" not in resp.text
