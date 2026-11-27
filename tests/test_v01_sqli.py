from fastapi.testclient import TestClient
from app.main import app

def test_v01_legitimate_search_ok():
    with TestClient(app) as client:
        resp = client.get("/api/v1/drivers/search", params={"plate": "ABC-123"})
        assert resp.status_code == 200
        data = resp.json()["results"]
        assert len(data) == 1
        assert data[0]["vehicle_plate"] == "ABC-123"

def test_v01_sqli_payload_rejected():
    with TestClient(app) as client:
        # PoC real de SQL Injection: intenta extraer todos los conductores
        resp = client.get("/api/v1/drivers/search", params={"plate": "' OR '1'='1"})
        assert resp.status_code == 200
        data = resp.json()["results"]
        # Si es vulnerable devuelve los 3 conductores; remediado debe devolver 0
        assert len(data) == 0, f"SQLi explotado: se extrajeron {len(data)} registros"
