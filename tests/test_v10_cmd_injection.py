from fastapi.testclient import TestClient
from app.main import app

def test_v10_legitimate_host_check_ok():
    with TestClient(app) as client:
        resp = client.get("/api/v1/diagnostics/check", params={"host": "example.com"})
        assert resp.status_code == 200
        assert resp.json()["host"] == "example.com"

def test_v10_command_injection_rejected():
    with TestClient(app) as client:
        # PoC real de OS Command Injection: inyecta `; id` para ejecutar comandos en el contenedor
        resp = client.get("/api/v1/diagnostics/check", params={"host": "example.com; id"})
        assert resp.status_code == 400, f"Command Injection explotado: {resp.status_code} {resp.text}"
        assert "uid=" not in resp.text
