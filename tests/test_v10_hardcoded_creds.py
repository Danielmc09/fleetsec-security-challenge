from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app

def test_v10_no_hardcoded_credentials_in_source():
    source = Path("app/main.py").read_text(encoding="utf-8")
    assert "FleetSec2026!" not in source, "Credencial hardcoded 'FleetSec2026!' detectada en app/main.py"
    assert "Driver2026!" not in source, "Credencial hardcoded 'Driver2026!' detectada en app/main.py"

def test_v10_rotated_env_credentials_block_leaked_secret(monkeypatch):
    # Simula rotación del secreto en variables de entorno / Secrets Manager
    monkeypatch.setenv("OPERATOR_PASSWORD", "RotatedSecret#2026!")

    with TestClient(app) as client:
        # 1. Payload malicioso: atacante intenta usar la contraseña filtrada del repo
        leaked_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "operator", "password": "FleetSec2026!"},
            headers={"X-Forwarded-For": "203.0.113.10"},
        )
        assert leaked_resp.status_code == 401, (
            f"Hardcoded credential explotada: {leaked_resp.status_code} {leaked_resp.text}"
        )

        # 2. Flujo legítimo: autenticación con el secreto inyectado por entorno
        valid_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "operator", "password": "RotatedSecret#2026!"},
            headers={"X-Forwarded-For": "203.0.113.11"},
        )
        assert valid_resp.status_code == 200
        assert "access_token" in valid_resp.json()
