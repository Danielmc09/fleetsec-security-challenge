from pathlib import Path
import jwt
import pytest
from fastapi.testclient import TestClient
from app.main import app

def test_v10_no_hardcoded_credentials_in_source():
    # Escaneo recursivo de todo app/, no solo main.py: cualquier módulo nuevo
    # (p. ej. app/auth.py) debe quedar cubierto por el mismo chequeo.
    for py_file in Path("app").rglob("*.py"):
        source = py_file.read_text(encoding="utf-8")
        assert "FleetSec2026!" not in source, f"Credencial hardcoded 'FleetSec2026!' detectada en {py_file}"
        assert "Driver2026!" not in source, f"Credencial hardcoded 'Driver2026!' detectada en {py_file}"
        assert "fleetsec-dev-secret-key" not in source, f"JWT secret hardcoded detectado en {py_file}"

def test_v10_hardcoded_jwt_secret_fallback_is_rejected():
    # V-10/V-02: el secreto que estaba hardcodeado como fallback en auth.py
    # ya no debe poder firmar un token aceptado por el servidor.
    forged_token = jwt.encode(
        {"sub": "admin", "role": "admin"},
        "fleetsec-dev-secret-key",
        algorithm="HS256",
    )
    with TestClient(app) as client:
        resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {forged_token}"},
        )
        assert resp.status_code == 401, (
            f"Secreto hardcoded 'fleetsec-dev-secret-key' todavía válido: {resp.status_code} {resp.text}"
        )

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
