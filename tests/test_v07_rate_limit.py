import os
from fastapi.testclient import TestClient
from app.main import app

def test_v07_legitimate_login_ok():
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/auth/login",
            json={"username": "operator", "password": os.getenv("OPERATOR_PASSWORD", "LocalDevOperator#2026!")},
            headers={"X-Forwarded-For": "10.10.10.1"},
        )
        assert resp.status_code == 200
        assert "access_token" in resp.json()

def test_v07_brute_force_rate_limited():
    with TestClient(app) as client:
        # PoC real de fuerza bruta: 6 intentos fallidos consecutivos desde la misma IP
        statuses = []
        for i in range(6):
            resp = client.post(
                "/api/v1/auth/login",
                json={"username": "operator", "password": f"wrong-pass-{i}"},
                headers={"X-Forwarded-For": "198.51.100.99"},
            )
            statuses.append(resp.status_code)

        # El 6to intento debe ser rechazado con 429 Too Many Requests
        assert 429 in statuses, f"Missing Rate Limiting explotado: todos los intentos pasaron ({statuses})"
