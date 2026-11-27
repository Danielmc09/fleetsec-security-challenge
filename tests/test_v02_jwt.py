import os
import jwt
from fastapi.testclient import TestClient
from app.main import app

def test_v02_legitimate_jwt_ok():
    with TestClient(app) as client:
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"username": "operator", "password": os.getenv("OPERATOR_PASSWORD", "LocalDevOperator#2026!")},
        )
        assert login_resp.status_code == 200
        token = login_resp.json()["access_token"]

        me_resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert me_resp.status_code == 200
        assert me_resp.json() == {"user": "operator", "role": "operator"}

def test_v02_jwt_alg_none_rejected():
    with TestClient(app) as client:
        # PoC real: forjar token de administrador con alg:none sin conocer la clave
        forged_token = jwt.encode(
            {"sub": "admin", "role": "admin"},
            key="",
            algorithm="none",
        )
        resp = client.get(
            "/api/v1/auth/me",
            headers={"Authorization": f"Bearer {forged_token}"},
        )
        assert resp.status_code == 401, f"JWT alg:none aceptado: {resp.json()}"
