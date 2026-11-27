from fastapi.testclient import TestClient
from app.main import app

def test_v05_legitimate_register_ok():
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/users/register",
            json={"username": "nuevo_op", "email": "op@fleetsec.co"},
        )
        assert resp.status_code == 201
        assert resp.json()["user"]["role"] == "operator"

def test_v05_mass_assignment_privilege_escalation_rejected():
    with TestClient(app) as client:
        # PoC real: intenta inyectar role=admin en el body del registro
        resp = client.post(
            "/api/v1/users/register",
            json={"username": "atacante", "email": "evil@fleetsec.co", "role": "admin"},
        )
        assert resp.status_code == 422, f"Mass Assignment explotado: {resp.status_code} {resp.json()}"
