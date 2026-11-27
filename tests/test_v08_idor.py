from fastapi.testclient import TestClient
from app.main import app
from app.auth import create_access_token

def test_v08_own_driver_profile_ok():
    token = create_access_token(username="driver_1", role="driver")
    with TestClient(app) as client:
        resp = client.get(
            "/api/v1/drivers/1",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 200
        assert resp.json()["id"] == 1

def test_v08_idor_other_driver_profile_rejected():
    token = create_access_token(username="driver_1", role="driver")
    with TestClient(app) as client:
        # PoC real de IDOR/BOLA: driver_1 intenta leer el perfil del conductor 2
        resp = client.get(
            "/api/v1/drivers/2",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403, f"IDOR/BOLA explotado: {resp.status_code} {resp.json()}"
