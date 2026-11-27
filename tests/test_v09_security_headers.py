from fastapi.testclient import TestClient
from app.main import app

def test_v09_cors_untrusted_origin_rejected():
    with TestClient(app) as client:
        resp = client.get("/health", headers={"Origin": "https://evil-attacker.com"})
        allow_origin = resp.headers.get("access-control-allow-origin")
        assert allow_origin not in {"*", "https://evil-attacker.com"}, (
            f"CORS permisivo detectado: Access-Control-Allow-Origin={allow_origin}"
        )

def test_v09_security_headers_present():
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert "max-age=" in resp.headers.get("strict-transport-security", "")
        assert "default-src" in resp.headers.get("content-security-policy", "")
