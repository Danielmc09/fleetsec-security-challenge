from fastapi.testclient import TestClient
from app.main import app

def test_v04_legitimate_xml_ok():
    xml_payload = b"<telemetry><plate>ABC-123</plate></telemetry>"
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/telemetry/xml",
            content=xml_payload,
            headers={"Content-Type": "application/xml"},
        )
        assert resp.status_code == 200
        assert resp.json() == {"plate": "ABC-123"}

def test_v04_xxe_payload_rejected():
    # PoC real de XXE: intenta exfiltrar /etc/passwd del contenedor
    xxe_payload = b"""<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<telemetry><plate>&xxe;</plate></telemetry>"""
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/telemetry/xml",
            content=xxe_payload,
            headers={"Content-Type": "application/xml"},
        )
        assert resp.status_code == 400, f"XXE explotado: {resp.status_code} {resp.text[:150]}"
        assert "root:" not in resp.text
