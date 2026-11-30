from fastapi.testclient import TestClient
from app.main import app

def test_v06_legitimate_report_download_ok():
    with TestClient(app) as client:
        resp = client.get("/api/v1/reports/download", params={"file": "trip_001.txt"})
        assert resp.status_code == 200
        assert "ABC-123" in resp.json()["content"]

def test_v06_path_traversal_rejected():
    with TestClient(app) as client:
        # PoC real de Path Traversal: intenta salir de /tmp/fleetsec_reports hacia /etc/passwd
        resp = client.get("/api/v1/reports/download", params={"file": "../../../../etc/passwd"})
        assert resp.status_code == 400, f"Path Traversal explotado: {resp.status_code} {resp.text[:150]}"
        assert "root:" not in resp.text

def test_v06_null_byte_in_filename_rejected():
    with TestClient(app) as client:
        # Encontrado por ZAP: un byte nulo en el path rompe resolve()/lstat con ValueError no capturado (500)
        resp = client.get("/api/v1/reports/download", params={"file": "trip\x00001.txt"})
        assert resp.status_code == 400, f"Debe rechazar byte nulo, no romper con 500: {resp.status_code} {resp.text[:150]}"

def test_v06_filename_too_long_rejected():
    with TestClient(app) as client:
        # Encontrado por ZAP: un nombre de archivo larguísimo rompe resolve()/is_file() con OSError no capturado (500)
        resp = client.get("/api/v1/reports/download", params={"file": "a" * 1024})
        assert resp.status_code == 400, f"Debe rechazar nombre inválido, no romper con 500: {resp.status_code} {resp.text[:150]}"
