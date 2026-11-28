import logging
from fastapi.testclient import TestClient
from app.main import app, audit_logger

def test_v08_onboard_driver_legitimate_ok():
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/drivers/onboard",
            json={
                "full_name": "Carlos Ruiz",
                "document_id": "1098765432",
                "email": "carlos.ruiz@fleetsec.co",
                "phone": "+573001234567",
                "vehicle_plate": "XYZ-987",
            },
        )
        assert resp.status_code == 201
        assert resp.json()["vehicle_plate"] == "XYZ-987"

def test_v08_pii_redacted_across_all_log_levels(caplog):
    with caplog.at_level(logging.DEBUG, logger="fleetsec.audit"):
        with TestClient(app) as client:
            client.post(
                "/api/v1/drivers/onboard",
                json={
                    "full_name": "Carlos Ruiz",
                    "document_id": "1098765432",
                    "email": "carlos.ruiz@fleetsec.co",
                    "phone": "+573001234567",
                    "vehicle_plate": "XYZ-987",
                },
            )
        audit_logger.debug("Debug trace email=carlos.ruiz@fleetsec.co phone=+573001234567")
        audit_logger.warning("Fallo temporal para email=carlos.ruiz@fleetsec.co phone=+573001234567")
        audit_logger.error("Error procesando cedula=1098765432")
        audit_logger.critical("Fallo crítico cedula=1098765432 email=carlos.ruiz@fleetsec.co")

    full_logs = " ".join(record.getMessage() for record in caplog.records)
    assert "carlos.ruiz@fleetsec.co" not in full_logs, f"PII (email) expuesto en logs: {full_logs}"
    assert "+573001234567" not in full_logs, f"PII (teléfono) expuesto en logs: {full_logs}"
    assert "1098765432" not in full_logs, f"PII (cédula) expuesto en logs: {full_logs}"
