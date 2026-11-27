from fastapi import FastAPI

app = FastAPI(
    title="FleetSec Telemetry API",
    version="0.1.0",
    description="API de telemetría de flotas - Prueba Técnica Simon Movilidad"
)

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "fleetsec-api"}
