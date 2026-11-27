from contextlib import asynccontextmanager
from fastapi import FastAPI, Query
from app.database import get_connection, init_db

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(
    title="FleetSec Telemetry API",
    version="0.1.0",
    description="API de telemetría de flotas - Prueba Técnica Simon Movilidad",
    lifespan=lifespan,
)

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "fleetsec-api"}

# V-01: SQL Injection (CWE-89) - REMEDIADO con consulta parametrizada
@app.get("/api/v1/drivers/search")
def search_driver(plate: str = Query(..., description="Placa del vehículo")):
    conn = get_connection()
    cursor = conn.cursor()
    rows = cursor.execute(
        "SELECT id, full_name, vehicle_plate FROM drivers WHERE vehicle_plate = ?",
        (plate,),
    ).fetchall()
    conn.close()
    return {"results": [dict(r) for r in rows]}
