from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, HTTPException, Query, status
from pydantic import BaseModel
from app.database import get_connection, init_db
from app.auth import create_access_token, get_current_user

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

class LoginRequest(BaseModel):
    username: str
    password: str

@app.get("/health")
def health_check():
    return {"status": "ok", "service": "fleetsec-api"}

# V-01: SQL Injection (CWE-89) - REMEDIADO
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

# V-02: Endpoints de autenticación JWT
@app.post("/api/v1/auth/login")
def login(body: LoginRequest):
    if body.username == "operator" and body.password == "FleetSec2026!":
        token = create_access_token(username=body.username, role="operator")
        return {"access_token": token, "token_type": "bearer"}
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Credenciales inválidas",
    )

@app.get("/api/v1/auth/me")
def read_me(current_user: dict = Depends(get_current_user)):
    return {"user": current_user["sub"], "role": current_user["role"]}
