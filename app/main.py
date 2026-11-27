from contextlib import asynccontextmanager
import ipaddress
import socket
from urllib.parse import urlparse
import httpx
from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict
from app.database import get_connection, init_db
from app.auth import create_access_token, get_current_user

ALLOWED_TELEMETRY_HOSTS = {"example.com"}

def validate_external_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Solo se permiten URLs HTTPS válidas")

    if parsed.hostname.lower() not in ALLOWED_TELEMETRY_HOSTS:
        raise HTTPException(status_code=400, detail="Dominio no autorizado en la allowlist")

    try:
        addr_info = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail="No se pudo resolver el dominio")

    for entry in addr_info:
        ip = ipaddress.ip_address(entry[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise HTTPException(status_code=400, detail="Acceso bloqueado a direcciones IP internas")

    return raw_url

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

class RegisterUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str
    email: str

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

# V-02: Broken Auth / JWT alg:none (CWE-345) - REMEDIADO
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

# V-03: SSRF (CWE-918) - REMEDIADO
@app.get("/api/v1/telemetry/fetch")
def fetch_telemetry(url: str = Query(..., description="URL del proveedor de telemetría")):
    safe_url = validate_external_url(url)
    try:
        response = httpx.get(safe_url, timeout=3.0, follow_redirects=False)
        return {"target": safe_url, "status_code": response.status_code, "preview": response.text[:200]}
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail=f"Error consultando URL: {exc}")

# V-04: XXE (CWE-611) - REMEDIADO con defusedxml
@app.post("/api/v1/telemetry/xml")
async def parse_telemetry_xml(request: Request):
    raw_body = await request.body()
    try:
        root = DefusedET.fromstring(
            raw_body,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
        plate = root.findtext("plate", default="")
        return {"plate": plate}
    except (DefusedET.ParseError, DefusedXmlException):
        raise HTTPException(status_code=400, detail="XML inválido o entidades externas prohibidas")

# V-05: Mass Assignment (CWE-915) - REMEDIADO con Pydantic extra="forbid"
@app.post("/api/v1/users/register", status_code=201)
def register_user(body: RegisterUserRequest):
    user = {
        "username": body.username,
        "email": body.email,
        "role": "operator",
    }
    return {"message": "Usuario registrado", "user": user}
