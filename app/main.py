from collections import defaultdict
from contextlib import asynccontextmanager
import hmac
import ipaddress
import logging
import os
from pathlib import Path
import re
import socket
import time
from urllib.parse import urlparse
import httpx
from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException
from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict
from app.database import get_connection, init_db
from app.auth import create_access_token, get_current_user
from app.logging_sanitizer import PIISanitizerFilter

logging.basicConfig(level=logging.INFO)
pii_filter = PIISanitizerFilter()
logging.getLogger().addFilter(pii_filter)
audit_logger = logging.getLogger("fleetsec.audit")
audit_logger.addFilter(pii_filter)

ALLOWED_TELEMETRY_HOSTS = {"example.com"}
ALLOWED_CORS_ORIGINS = [
    "https://app.fleetsec.co",
    "https://admin.fleetsec.co",
]
HOSTNAME_PATTERN = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$"
)
REPORTS_DIR = Path("/tmp/fleetsec_reports")
LOGIN_RATE_LIMIT = 5
LOGIN_WINDOW_SECONDS = 60
_login_attempts: dict[str, list[float]] = defaultdict(list)

def init_reports_dir() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    sample_report = REPORTS_DIR / "trip_001.txt"
    if not sample_report.exists():
        sample_report.write_text("Reporte de viaje #001 - Placa ABC-123 - Estado: Completado\n", encoding="utf-8")

def check_login_rate_limit(request: Request) -> None:
    # V-07: Missing Rate Limiting (CWE-307) - REMEDIADO
    # No hay proxy de confianza configurado, así que X-Forwarded-For es
    # rotable por el atacante y nunca se usa como clave de rate limit.
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    recent = [ts for ts in _login_attempts[client_ip] if now - ts < LOGIN_WINDOW_SECONDS]
    if len(recent) >= LOGIN_RATE_LIMIT:
        _login_attempts[client_ip] = recent
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Demasiados intentos de inicio de sesión. Intente nuevamente más tarde.",
            headers={"Retry-After": str(LOGIN_WINDOW_SECONDS)},
        )
    recent.append(now)
    _login_attempts[client_ip] = recent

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
    init_reports_dir()
    yield

app = FastAPI(
    title="FleetSec Telemetry API",
    version="0.1.0",
    description="API de telemetría de flotas - Prueba Técnica Simon Movilidad",
    lifespan=lifespan,
)

# V-11 (Bonus): Security Misconfiguration (CWE-942 / CWE-693) - REMEDIADO
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_CORS_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str
    email: str

class DriverOnboardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str
    document_id: str
    email: str
    phone: str
    vehicle_plate: str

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

# V-02 (JWT alg:none) + V-07 (Rate Limiting CWE-307) + V-10 (Hardcoded Credentials CWE-798) - REMEDIADO
@app.post("/api/v1/auth/login")
def login(body: LoginRequest, request: Request):
    check_login_rate_limit(request)
    operator_password = os.getenv("OPERATOR_PASSWORD")
    driver_password = os.getenv("DRIVER_PASSWORD")

    if body.username == "operator" and operator_password and hmac.compare_digest(body.password, operator_password):
        token = create_access_token(username=body.username, role="operator")
        return {"access_token": token, "token_type": "bearer"}
    if body.username == "driver_1" and driver_password and hmac.compare_digest(body.password, driver_password):
        token = create_access_token(username=body.username, role="driver")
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

# V-06: Path Traversal (CWE-22) - REMEDIADO con canonicalización y validación de directorio base
@app.get("/api/v1/reports/download")
def download_report(file: str = Query(..., description="Nombre del archivo de reporte")):
    base_dir = REPORTS_DIR.resolve()
    try:
        target_path = (base_dir / file).resolve()
        is_relative = target_path.is_relative_to(base_dir)
        is_file = is_relative and target_path.is_file()
    except (OSError, ValueError):
        raise HTTPException(status_code=400, detail="Nombre de archivo inválido")

    if not is_relative:
        raise HTTPException(status_code=400, detail="Ruta de archivo inválida o fuera del directorio permitido")

    if not is_file:
        raise HTTPException(status_code=404, detail="Archivo no encontrado")

    return {"file": target_path.name, "content": target_path.read_text(encoding="utf-8", errors="ignore")}

# V-08: Logging de PII (CWE-359 / Ley 1581) - REMEDIADO con PIISanitizerFilter
@app.post("/api/v1/drivers/onboard", status_code=201)
def onboard_driver(body: DriverOnboardRequest):
    audit_logger.info(
        "Onboarding conductor %s | cedula=%s | email=%s | phone=%s | plate=%s",
        body.full_name,
        body.document_id,
        body.email,
        body.phone,
        body.vehicle_plate,
    )
    return {"status": "onboarded", "vehicle_plate": body.vehicle_plate}

# V-09: IDOR / BOLA (CWE-639) - REMEDIADO con validación de propiedad del recurso
@app.get("/api/v1/drivers/{driver_id}")
def get_driver_profile(driver_id: int, current_user: dict = Depends(get_current_user)):
    is_privileged = current_user.get("role") in {"admin", "operator"}
    is_owner = current_user.get("sub") == f"driver_{driver_id}"
    if not (is_privileged or is_owner):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No autorizado para acceder al perfil de otro conductor",
        )

    conn = get_connection()
    cursor = conn.cursor()
    row = cursor.execute(
        "SELECT id, full_name, vehicle_plate FROM drivers WHERE id = ?",
        (driver_id,),
    ).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Conductor no encontrado")
    return dict(row)

# V-12 (Bonus): OS Command Injection (CWE-78) - REMEDIADO sin shell del SO y con validación estricta
@app.get("/api/v1/diagnostics/check")
def check_host(host: str = Query(..., description="Hostname a diagnosticar")):
    if not HOSTNAME_PATTERN.fullmatch(host):
        raise HTTPException(status_code=400, detail="Hostname inválido o caracteres prohibidos detectados")
    return {"host": host, "output": f"Checking {host} (validado sin shell del SO)"}
