import os
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

JWT_SECRET = os.getenv("JWT_SECRET_KEY")
if not JWT_SECRET:
    raise RuntimeError(
        "JWT_SECRET_KEY no está configurada. Definila en el entorno (.env, no "
        ".env.example) antes de levantar la aplicación — no hay fallback por "
        "seguridad (CWE-798)."
    )
security = HTTPBearer()

def create_access_token(username: str, role: str = "operator") -> str:
    payload = {"sub": username, "role": role}
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

# V-02: Broken Auth / JWT alg:none (CWE-345) - REMEDIADO
def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    token = credentials.credentials
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token inválido o expirado",
        )
