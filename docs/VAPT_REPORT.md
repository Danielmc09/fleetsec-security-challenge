# Informe Técnico VAPT — FleetSec Telemetry API

**Proyecto:** FleetSec Telemetry API (Simón Movilidad)  
**Alcance:** Evaluación de seguridad (White-Box / API Security), explotación controlada (PoC), remediación en código y validación automatizada con `pytest`.  
**Estado actual:** 10/10 vulnerabilidades remediadas — Suite de pruebas en verde (**21/21 passed**).

---

## 1. Resumen Ejecutivo

| ID | Vulnerabilidad | CWE | CVSS v3.1 | Severidad | Endpoint Afectado | Control ISO 27001:2022 | Estado |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :---: |
| **V-01** | SQL Injection | CWE-89 | 9.8 | Crítica | `GET /api/v1/drivers/search` | A.8.28 | Remediada |
| **V-02** | Broken Auth (JWT `alg:none`) | CWE-345 | 9.8 | Crítica | `POST /api/v1/auth/login` / `GET /me` | A.8.5 | Remediada |
| **V-03** | Server-Side Request Forgery (SSRF) | CWE-918 | 8.6 | Alta | `GET /api/v1/telemetry/fetch` | A.8.20 / A.8.28 | Remediada |
| **V-04** | XML External Entity (XXE) | CWE-611 | 7.5 | Alta | `POST /api/v1/telemetry/xml` | A.8.28 | Remediada |
| **V-05** | Mass Assignment | CWE-915 | 8.1 | Alta | `POST /api/v1/users/register` | A.5.15 / A.8.28 | Remediada |
| **V-06** | Path Traversal | CWE-22 | 7.5 | Alta | `GET /api/v1/reports/download` | A.5.15 / A.8.28 | Remediada |
| **V-07** | Missing Rate Limiting | CWE-307 | 7.5 | Alta | `POST /api/v1/auth/login` | A.8.5 | Remediada |
| **V-08** | IDOR / BOLA | CWE-639 | 8.2 | Alta | `GET /api/v1/drivers/{driver_id}` | A.5.15 | Remediada |
| **V-09** | Security Misconfiguration (CORS / Headers) | CWE-942 / CWE-693 | 6.5 | Media | Global (Middleware) | A.8.9 / A.8.28 | Remediada |
| **V-10** | OS Command Injection | CWE-78 | 9.8 | Crítica | `GET /api/v1/diagnostics/check` | A.8.28 | Remediada |

### Impacto Regulatorio (Colombia — Ley 1581 de 2012)
Las vulnerabilidades críticas y altas comprometían confidencialidad e integridad de datos personales (PII) de conductores y credenciales de operación. En un escenario productivo, su explotación constituiría un incidente de seguridad reportable ante la **Superintendencia de Industria y Comercio (SIC)** dentro de los **15 días hábiles** siguientes a su detección.

---

## 2. Detalle Técnico de Hallazgos y Remediación

### V-01 — SQL Injection (CWE-89 · Crítica)
* **Hallazgo:** El parámetro `plate` se concatenaba directamente en la consulta SQL, permitiendo exfiltrar registros completos de la tabla `drivers`.
* **Remediación:** Reemplazo por consultas parametrizadas (`?`) en SQLite, separando el código SQL de los datos del usuario.
* **Validación:** `tests/test_v01_sqli.py` (payload `' OR '1'='1` bloqueado).

### V-02 — Broken Authentication / JWT `alg:none` (CWE-345 · Crítica)
* **Hallazgo:** El validador aceptaba tokens sin firma (`alg: none`), permitiendo falsificar identidad y escalar privilegios.
* **Remediación:** Firma obligatoria con `HS256`, validación estricta de algoritmo permitido y secreto cargado desde entorno.
* **Validación:** `tests/test_v02_jwt.py` (tokens sin firma rechazados con `401 Unauthorized`).

### V-03 — Server-Side Request Forgery / SSRF (CWE-918 · Alta)
* **Hallazgo:** El servidor realizaba peticiones HTTP arbitrarias a URLs provistas por el cliente, exponiendo servicios internos y metadatos cloud (`169.254.169.254`).
* **Remediación:** Validación de esquema `https`, allowlist estricta de dominios (`ALLOWED_TELEMETRY_HOSTS`), resolución DNS con bloqueo de IPs privadas/loopback/link-local y `follow_redirects=False`.
* **Validación:** `tests/test_v03_ssrf.py`.

### V-04 — XML External Entity / XXE (CWE-611 · Alta)
* **Hallazgo:** El parser `lxml` tenía habilitada la resolución de DTD y entidades externas, permitiendo lectura local de archivos (`/etc/passwd`).
* **Remediación:** Migración a `defusedxml` (*Secure by Default*) con `forbid_dtd=True`, `forbid_entities=True` y `forbid_external=True`, devolviendo `400 Bad Request`.
* **Validación:** `tests/test_v04_xxe.py`.

### V-05 — Mass Assignment (CWE-915 · Alta)
* **Hallazgo:** El registro aceptaba un diccionario JSON abierto, permitiendo inyectar `"role": "admin"` y escalar privilegios.
* **Remediación:** Esquema Pydantic estricto (`RegisterUserRequest`) con `ConfigDict(extra="forbid")` y asignación de rol exclusivamente desde el servidor.
* **Validación:** `tests/test_v05_mass_assignment.py` (campos extra rechazados con `422`).

### V-06 — Path Traversal (CWE-22 · Alta)
* **Hallazgo:** Concatenación directa de rutas con `os.path.join`, permitiendo escapar del directorio de reportes con `../../../../etc/passwd`.
* **Remediación:** Canonicalización con `Path.resolve()` y validación estricta `target_path.is_relative_to(base_dir)`.
* **Validación:** `tests/test_v06_path_traversal.py`.

### V-07 — Missing Rate Limiting (CWE-307 · Alta)
* **Hallazgo:** `/api/v1/auth/login` carecía de límite de intentos, habilitando ataques de fuerza bruta y credential stuffing.
* **Remediación:** Rate limiter por ventana deslizante por IP (máximo 5 intentos / 60s), respondiendo `429 Too Many Requests` con header `Retry-After`. En producción se escala con Redis y AWS WAF.
* **Validación:** `tests/test_v07_rate_limit.py`.

### V-08 — IDOR / BOLA (CWE-639 · Alta)
* **Hallazgo:** El endpoint validaba autenticación (JWT válido), pero no autorización sobre el recurso solicitado, permitiendo a `driver_1` leer el perfil de `driver_2`.
* **Remediación:** Control de autorización a nivel de objeto en el endpoint verificando propiedad (`driver_{id}`) o rol privilegiado (`admin`/`operator`), devolviendo `403 Forbidden`.
* **Validación:** `tests/test_v08_idor.py`.

### V-09 — Security Misconfiguration: CORS y Security Headers (CWE-942 / CWE-693 · Media)
* **Hallazgo:** CORS configurado con wildcard (`*`) y ausencia de cabeceras defensivas HTTP.
* **Remediación:** Allowlist de orígenes de FleetSec, restricción de métodos a `GET`/`POST` y middleware de cabeceras (`X-Content-Type-Options`, `X-Frame-Options`, `HSTS`, `CSP`, `Referrer-Policy`).
* **Validación:** `tests/test_v09_security_headers.py`.

### V-10 — OS Command Injection (CWE-78 · Crítica)
* **Hallazgo:** Uso de `subprocess.run(..., shell=True)` concatenando el parámetro `host`, permitiendo RCE (`; id`).
* **Remediación:** Eliminación total de la invocación a shell y validación estricta del hostname con expresión regular FQDN, devolviendo `400 Bad Request` ante caracteres inválidos.
* **Validación:** `tests/test_v10_cmd_injection.py`.

---

## 3. Evidencia de Verificación Automatizada
Comando de ejecución en contenedor no-root (`appuser`):
```bash
docker compose exec api python -m pytest -o cache_dir=/tmp/.pytest_cache -v
Resultado: 21 passed (100% de pruebas de seguridad y funcionalidad en verde).
```bash
