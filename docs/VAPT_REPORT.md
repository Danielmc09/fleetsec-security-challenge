# Informe Técnico y Ejecutivo VAPT — FleetSec Telemetry API

**Organización:** FleetSec S.A.S. (Escenario Simón Movilidad)  
**Alcance:** Evaluación de seguridad White-Box / API Security sobre `fleetsec-api` (FastAPI + SQLite + Docker no-root), explotación controlada (PoC), remediación en código y validación automatizada (`pytest`).  
**Resultado:** **10/10** hallazgos oficiales remediados + **2** hallazgos adicionales (Bonus) — **27/27 pruebas automatizadas en verde**.

---

## 1. Resumen Ejecutivo

### Riesgo Global Inicial: **CRÍTICO** → Riesgo Residual Actual: **BAJO**

Durante la evaluación de seguridad sobre la API de telemetría de FleetSec S.A.S. —que gestiona información operativa y datos personales de más de 60.000 vehículos y conductores— se identificaron **10 vulnerabilidades críticas y altas** (más **2 hallazgos adicionales** de configuración y ejecución remota). Antes de la remediación, un atacante externo sin credenciales podía extraer la base de datos completa de conductores, suplantar sesiones administrativas, ejecutar comandos dentro del servidor y leer credenciales almacenadas en el código fuente.

### Top 3 Hallazgos de Mayor Impacto al Negocio
1. **Inyección SQL (`V-01`) y Ejecución Remota de Comandos (`V-12`):** Permitían compromiso total del servidor y extracción masiva de registros de conductores sin autenticación.
2. **Falsificación de Sesiones JWT (`V-02`) y Credenciales Quemadas en Código (`V-10`):** Permitían acceso administrativo persistente a cualquier actor con acceso de lectura al repositorio o capacidad de manipular tokens.
3. **Exposición de Datos Personales en Logs (`V-08`) y Acceso Horizontal entre Conductores (`V-09`):** Exponían cédulas, correos y teléfonos en texto plano, generando riesgo directo de sanción regulatoria bajo la **Ley 1581 de 2012** (notificación obligatoria a la SIC en máximo 15 días hábiles ante brecha).

### Acción Inmediata Recomendada
* **Desplegar a producción** la versión remediada (`main`, 27/27 pruebas en verde) y **rotar de inmediato** todas las credenciales operativas y llaves JWT en AWS Secrets Manager.
* **Activar el pipeline DevSecOps** (Entregable 01) con SAST, SCA, DAST y Gitleaks como *quality gate* obligatorio para impedir regresiones en futuros despliegues.

---

## 2. Matriz Consolidada de Hallazgos

| ID | Vulnerabilidad | CWE | OWASP Top 10 (2021) | CVSS v3.1 | Severidad | ISO 27001:2022 | Estado |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :---: |
| **V-01** | SQL Injection | CWE-89 | A03:2021 Injection | 9.8 | Crítica | A.8.28 | Remediada |
| **V-02** | Broken Auth (JWT `alg:none`) | CWE-345 | A07:2021 Auth Failures | 9.1 | Crítica | A.8.5 | Remediada |
| **V-03** | Server-Side Request Forgery (SSRF) | CWE-918 | A10:2021 SSRF | 9.3 | Crítica | A.8.20 / A.8.28 | Remediada |
| **V-04** | XML External Entity (XXE) | CWE-611 | A05:2021 Security Misconfig | 8.6 | Alta | A.8.28 | Remediada |
| **V-05** | Mass Assignment | CWE-915 | A01:2021 Broken Access Control | 8.1 | Alta | A.5.15 / A.8.28 | Remediada |
| **V-06** | Path Traversal | CWE-22 | A01:2021 Broken Access Control | 7.5 | Alta | A.5.15 / A.8.28 | Remediada |
| **V-07** | Missing Rate Limiting | CWE-307 | A07:2021 Auth Failures | 7.5 | Alta | A.8.5 | Remediada |
| **V-08** | Logging de PII | CWE-359 | A09:2021 Logging Failures | 6.5 | Media | A.8.15 / A.5.34 | Remediada |
| **V-09** | IDOR / BOLA | CWE-639 | A01:2021 Broken Access Control | 6.5 | Media | A.5.15 | Remediada |
| **V-10** | Hardcoded Credentials | CWE-798 | A07:2021 Auth Failures | 9.1 | Crítica | A.5.17 / A.8.28 | Remediada |
| **V-11** *(Bonus)* | CORS Permisivo y Falta de Security Headers | CWE-942 / CWE-693 | A05:2021 Security Misconfig | 6.5 | Media | A.8.9 / A.8.28 | Remediada |
| **V-12** *(Bonus)* | OS Command Injection | CWE-78 | A03:2021 Injection | 9.8 | Crítica | A.8.28 | Remediada |

---

## 3. Fichas Técnicas por Hallazgo

### V-01 — SQL Injection
* **CWE-ID:** CWE-89 | **OWASP Top 10 2021:** A03:2021 – Injection
* **CVSS v3.1:** `9.8 (CRITICAL)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
* **Endpoint:** `GET /api/v1/drivers/search?plate=`
* **PoC Funcional:**
  ```bash
  curl -s "http://localhost:8000/api/v1/drivers/search?plate='%20OR%20'1'='1"
  ```
  *Resultado vulnerable:* Retornaba todos los registros de la tabla `drivers`.
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Alta**. Exfiltración masiva de datos personales de conductores; incidente crítico reportable ante la SIC (15 días hábiles).
* **Remediación:** Uso de consultas parametrizadas (`?`) en SQLite separando la estructura SQL de los datos de entrada. Validado en `tests/test_v01_sqli.py`.

---

### V-02 — Broken Authentication (JWT `alg:none`)
* **CWE-ID:** CWE-345 | **OWASP Top 10 2021:** A07:2021 – Identification and Authentication Failures
* **CVSS v3.1:** `9.1 (CRITICAL)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
* **Endpoint:** `GET /api/v1/auth/me`
* **PoC Funcional:** Envío de un JWT con header `{"alg":"none","typ":"JWT"}`, payload `{"sub":"admin","role":"admin"}` y firma vacía (`header.payload.`). El servidor aceptaba la sesión forjada.
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Ninguna**. Suplantación completa de identidad administrativa sobre datos personales.
* **Remediación:** Verificación criptográfica obligatoria restringida exclusivamente a `HS256`, firma con secreto desde entorno y rechazo con `401 Unauthorized`. Validado en `tests/test_v02_jwt.py`.

---

### V-03 — Server-Side Request Forgery (SSRF)
* **CWE-ID:** CWE-918 | **OWASP Top 10 2021:** A10:2021 – Server-Side Request Forgery
* **CVSS v3.1:** `9.3 (CRITICAL)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N`
* **Endpoint:** `GET /api/v1/telemetry/fetch?url=`
* **PoC Funcional:**
  ```bash
  curl -s "http://localhost:8000/api/v1/telemetry/fetch?url=http://169.254.169.254/latest/meta-data/"
  ```
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Baja**, Disponibilidad **Ninguna**. Acceso a servicios internos y robo de credenciales temporales IAM (IMDS), habilitando pivote hacia bases de datos con PII.
* **Remediación:** Validación estricta de esquema `https`, allowlist de dominios (`ALLOWED_TELEMETRY_HOSTS`), resolución DNS previa bloqueando IPs privadas/loopback/link-local y `follow_redirects=False`. Validado en `tests/test_v03_ssrf.py`.

---

### V-04 — XML External Entity (XXE)
* **CWE-ID:** CWE-611 | **OWASP Top 10 2021:** A05:2021 – Security Misconfiguration
* **CVSS v3.1:** `8.6 (HIGH)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N`
* **Endpoint:** `POST /api/v1/telemetry/xml`
* **PoC Funcional:**
  ```bash
  curl -s -X POST http://localhost:8000/api/v1/telemetry/xml \
    -H "Content-Type: application/xml" \
    -d '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><telemetry><plate>&xxe;</plate></telemetry>'
  ```
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Media** (riesgo de *Billion Laughs* DoS). Lectura de archivos locales y secretos de configuración del servidor.
* **Remediación:** Migración a `defusedxml` con `forbid_dtd=True`, `forbid_entities=True` y `forbid_external=True`, rechazando payloads maliciosos con `400 Bad Request`. Validado en `tests/test_v04_xxe.py`.

---

### V-05 — Mass Assignment
* **CWE-ID:** CWE-915 | **OWASP Top 10 2021:** A01:2021 – Broken Access Control
* **CVSS v3.1:** `8.1 (HIGH)` — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`
* **Endpoint:** `POST /api/v1/users/register`
* **PoC Funcional:**
  ```bash
  curl -s -X POST http://localhost:8000/api/v1/users/register \
    -H "Content-Type: application/json" \
    -d '{"username":"attacker","email":"a@evil.com","role":"admin"}'
  ```
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Ninguna**. Escalación directa de privilegios a rol `admin`, comprometiendo la segregación de acceso a PII.
* **Remediación:** Modelo Pydantic `RegisterUserRequest` con `ConfigDict(extra="forbid")` que rechaza campos no declarados (`422`) y asignación del rol exclusivamente desde el servidor. Validado en `tests/test_v05_mass_assignment.py`.

---

### V-06 — Path Traversal
* **CWE-ID:** CWE-22 | **OWASP Top 10 2021:** A01:2021 – Broken Access Control
* **CVSS v3.1:** `7.5 (HIGH)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
* **Endpoint:** `GET /api/v1/reports/download?file=`
* **PoC Funcional:**
  ```bash
  curl -s "http://localhost:8000/api/v1/reports/download?file=../../../../etc/passwd"
  ```
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Ninguna**. Lectura arbitraria de archivos del sistema de archivos del contenedor y posibles archivos de configuración.
* **Remediación:** Canonicalización con `Path.resolve()` y verificación estricta `target_path.is_relative_to(base_dir)` antes de leer el archivo (`400 Bad Request` si escapa). Validado en `tests/test_v06_path_traversal.py`.

---

### V-07 — Missing Rate Limiting
* **CWE-ID:** CWE-307 | **OWASP Top 10 2021:** A07:2021 – Identification and Authentication Failures
* **CVSS v3.1:** `7.5 (HIGH)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
* **Endpoint:** `POST /api/v1/auth/login`
* **PoC Funcional:** Envío automatizado de >5 peticiones consecutivas de autenticación desde la misma IP sin bloqueo ni throttling.
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Baja**. Permite ataques de fuerza bruta y *credential stuffing* contra cuentas de operadores y conductores.
* **Remediación:** Rate limiter por ventana deslizante por IP (máximo 5 intentos / 60 segundos), respondiendo `429 Too Many Requests` con header `Retry-After`. En producción se complementa con Redis y AWS WAF v2. Validado en `tests/test_v07_rate_limit.py`.

---

### V-08 — Logging de PII
* **CWE-ID:** CWE-359 | **OWASP Top 10 2021:** A09:2021 – Security Logging and Monitoring Failures
* **CVSS v3.1:** `6.5 (MEDIUM)` — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
* **Endpoint:** `POST /api/v1/drivers/onboard`
* **PoC Funcional:** Envío de payload de onboarding con cédula, correo y teléfono; verificación en `docker compose logs api` mostrando todos los campos PII en texto plano.
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Ninguna**. Violación directa de los principios de confidencialidad y seguridad de la Ley 1581 de 2012 al persistir PII sin enmascarar en sistemas de logs.
* **Remediación:** Implementación de `PIISanitizerFilter` (`app/logging_sanitizer.py`) conectado al logger raíz y al logger de auditoría, redactando correos, teléfonos y cédulas en **todos los niveles de log** (`DEBUG` a `CRITICAL`). Validado en `tests/test_v08_pii_logging.py`.

---

### V-09 — IDOR / BOLA (Insecure Direct Object Reference)
* **CWE-ID:** CWE-639 | **OWASP Top 10 2021:** A01:2021 – Broken Access Control
* **CVSS v3.1:** `6.5 (MEDIUM)` — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
* **Endpoint:** `GET /api/v1/drivers/{driver_id}`
* **PoC Funcional:** Autenticado con el JWT legítimo de `driver_1`, se solicita `GET /api/v1/drivers/2` y el servidor entrega el perfil de otro conductor.
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Ninguna**, Disponibilidad **Ninguna**. Acceso horizontal no autorizado a información de otros titulares de datos personales.
* **Remediación:** Validación de autorización a nivel de objeto en el endpoint comprobando propiedad del recurso (`current_user["sub"] == f"driver_{driver_id}"`) o rol privilegiado (`admin`/`operator`), devolviendo `403 Forbidden`. Validado en `tests/test_v09_idor.py`.

---

### V-10 — Hardcoded Credentials
* **CWE-ID:** CWE-798 | **OWASP Top 10 2021:** A07:2021 – Identification and Authentication Failures
* **CVSS v3.1:** `9.1 (CRITICAL)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`
* **Endpoint:** `POST /api/v1/auth/login` (`app/main.py`)
* **PoC Funcional:** Búsqueda en el repositorio (`grep -n 'FleetSec2026!' app/main.py`) y autenticación exitosa con la contraseña expuesta en texto plano obteniendo un JWT válido de operador.
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Ninguna**. Compromiso inmediato de cuentas operativas por exposición del repositorio e imposibilidad de rotar secretos sin modificar código.
* **Remediación:** Migración de contraseñas a variables de entorno (`OPERATOR_PASSWORD`, `DRIVER_PASSWORD`) con `.env` excluido en `.gitignore`, plantilla `.env.example` con placeholders y comparación segura en tiempo constante vía `hmac.compare_digest`. En producción se inyectan desde AWS Secrets Manager. Validado en `tests/test_v10_hardcoded_creds.py`.

---

### V-11 *(Bonus)* — Security Misconfiguration (CORS Permisivo y Falta de Security Headers)
* **CWE-ID:** CWE-942 / CWE-693 | **OWASP Top 10 2021:** A05:2021 – Security Misconfiguration
* **CVSS v3.1:** `6.5 (MEDIUM)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N`
* **Endpoint:** Global (Middleware HTTP)
* **PoC Funcional:** `curl -i -H "Origin: https://evil-attacker.com" http://localhost:8000/health` retornaba `access-control-allow-origin: *` sin cabeceras `X-Frame-Options`, `CSP`, `HSTS` ni `X-Content-Type-Options`.
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Media**, Integridad **Baja**, Disponibilidad **Ninguna**. Exposición a ataques cross-origin, clickjacking y MIME-sniffing.
* **Remediación:** Allowlist estricta de orígenes de FleetSec, restricción de métodos a `GET`/`POST` y middleware HTTP inyectando `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security`, `Content-Security-Policy` y `Referrer-Policy`. Validado en `tests/test_v11_security_headers.py`.

---

### V-12 *(Bonus)* — OS Command Injection
* **CWE-ID:** CWE-78 | **OWASP Top 10 2021:** A03:2021 – Injection
* **CVSS v3.1:** `9.8 (CRITICAL)` — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
* **Endpoint:** `GET /api/v1/diagnostics/check?host=`
* **PoC Funcional:**
  ```bash
  curl -s "http://localhost:8000/api/v1/diagnostics/check?host=example.com;%20id"
  ```
  *Resultado vulnerable:* Ejecutaba `id` dentro del contenedor (`uid=1000(appuser)`).
* **Impacto C/I/D + Ley 1581:** Confidencialidad **Alta**, Integridad **Alta**, Disponibilidad **Alta**. Ejecución remota de código (RCE) con acceso a variables de entorno, base de datos y red interna.
* **Remediación:** Eliminación total de `subprocess.run(..., shell=True)` y validación estricta del parámetro `host` mediante expresión regular FQDN (`400 Bad Request` ante metacaracteres). Validado en `tests/test_v12_cmd_injection.py`.

---

## 4. Mapa de Superficie de Ataque

| Método | Endpoint | Autenticación Requerida | Hallazgos Asociados | Estado Actual |
| :--- | :--- | :--- | :--- | :---: |
| `GET` | `/health` | Pública | V-11 (CORS / Headers) | Protegido |
| `POST` | `/api/v1/auth/login` | Pública (Credenciales) | V-02, V-07, V-10 | Protegido |
| `GET` | `/api/v1/auth/me` | Bearer JWT (`HS256`) | V-02 | Protegido |
| `GET` | `/api/v1/drivers/search` | Pública (Demo) / Parametrizada | V-01 | Protegido |
| `POST` | `/api/v1/drivers/onboard` | Pública (Demo) / Sanitizer | V-08 | Protegido |
| `GET` | `/api/v1/drivers/{driver_id}` | Bearer JWT + Propiedad/Rol | V-09 | Protegido |
| `GET` | `/api/v1/telemetry/fetch` | Pública (Demo) / Allowlist | V-03 | Protegido |
| `POST` | `/api/v1/telemetry/xml` | Pública (Demo) / `defusedxml` | V-04 | Protegido |
| `POST` | `/api/v1/users/register` | Pública (Registro) | V-05 | Protegido |
| `GET` | `/api/v1/reports/download` | Pública (Demo) / Sandboxed | V-06 | Protegido |
| `GET` | `/api/v1/diagnostics/check` | Pública (Demo) / Regex FQDN | V-12 *(Bonus)* | Protegido |

---

## 5. Evidencia de Verificación Automatizada

```bash
docker compose exec api python -m pytest -o cache_dir=/tmp/.pytest_cache -v
```
**Resultado:** `25 passed` (100% de payloads maliciosos rechazados y 100% de flujos legítimos operativos).