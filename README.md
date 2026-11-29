# FleetSec S.A.S. — Programa de Seguridad y Hardening (Simón Movilidad)

Repositorio de la prueba técnica para **Ingeniero de Ciberseguridad**. Implementa el endurecimiento integral de la plataforma de telemetría de flotas **FleetSec** (+60.000 vehículos, cumplimiento **Ley 1581 de 2012** e **ISO 27001:2022**).

**Video de sustentación (YouTube No listado):** `[PENDIENTE - AGREGAR ENLACE AL FINALIZAR]`

---

## 1. Setup Rápido (Docker Compose)

Todo se ejecuta en contenedores (sin requerir instalación de herramientas de seguridad o AWS CLI en el host). Levanta la API endurecida (`appuser` no-root) y ejecuta la suite completa de validación de seguridad:

```bash
cp .env.example .env
docker compose up -d --build
docker compose exec api python -m pytest -o cache_dir=/tmp/.pytest_cache -v
```

- **Rama `main`:** Aplicación parcheada que supera los *quality gates* del pipeline.
- **Rama `demo/vulnerable-poc`:** Estado vulnerable controlado para demostración de explotación y comparación vía `git diff demo/vulnerable-poc main`.

### Atajos con `make`

Hay un `Makefile` con los comandos más usados ya armados (`app/` y `tests/` están montados como volumen, así que cambiar de rama no requiere rebuild — solo reiniciar el contenedor):

| Comando | Qué hace |
|---|---|
| `make up` | Levanta el stack (`docker compose up -d`) |
| `make down` | Apaga el stack |
| `make restart` | Reinicia la API para que tome el código de la rama actual |
| `make build` | Reconstruye la imagen de la API (cuando cambian dependencias o el Dockerfile) |
| `make logs` | Logs en vivo de la API |
| `make sh` | Shell dentro del contenedor de la API |
| `make test` | Corre las 27 pruebas automatizadas |
| `make test-vulns` | Corre solo las pruebas de V-01 (SQLi) y V-12 (Command Injection) |
| `make vuln` | Cambia a `demo/vulnerable-poc` y reinicia la API |
| `make main` | Vuelve a `main` y reinicia la API |

---

## 2. Arquitectura de Seguridad (Estado Actual vs. Objetivo)

```mermaid
%%{init: {'flowchart': {'htmlLabels': false}}}%%
flowchart LR
    subgraph ACTUAL["Estado Actual (Brechas + Incidente T+02:00)"]
        direction TB
        A1["Tráfico Internet / Nodo Tor<br/>185.220.101.22 (sin WAF/Geo)"] --> A2["API FastAPI Vulnerable<br/>SQLi · SSRF · XXE · PII en Logs"]
        A2 --> A3["Red sin segmentación 3 capas<br/>IAM excesivo (svc-monitoring)"]
        A3 --> A4["S3 / RDS sin WORM ni CMK<br/>Exfiltración 45.7 GB · DeleteTrail"]
    end

    subgraph OBJETIVO["Estado Objetivo (Arquitectura Endurecida FleetSec)"]
        direction TB
        B1["Internet / Flota +60k<br/>VPN Allowlist (Prio 0)"] --> B2["CloudFront + ALB + WAF v2<br/>BLOCK: SQLi/KnownBad · COUNT: Calibración<br/>Rate Limit /auth · Geo: CO/PE/US"]
        B2 --> B3["VPC 3 Capas<br/>Public -> App (ECS no-root) -> Data (NACLs)"]
        B3 --> B4["RDS Multi-AZ Privado + KMS por servicio<br/>Secrets Manager (30d) + S3 WORM COMPLIANCE"]
        B4 --> B5["Detección & IR<br/>CloudTrail · GuardDuty · Config<br/>SecurityHub · Reglas Sigma"]
    end

    ACTUAL ==>|"Hardening DevSecOps<br/>Terraform + IR"| OBJETIVO
```

- **Estado inicial / brecha detectada:** Telemetría de +60.000 vehículos sin programa de seguridad maduro, controles perimetrales/de red sin segmentación estricta y un incidente activo (`T+02:00`) con exfiltración de datos (~45.7 GB descargados / ~49 GB salientes hacia `185.220.101.22`), escalación en `svc-monitoring` e intento de `DeleteTrail`.
- **Arquitectura objetivo implementada:**
  - **Perímetro:** WAF v2 en CloudFront y ALB con `SQLiRuleSet` y `KnownBadInputsRuleSet` en `BLOCK`, excepciones calibradas en `COUNT` dentro de `CommonRuleSet`, rate limiting en `/auth` (1.000 req / 5 min por IP), geo-restricción (`CO`, `PE`, `US`) y lista blanca de VPN corporativa en prioridad `0` (`ALLOW`).
  - **Red y datos:** VPC en 3 capas (`public`, `app`, `data`) con NACLs restrictivas en `data`, RDS PostgreSQL privado/Multi-AZ cifrado con KMS, CMKs independientes por servicio (`rds`, `s3`, `ecs`) con rotación anual, Secrets Manager con rotación de 30 días y bucket de auditoría con Object Lock WORM (`COMPLIANCE`).
  - **Detección y respuesta:** CloudTrail multi-región, GuardDuty, AWS Config, SecurityHub, reglas Sigma y playbook de contención/evidencia.

---

## 3. Avance de Entregables

- **[01 — Pipeline DevSecOps](./.github/workflows/devsecops.yml):** **Completado.** SAST (Semgrep + 2 reglas propias), SCA (Trivy FS + SBOM CycloneDX JSON), DAST autenticado con Bearer JWT (OWASP ZAP con Issue automático `security/medium`), Trivy Image (tag pinneado, bloqueando `CRITICAL`), Checkov (bloqueo de puertos `22` y `3389` en `0.0.0.0/0`), Gitleaks y Break-Glass (`CODEOWNERS` con 2 aprobadores + Issue `CRITICAL` + registro auditado). Detalles en [PIPELINE_OPTIMIZATIONS.md](./docs/PIPELINE_OPTIMIZATIONS.md).
- **[02 — VAPT y Remediación](./docs/VAPT_REPORT.md):** **Completado.** Vulnerabilidades auditadas con PoC, remediación en código y pruebas automatizadas (`pytest`), incluyendo sanitización de PII en logs y migración de secretos a variables de entorno.
- **[03 — Hardening AWS IaC (Terraform)](./infra/):** **Completado y validado en Floci/Docker.** Módulo `modules/security-baseline` (78 recursos planificados, `terraform validate` sin errores y Checkov `228 passed, 0 failed`), WAF v2 y matriz de cumplimiento CIS/ISO 27001/Ley 1581.
- **[04 — Detección e IR](./ir/):** **Completado y probado en Floci.** IOCs enriquecidos y `threat_intel_set.txt`, 4 reglas Sigma en [sigma/](./sigma/), playbook CLI con *rollback* ([playbook_contencion_floci.sh](./ir/playbook_contencion_floci.sh)) y reporte IR ([INCIDENT_RESPONSE_REPORT.md](./ir/INCIDENT_RESPONSE_REPORT.md)) con MITRE ATT&CK v14, RCA, resumen para CEO y plan P1/P2/P3.

---

## 4. Decisiones de Arquitectura (ADRs)

Las decisiones técnicas clave se documentan en [docs/adr/](./docs/adr/) bajo formato estructurado (contexto, opciones consideradas, decisión y consecuencias):

- **[001 — VPC en 3 Capas, KMS por Servicio y Almacenamiento WORM](./docs/adr/ADR-001-vpc-3-capas-kms-worm.md)**
- **[002 — Reglas WAF v2 en BLOCK vs. COUNT, Rate Limiting y Excepción de VPN](./docs/adr/ADR-002-waf-v2-count-block-vpn.md)**
- **[003 — Contención Forense, Preservación de Evidencia y Adaptación a Floci](./docs/adr/ADR-003-ir-floci-contencion-y-evidencia.md)**
- **[004 — Pipeline DevSecOps en GitHub Actions y Mecanismo Break-Glass](./docs/adr/ADR-004-devsecops-pipeline-y-break-glass.md)**
- **[005 — Ejecución 100% Docker-First y Elección de Floci frente a LocalStack y AWS Emulator](./docs/adr/ADR-005-entorno-docker-first-y-floci.md)**
- **[006 — Alcance de GuardDuty y SecurityHub bajo Floci](./docs/adr/ADR-006-alcance-guardduty-securityhub.md)**

---

## 5. Reporte de Uso de IA

1. **Herramientas y tareas específicas:** Uso de Claude Code y Gemini en contenedores/terminal para borradores de pruebas `pytest`, estructuras documentales (VAPT, ADRs, Sigma, playbooks) y revisión de sintaxis Terraform/YAML, con ejecución y validación siempre en Docker.
2. **Alucinación o error de seguridad detectado y corregido:** La IA asumió comportamientos de AWS productivo sobre **Floci** (ID fijo de EC2, soporte nativo de `ec2:CreateSnapshot`), corregido con resolución dinámica de la instancia y manejo explícito de la operación no soportada. La auditoría red-team también detectó, como hallazgos reales ya corregidos, un fallback hardcodeado del `JWT_SECRET` (`app/auth.py`) y un bypass de rate-limit vía `X-Forwarded-For` (`app/main.py`).
3. **Tareas que no delegaría a IA sin supervisión:** La priorización de vulnerabilidades con impacto en PII (Ley 1581) y la aprobación de excepciones de seguridad (`.checkov.yaml`, `.trivyignore`), porque una severidad subestimada o una excepción injustificada expone datos reales de conductores y compromete la obligación legal de notificar a la SIC. Las acciones de contención en producción (revocar credenciales, aislar instancias, eliminar snapshots), porque son irreversibles o de alto impacto operativo: un comando mal generado por la IA puede ampliar el incidente en vez de contenerlo. En los tres casos la IA redacta o sugiere; una persona con criterio técnico valida el impacto real, prueba en entorno aislado (Floci/Docker) y autoriza la ejecución.

---

## 6. Desafíos y Próximos Pasos

- **Limitaciones del entorno simulado:** Floci permite validar configuraciones y flujos localmente sin costo, pero no sustituye una cuenta staging de AWS para comprobar el comportamiento completo de todos los servicios ni la escala real de telemetría.
- **Calibración continua y cumplimiento legal:** Ajustar umbrales de WAF (`COUNT` a `BLOCK`), rate limiting y reglas Sigma con tráfico real, mantener la lista de VPN corporativa al día y formalizar los procedimientos de respuesta y notificación a la **SIC** dentro de los **15 días hábiles** exigidos por la Ley 1581 ante brechas que involucren datos personales.
- **Cierre final:** Generar y revisar `reports/VAPT_REPORT.pdf`, grabar el video técnico (≤ 10 min, cámara activa) y actualizar el enlace en este `README.md`.

---

## Cumplimiento de Infraestructura AWS (Entregable 03)

Validación ejecutada contra emulador local **Floci** (`terraform validate` + `terraform plan`: 78 recursos, 0 errores) y análisis estático con **Checkov** (`228 passed, 0 failed`, excepciones documentadas en `.checkov.yaml`). Evidencias en `reports/terraform_validate.txt` y `reports/checkov_output.txt`.

### Matriz de Cumplimiento (CIS AWS v1.4 · ISO 27001:2022 · Ley 1581)

| # | Control Implementado (Terraform) | CIS AWS v1.4 | ISO 27001:2022 | Ley 1581 (Colombia) | Estado |
|---|---|---|---|---|---|
| 1 | Política de contraseñas IAM (14 chars, rotación 90d, historial 24) | 1.8 – 1.9 | A.5.17 | Art. 4 (Seguridad) | **PASS** |
| 2 | Roles IAM con mínimo privilegio (sin `AdministratorAccess` ni `*`) | 1.16 | A.5.15 / A.8.2 | Art. 4 (Acceso restringido) | **PASS** |
| 3 | CMKs independientes en KMS (`rds`, `s3`, `ecs`) con rotación anual | 3.7 | A.8.24 | Art. 4 (Cifrado PII) | **PASS** |
| 4 | Credenciales RDS en Secrets Manager con rotación cada 30 días | 1.12 | A.5.17 / A.8.24 | Art. 17 (Deberes del Responsable) | **PASS** |
| 5 | S3 Block Public Access (cuenta + buckets) y cifrado SSE-KMS | 2.1.1 / 2.1.5 | A.8.24 / A.8.10 | Art. 4 (Confidencialidad) | **PASS** |
| 6 | Bucket de auditoría WORM con Object Lock (`COMPLIANCE` 365d) | 3.6 | A.8.15 | Art. 17 (Integridad de evidencia) | **PASS** |
| 7 | VPC 3 capas (`public`/`app`/`data`), NACLs restrictivas y Default SG cerrado | 5.1 – 5.3 | A.8.20 / A.8.22 | Art. 4 (Seguridad técnica) | **PASS** |
| 8 | VPC Flow Logs (`ALL`) hacia S3 y CloudWatch Logs cifrado | 3.9 | A.8.15 / A.8.16 | Art. 17 (Trazabilidad) | **PASS** |
| 9 | RDS PostgreSQL Multi-AZ, privado, cifrado CMK, `ssl=1` y `log_connections=1` | 2.3.1 / 2.3.2 | A.8.24 / A.8.13 | Art. 4 (Protección de bases de datos) | **PASS** |
| 10 | CloudTrail multi-región + Log File Validation + 4 alarmas CIS | 3.1 – 3.10 | A.8.15 / A.8.16 | Art. 17 (Detección de incidentes) | **PASS** |
| 11 | AWS Config Recorder + 6 Managed Rules + GuardDuty (S3/Malware) + SecurityHub | 3.5 / 4.x | A.8.16 / A.5.36 | Art. 17 (Auditoría continua) | **PASS** |
| 12 | WAF v2 (CloudFront + ALB) con SQLi/KnownBadInputs, Rate Limit y Geo-bloqueo | N/A | A.8.20 / A.8.22 | Art. 4 (Prevención de acceso no autorizado) | **PASS** |

### Decisiones WAF v2 (`BLOCK` vs `COUNT` e Impacto en VPN)
- **`AWSManagedRulesSQLiRuleSet` y `AWSManagedRulesKnownBadInputsRuleSet` (`BLOCK`):** Bloqueo directo por alta precisión y mitigación inmediata de inyección SQL y exploits conocidos.
- **`AWSManagedRulesCommonRuleSet` (`BLOCK` con excepciones en `COUNT`):** Se mantienen en `COUNT` únicamente `SizeRestrictions_BODY` (payloads JSON extensos de telemetría de flotas) y `NoUserAgent_HEADER` (dispositivos GPS/IoT embebidos que no envían `User-Agent`) para evitar falsos positivos en operación antes de afinar umbrales.
- **Geo-restricción (`CO`, `PE`, `US`) y estrategia VPN:** Bloquea tráfico desde nodos Tor o regiones no operativas. **Impacto:** usuarios legítimos conectados mediante VPN con salida fuera de `CO/PE/US` serían bloqueados. **Estrategia de excepción:** lista blanca `aws_wafv2_ip_set.vpn_allowlist` evaluada en prioridad `0` (`ALLOW`) antes de la regla de geo-bloqueo para IPs estáticas de VPN corporativas autorizadas.
