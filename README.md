# FleetSec S.A.S. — Programa de Seguridad y Hardening (Simón Movilidad)

Repositorio de la prueba técnica para **Ingeniero de Ciberseguridad**. Implementa el endurecimiento integral de la plataforma de telemetría de flotas **FleetSec** (+60.000 vehículos, cumplimiento **Ley 1581 de 2012** e **ISO 27001:2022**).

**Video de sustentación (YouTube No listado):** `[PENDIENTE - AGREGAR ENLACE AL FINALIZAR]`

---

## 1. Setup Rápido (Docker Compose)

Levanta la API endurecida (`appuser` no-root) y ejecuta la suite completa de validación de seguridad:

```bash
cp .env.example .env
docker compose up -d --build
docker compose exec api python -m pytest -o cache_dir=/tmp/.pytest_cache -v
```

* **Rama `main`:** Aplicación 100% parcheada (25/25 pruebas en verde) que supera todos los *quality gates* del pipeline.
* **Rama `demo/vulnerable-poc`:** Estado vulnerable controlado para la demostración de explotación en vivo y comparación vía `git diff demo/vulnerable-poc main`.

---

## 2. Arquitectura de Seguridad (Estado Actual vs. Objetivo)

*(Se completará al finalizar el Entregable 03 — Infraestructura AWS Terraform + WAF v2).*

---

## 3. Avance de Entregables

* **[01 — Pipeline DevSecOps](./.github/workflows/devsecops.yml):** **Completado.** SAST (Semgrep + 2 reglas propias en `.semgrep/fleetsec-rules.yml`), SCA (Trivy FS + SBOM CycloneDX JSON), DAST autenticado con Bearer JWT (OWASP ZAP con Issue automático `security/medium`), Trivy Image (sin `:latest`, bloqueando `CRITICAL`), Checkov (bloqueo de puertos `22` y `3389` en `0.0.0.0/0`), Gitleaks (pre-commit + CI) y Break-Glass (`CODEOWNERS` + Issue `CRITICAL` + registro auditado). Detalles en [PIPELINE_OPTIMIZATIONS.md](./docs/PIPELINE_OPTIMIZATIONS.md).
* **[02 — VAPT y Remediación](./docs/VAPT_REPORT.md):** **Completado.** 10/10 vulnerabilidades oficiales + 2 hallazgos adicionales (Bonus: V-11 CORS/Security Headers y V-12 OS Command Injection), todas con PoC real, remediación en código y validación automatizada (`25 passed`).
* **[03 — Hardening AWS IaC (Terraform)](./infra/):** *(En progreso)* Módulo `modules/security-baseline`, WAF v2 y tabla de cumplimiento CIS/ISO 27001/Ley 1581.
* **[04 — Detección e IR](./ir/):** *(Pendiente)* IOCs enriquecidos, reglas Sigma, Playbook AWS CLI, mapeo MITRE ATT&CK v14, RCA y resumen ejecutivo CEO.

---

## 4. Decisiones de Arquitectura (ADRs)

* **ADR-01 — Stack de aplicación (FastAPI + SQLite + Docker no-root):** Elegido para modelar de forma ligera y reproducible los 10 tipos de vulnerabilidades VAPT sin dependencias externas pesadas, ejecutando el contenedor bajo el usuario `appuser` (principio de mínimo privilegio).
* **ADR-02 — Separación de ramas (`main` vs `demo/vulnerable-poc`):** Se mantiene `main` siempre endurecido para garantizar que el pipeline DevSecOps y Gitleaks pasen en verde, aislando los PoCs explotables en una rama dedicada para la sustentación.
* **ADR-03 — `defusedxml` y `PIISanitizerFilter`:** Se adoptó *Secure by Default* para mitigación de XXE y un filtro transversal en el sistema de logging para redactar PII en todos los niveles (`DEBUG` a `CRITICAL`), garantizando cumplimiento con Ley 1581.
* **ADR-04 — DAST autenticado con JWT y manejo diferenciado por severidad:** ZAP consume el esquema OpenAPI inyectando el token Bearer obtenido en `/api/v1/auth/login`, bloqueando el despliegue en `HIGH`/`CRITICAL` y abriendo Issues `security/medium` para triaje sin frenar mejoras de menor severidad.
* **ADR-05 — Gobernanza Break-Glass:** Toda activación de emergencia exige justificación explícita, revisión de 2 aprobadores en `CODEOWNERS`, emite un Issue `CRITICAL` y deja trazabilidad auditable.

---

## 5. Reporte de Uso de IA

1. **Herramientas y tareas específicas:** Uso de asistentes de IA para generar plantillas base de tests en `pytest`, estructurar la documentación del informe VAPT y agilizar boilerplate de configuración.
2. **Alucinación o error de seguridad detectado y corregido:** *(Documentar aquí el caso real: ej. al migrar V-10 a variables de entorno o al alinear V-08/V-10, la IA inicialmente propuso/mantuvo numeración desalineada y pruebas que seguían usando credenciales quemadas; se corrigió validando cada CWE contra la matriz oficial y exigiendo rotación dinámica en los tests).*
3. **Tareas que no delegaría a IA sin supervisión (máx. 150 palabras):** *(Se redactará con tus propias palabras al cierre, respetando el límite de 150 palabras).*

---

## 6. Desafíos y Próximos Pasos

*(Se completará integrando los aprendizajes de los 4 entregables al finalizar).*