# 004. Pipeline DevSecOps en GitHub Actions y Mecanismo Break-Glass

- **Fecha:** 2026-11-27
- **Estado:** Aceptado
- **Decisores:** Ingeniero de Ciberseguridad (FleetSec S.A.S. / Simón Movilidad)

## Contexto y problema
FleetSec no cuenta con controles automatizados en el ciclo de desarrollo y requiere bloquear secretos, vulnerabilidades de código/dependencias, fallos de configuración IaC y hallazgos DAST autenticados en menos de 15 minutos, sin paralizar despliegues urgentes de producción ante incidentes operativos.

## Opciones consideradas
- Opción 1: Escaneos manuales antes de cada release sin bloqueos automáticos en Pull Requests.
- Opción 2: Pipeline en GitHub Actions (`devsecops.yml`) con etapas paralelas y caché (Gitleaks, Semgrep con 2 reglas custom, Trivy FS/Image + SBOM CycloneDX, Checkov y OWASP ZAP autenticado con JWT) bloqueando severidades CRITICAL/HIGH, complementado con un flujo Break-Glass gobernado por `CODEOWNERS` (2 aprobadores) y creación automática de Issue CRITICAL auditado.
- Opción 3: Bloqueo absoluto sin excepción de emergencia para ningún hallazgo o cambio urgente.

## Decisión
Elegimos **Opción 2** porque automatiza la prevención temprana (*shift-left*) dentro del límite de 15 minutos y ofrece una válvula de escape controlada y auditable para emergencias reales.

## Consecuencias
- **Positivas:** Detección continua antes de llegar a producción, trazabilidad SBOM en cada build y gobierno claro para excepciones urgentes sin perder auditoría.
- **Negativas / Riesgos:** Mayor tiempo de ejecución frente a un CI sin seguridad, necesidad de mantener actualizados los umbrales/reglas custom para evitar falsos positivos y disciplina en la revisión de aprobaciones Break-Glass.
