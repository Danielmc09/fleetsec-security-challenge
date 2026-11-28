# 005. Ejecución 100% Docker-First y Elección de Floci frente a LocalStack y AWS Emulator

- **Fecha:** 2026-11-27
- **Estado:** Aceptado
- **Decisores:** Ingeniero de Ciberseguridad (FleetSec S.A.S. / Simón Movilidad)

## Contexto y problema
La solución debe ser completamente reproducible por cualquier evaluador mediante un único entorno aislado (`docker-compose.yml`), sin depender de una cuenta AWS productiva con costos o credenciales expuestas ni de herramientas instaladas manualmente en el sistema anfitrión. Se requiere emular servicios clave de AWS (IAM, S3, EC2, KMS, CloudTrail, Secrets Manager) de forma gratuita, estable y local dentro de Docker.

## Opciones consideradas
- Opción 1: Instalar herramientas localmente en el host y ejecutar pruebas directamente contra una cuenta AWS real.
- Opción 2: Usar **LocalStack** en Docker para emular la nube localmente. Descartada porque varios servicios relevantes para una arquitectura empresarial completa (como RDS, WAFv2, GuardDuty o Config avanzado) requieren suscripción comercial (LocalStack Pro) o quedan restringidos en la edición Community.
- Opción 3: Usar el **emulador oficial de AWS (AWS Emulator)**. Descartada porque el proyecto aún no ofrece la estabilidad ni cobertura de APIs necesaria para ejecutar de forma predecible toda la validación de Terraform y el playbook CLI sin fallos inesperados.
- Opción 4: Arquitectura **100% Docker-first con Floci**, levantando la API FastAPI, el emulador abierto **Floci** y contenedores efímeros con versión fijada (sin `:latest`) para Terraform, Checkov, Semgrep, Trivy, Gitleaks, ZAP y AWS CLI.

## Decisión
Elegimos **Opción 4** porque elimina costos de licenciamiento y de nube real, ofrece mayor estabilidad inmediata que el emulador oficial de AWS para nuestras pruebas de IAM/S3/EC2/Terraform y garantiza reproducibilidad total en cualquier máquina con Docker.

## Consecuencias
- **Positivas:** Cero costo de infraestructura o licencias, aislamiento total respecto al sistema anfitrión y capacidad de demostrar en vivo ataques, despliegues IaC y contención IR con un solo comando.
- **Negativas / Riesgos:** Floci no implementa el 100% de las operaciones de AWS productivo (por ejemplo `ec2:CreateSnapshot` o recursos avanzados de WAF/SecurityHub), por lo que el playbook requiere tolerar dichas diferencias en local y la validación final antes de producción debe realizarse en una cuenta staging real de AWS.
