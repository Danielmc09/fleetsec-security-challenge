# 001. Segmentación de Red en 3 Capas, KMS por Servicio y Almacenamiento WORM

- **Fecha:** 2026-11-27
- **Estado:** Aceptado
- **Decisores:** Ingeniero de Ciberseguridad (FleetSec S.A.S. / Simón Movilidad)

## Contexto y problema
FleetSec opera telemetría de +60.000 vehículos y procesa datos personales de conductores bajo Ley 1581 e ISO 27001:2022 en proceso, tras un incidente con exfiltración de datos e intento de eliminar registros de auditoría. Se necesita aislar cargas críticas, cifrar datos en reposo/tránsito y garantizar trazabilidad inmutable para auditoría y eventual reporte a la SIC en 15 días hábiles.

## Opciones consideradas
- Opción 1: Red plana o en 2 capas con una sola llave KMS compartida y logs en bucket S3 estándar sin Object Lock.
- Opción 2: VPC en 3 capas (`public`, `app`, `data`) con NACLs restrictivos en `data`, RDS privado/Multi-AZ, CMKs KMS separadas por servicio (`rds`, `s3`, `ecs`) con rotación anual y logs con Object Lock en modo `COMPLIANCE`.
- Opción 3: Migración completa a arquitectura serverless pura sin VPC ni bases de datos relacionales dedicadas.

## Decisión
Elegimos **Opción 2** porque separa el plano de exposición pública, la lógica de aplicación y los datos sensibles, limita el radio de explosión ante compromiso de credenciales o nodos y protege los logs de auditoría contra alteración o borrado.

## Consecuencias
- **Positivas:** Mayor contención de movimiento lateral, segregación criptográfica por servicio y evidencia forense/cumplimiento protegida contra manipulación.
- **Negativas / Riesgos:** Mayor complejidad de configuración y depuración de red/permisos, mayor costo de infraestructura y retención estricta que obliga a planificar ciclos de vida antes de escribir datos en modo `COMPLIANCE`.
