# ADR-006: Alcance de GuardDuty single-region y meta de SecurityHub

## Estado

Aceptado.

## Contexto

`infra/environments/prod/main.tf` declara un único `provider "aws"` apuntando a
`us-east-1` contra **Floci**, el emulador local de AWS usado para validar este
repositorio (no hay credenciales ni cuenta AWS real en el flujo). CIS AWS v1.4
recomienda GuardDuty habilitado en todas las regiones de la cuenta (control
**3.1 — Ensure that Amazon GuardDuty is enabled**, cuya verificación completa
asume cobertura multi-región).

Replicar ese control tal cual implicaría declarar un segundo `provider "aws"`
con `alias` y una región distinta (p. ej. `us-west-2`), e instanciar
`aws_guardduty_detector` en cada uno.

## Decisión

GuardDuty queda **single-region** (`us-east-1`) en este entorno. No se agrega
un segundo provider/alias multi-región.

Razón: Floci es un emulador simplificado de la API de AWS pensado para probar
un único endpoint/región por ejecución. Un `provider "aws"` adicional con otra
región apuntaría al mismo emulador pero rompería los supuestos con los que
Floci fue levantado para este desafío (no hay evidencia de que soporte más de
un alias de región simultáneo), y el objetivo de este repo es que
`terraform validate`/`plan` corran limpios contra Floci, no contra AWS real.
Esto es una **limitación del entorno de validación, no una decisión de
seguridad**: en una cuenta AWS real, GuardDuty debe habilitarse en todas las
regiones activas (control CIS AWS v1.4 **3.1**), idealmente vía
`aws_guardduty_detector` por región + GuardDuty organizacional, o Security Hub
centralizado multi-región.

El código deja un comentario en
`infra/modules/security-baseline/monitoring_compliance.tf` junto a
`aws_guardduty_detector.fleetsec_gd` señalando este límite y remitiendo a este
ADR.

## Meta de SecurityHub

Se fija como meta de cumplimiento un **score de Security Hub >= 80%** sobre
los estándares suscritos (`aws-foundational-security-best-practices/v/1.0.0` y
`cis-aws-foundations-benchmark/v/1.4.0`, ambos declarados en
`monitoring_compliance.tf`). Ese umbral corresponde al nivel de madurez
exigido por el control CIS AWS v1.4 **3.1 / 3.5** (habilitación y monitoreo
activo de GuardDuty y Security Hub) tomado como referencia de cumplimiento
continuo, no como un hallazgo puntual de un control aislado.

Bajo Floci no es posible calcular el score real de Security Hub (no emula el
motor de scoring), por lo que esta meta queda documentada como objetivo para
el despliegue en una cuenta AWS real, no como algo verificable en este
repositorio.

## Consecuencias

- `terraform validate`/`plan` siguen corriendo limpios contra Floci con un
  solo provider.
- La cobertura multi-región de GuardDuty queda como trabajo pendiente al
  migrar de Floci a una cuenta AWS real.
- El score de Security Hub no se verifica en CI; se documenta como meta de
  negocio/cumplimiento a validar manualmente en AWS real.
