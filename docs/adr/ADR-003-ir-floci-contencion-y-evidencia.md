# 003. Contención Forense, Preservación de Evidencia y Adaptación a Floci

- **Fecha:** 2026-11-27
- **Estado:** Aceptado
- **Decisores:** Ingeniero de Ciberseguridad (FleetSec S.A.S. / Simón Movilidad)

## Contexto y problema
Frente a un breach activo (`T+02:00`) con escalación en `svc-monitoring`, exfiltración de 45.7 GB / ~49 GB hacia un nodo Tor y actividad DNS anómala, es necesario contener el incidente y preservar evidencia sin perder trazabilidad. Además, toda la simulación local corre en Docker con **Floci** (sin cuenta AWS real ni herramientas instaladas en el host), donde algunas APIs de AWS difieren o no están implementadas.

## Opciones consideradas
- Opción 1: Terminar o borrar de inmediato la instancia EC2 y el usuario comprometido sin snapshot ni registro de evidencia en bucket inmutable.
- Opción 2: Ejecutar secuencia de contención (revocar claves, deshabilitar acceso/escalación IAM, denegar sesiones activas, aislar instancia a SG de cuarentena, intentar snapshot EBS y copiar evidencia a bucket S3), tolerando limitaciones de Floci (`InvalidInstanceID.NotFound` con IDs dinámicos y `UnsupportedOperation` en `CreateSnapshot`) para no abortar la simulación.
- Opción 3: Omitir por completo el paso de snapshot EBS en el playbook y la documentación por no estar soportado en Floci.

## Decisión
Elegimos **Opción 2** porque prioriza cortar la exfiltración y conservar evidencia antes de destruir recursos, y permite validar el flujo completo en Docker/Floci documentando con transparencia qué pasos dependen de una cuenta AWS real.

## Consecuencias
- **Positivas:** Demostración reproducible en entorno Docker local, claridad sobre el orden forense (contener/aislar/preservar antes de apagar o borrar) y trazabilidad del comportamiento real del emulador.
- **Negativas / Riesgos:** Floci no valida fidelidad 100% de producción AWS en todas las operaciones (como `CreateSnapshot`), por lo que el playbook requiere prueba adicional en un entorno staging de AWS real antes de su uso productivo.
