# 002. Reglas WAF v2 en BLOCK vs. COUNT, Rate Limiting y Excepción de VPN

- **Fecha:** 2026-11-27
- **Estado:** Aceptado
- **Decisores:** Ingeniero de Ciberseguridad (FleetSec S.A.S. / Simón Movilidad)

## Contexto y problema
La plataforma expone endpoints web, autenticación y recepción de telemetría para +60.000 vehículos, mientras que el equipo y servicios operan desde distintas ubicaciones y redes corporativas. Bloquear de forma agresiva o restringir geografía sin excepciones puede detener la operación legítima o bloquear personal remoto; no bloquear ataques obvios expone la plataforma a explotación y abuso de credenciales.

## Opciones consideradas
- Opción 1: Activar todas las reglas gestionadas de WAF v2 y el geo-bloqueo en `BLOCK` estricto desde el día uno, sin excepciones de IP.
- Opción 2: WAF v2 en CloudFront y ALB con `SQLiRuleSet` y `KnownBadInputsRuleSet` en `BLOCK`, reglas `SizeRestrictions_BODY` y `NoUserAgent_HEADER` de `CommonRuleSet` en `COUNT` durante calibración, rate limit de 1.000 req / 5 min por IP en `/auth`, geo-restricción a `CO`, `PE` y `US`, y lista blanca de VPN corporativa en prioridad `0` (`ALLOW`).
- Opción 3: Dejar todo el WAF en `COUNT` indefinidamente sin geo-restricción ni rate limiting en autenticación.

## Decisión
Elegimos **Opción 2** porque bloquea de inmediato vectores de alto riesgo y fuerza bruta en login, mientras evita cortes en telemetría o VPN corporativa y recolecta métricas reales para promover reglas de `COUNT` a `BLOCK` con seguridad.

## Consecuencias
- **Positivas:** Equilibrio entre protección perimetral y continuidad operativa de flota y usuarios, con telemetría previa a endurecer reglas sensibles.
- **Negativas / Riesgos:** Las reglas en `COUNT` no bloquean por sí solas hasta calibrarse, y la lista blanca de VPN/IPs exige mantenimiento disciplinado para no quedar desactualizada.
