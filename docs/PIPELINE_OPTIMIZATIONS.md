# Optimización y Operación del Pipeline DevSecOps (≤ 15 Minutos)

El workflow `.github/workflows/devsecops.yml` está diseñado para ejecutarse en **~4 a 7 minutos** en condiciones normales (muy por debajo del límite de 15 minutos):

1. **Paralelización de jobs independientes:** Los jobs `sast-and-sca`, `secrets-and-iac` y `container-and-tests` corren en paralelo en runners independientes, reduciendo el tiempo total al job más lento en lugar de sumar sus duraciones.
2. **Caché de dependencias y capas Docker:** Se utiliza `cache: "pip"` en `actions/setup-python`, caché de Trivy (`actions/setup-trivy`) y `type=gha` (`cache-to: type=gha,mode=max`) en Docker para evitar reconstruir capas sin cambios.
3. **Historial y escaneo incremental:** `fetch-depth: 0` permite que Gitleaks analice el historial relevante sin duplicar descargas innecesarias, mientras que el SBOM CycloneDX JSON se genera en el mismo job de SCA para reutilizar el árbol de paquetes ya resuelto.
4. **Control de Break-Glass:** Requiere 2 aprobadores vía `.github/CODEOWNERS` en rutas críticas, exige justificación explícita, genera un **Issue automático `CRITICAL`** y guarda un artefacto JSON de auditoría por 90 días.
