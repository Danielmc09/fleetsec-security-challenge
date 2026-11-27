# Optimización y Operación del Pipeline DevSecOps (≤ 15 Minutos)



El workflow `.github/workflows/devsecops.yml` está diseñado para completarse en **~4 a 7 minutos** en ejecuciones habituales (bien por debajo del límite de 15 minutos):



1. **Paralelización de jobs independientes:** Los jobs `sast-and-sca`, `secrets-and-iac` y `container-and-tests` corren en paralelo; `dast-zap` se ejecuta solo tras validar la imagen y las pruebas unitarias/de seguridad (`needs: [container-and-tests]`).

2. **Caché de dependencias, escáneres y capas Docker:** Se aplica `cache: "pip"` en Python, caché de Trivy (`actions/setup-trivy`) y caché de capas Docker vía GitHub Actions (`cache-from`/`cache-to: type=gha,mode=max`).

3. **Historial y generación de SBOM integrada:** Se usa `fetch-depth: 0` para que Gitleaks revise el historial relevante y se genera el **SBOM en formato CycloneDX JSON** (`sbom-cyclonedx.json`) como artefacto del pipeline.

4. **Reglas de bloqueo y automatización de Issues:**

   * **DAST (OWASP ZAP):** Escanea sobre OpenAPI (`/openapi.json`) con token Bearer JWT; bloquea en `HIGH`/`CRITICAL` y crea automáticamente un Issue con etiqueta `security/medium` ante hallazgos `MEDIUM`.

   * **Break-Glass:** Exige 2 aprobadores vía `.github/CODEOWNERS` en rutas críticas, solicita justificación (`break_glass_reason`), genera un Issue automático `CRITICAL` y guarda evidencia JSON auditada.