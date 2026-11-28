# Optimización y Operación del Pipeline DevSecOps (≤ 15 Minutos)



El workflow `.github/workflows/devsecops.yml` está diseñado para completarse en **~4 a 7 minutos** en ejecuciones habituales (bien por debajo del límite de 15 minutos):



1. **Paralelización de jobs independientes:** Los jobs `sast-and-sca`, `secrets-and-iac` y `container-and-tests` corren en paralelo; `dast-zap` se ejecuta solo tras validar la imagen y las pruebas unitarias/de seguridad (`needs: [container-and-tests]`).

2. **Caché de dependencias, escáneres y capas Docker:** Se aplica `cache: "pip"` en Python, caché de Trivy (`actions/setup-trivy`) y caché de capas Docker vía GitHub Actions (`cache-from`/`cache-to: type=gha,mode=max`).

3. **Historial y generación de SBOM integrada:** Se usa `fetch-depth: 0` para que Gitleaks revise el historial relevante y se genera el **SBOM en formato CycloneDX JSON** (`sbom-cyclonedx.json`) como artefacto del pipeline.

4. **Reglas de bloqueo y automatización de Issues:**

   * **DAST (OWASP ZAP):** Escanea sobre OpenAPI (`/openapi.json`) con token Bearer JWT; bloquea en `HIGH`/`CRITICAL` y crea automáticamente un Issue con etiqueta `security/medium` ante hallazgos `MEDIUM`.

   * **Break-Glass:** Exige 2 aprobadores vía `.github/CODEOWNERS` en rutas críticas, solicita justificación (`break_glass_reason`), genera un Issue automático `CRITICAL` y guarda evidencia JSON auditada.

## Break-Glass: environment y aprobadores requeridos

El job `break-glass-audit` declara `environment: break-glass-approval` en el YAML. Ese nombre por sí solo **no bloquea nada**: GitHub Actions no permite declarar "Required reviewers" desde el archivo del workflow, solo desde la UI del repositorio.

Configuración manual pendiente (una sola vez, fuera de este repo en texto):

1. Settings → Environments → New environment → nombre exacto `break-glass-approval`.
2. "Deployment protection rules" → "Required reviewers" → agregar mínimo 2 personas (o un team).
3. Guardar. A partir de ahí, cualquier `workflow_dispatch` con `break_glass=true` queda pausado en el job `break-glass-audit` hasta que 2 aprobadores lo autoricen desde la pestaña Actions.

Sin este paso manual, el break-glass sigue disparándose por cualquiera con permiso de `workflow_dispatch` sin aprobación real — el `environment:` en el YAML es necesario pero no suficiente.

## Registro de auditoría: commit al repo, no solo artifact

El job `break-glass-audit` ahora commitea `audit-logs/break-glass-<run_id>.json` directo a `main` (vía `git` dentro del step), además de subirlo como `actions/upload-artifact` (90 días). El artifact es evidencia rápida de corto plazo; el commit es el registro que sobrevive en el historial git y no se pierde a los 90 días.