# Análisis de IOCs y Threat Intelligence — Incidente FleetSec (T+00:00 a T+02:00)

## 0. Línea de Tiempo Consolidada (10 eventos)

| T | Fuente | Evento |
|---|---|---|
| T+00:00 | GuardDuty | `UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B` — login desde IP Tor `185.220.101.22` (AS213151) |
| T+00:15 | CloudTrail | `iam:CreateLoginProfile` → `svc-monitoring` |
| T+00:22 | CloudTrail | `iam:AttachUserPolicy` → `AdministratorAccess` sobre `svc-monitoring` (escalación completada) |
| T+00:35 | CloudTrail | `s3:GetObject` × 387 / 8 min · `fleetpay-prod-drivers` · 45.7 GB descargados |
| T+00:58 | CloudTrail | `kms:Decrypt` × 12 sobre CMK `prod-data-key` |
| T+01:10 | VPC Flow Logs | `10.0.2.45:39201` → `185.220.101.22:443` · 38 min · ~49 GB salientes |
| T+01:40 | CloudTrail | `ecs:RegisterTaskDefinition` con imagen `docker.io/attacker/exfil:latest` en producción |
| T+01:45 | CloudTrail | `cloudtrail:DeleteTrail` — **bloqueado por SCP** (intento anti-forensics) |
| T+01:50 | GuardDuty | `Trojan:EC2/DNSDataExfiltration` — instancia `i-0abc1234def56789` |
| T+02:00 | — | Alerta recibida. El breach lleva 2 horas activo. |

## 1. Inventario de Indicadores de Compromiso (IOCs)

| Categoría | Indicador | Contexto en la Línea de Tiempo | Nivel de Confianza |
|---|---|---|---|
| **IP Externa (C2 / Exfil)** | `185.220.101.22` | Login inicial en consola (`T+00:00`) y destino de exfiltración TCP/443 (`T+01:10`) | Crítico |
| **IP Interna Comprometida** | `10.0.2.45` | Origen interno de la exfiltración de ~49 GB (puerto efímero `39201` → `443`) | Crítico |
| **Usuario IAM** | `svc-monitoring` | Cuenta de servicio a la que se le crea perfil de consola (`T+00:15`) y se le adjunta `AdministratorAccess` (`T+00:22`) | Crítico |
| **Instancia EC2** | `i-0abc1234def56789` | Origen de alerta `Trojan:EC2/DNSDataExfiltration` (`T+01:50`) | Crítico |
| **Imagen Docker Maliciosa** | `docker.io/attacker/exfil:latest` | Registrada en nueva Task Definition de ECS en producción (`T+01:40`, uso de tag `:latest`) | Crítico |
| **Recursos Sensibles Afectados** | `fleetpay-prod-drivers` / `prod-data-key` | 387 descargas `s3:GetObject` (45.7 GB) y 12 llamadas `kms:Decrypt` | Crítico |

## 2. Patrones de Comportamiento (TTPs Observados)
* **Volumen anómalo:** 45.7 GB descargados desde S3 y ~49 GB salientes por VPC Flow Logs (incluye overhead TLS/TCP y posible staging adicional).
* **Velocidad:** 387 llamadas `s3:GetObject` en 8 minutos (~48.4 objetos/minuto) y transferencia sostenida durante 38 minutos continuos.
* **Horario y anomalía de cuenta:** Actividad automatizada y escalación de privilegios sobre una cuenta de servicio (`svc-monitoring`) que no debería tener acceso interactivo por consola (`CreateLoginProfile`).
* **Evasión / Anti-forensics:** Intento de `cloudtrail:DeleteTrail` a `T+01:45` (bloqueado por SCP) y canal alterno de exfiltración vía DNS (`Trojan:EC2/DNSDataExfiltration`).

## 3. Enriquecimiento de IP Externa (`185.220.101.22`)

### 3.1 Consulta pública verificable
* **Geolocalización:** Alemania (DE) — fuera de la región operativa de FleetSec (`CO`, `PE`, `US`).
* **ASN:** `AS213151` — dato de registro público de ASN (WHOIS/RDAP), asociado a infraestructura de nodos de salida de la red Tor.

### 3.2 Verificación pendiente en API con clave (no disponible en este entorno de prueba)
Los siguientes puntos son hipótesis de trabajo consistentes con el patrón de ataque observado (acceso vía Tor + escalación IAM), no consultas reales ejecutadas contra las APIs — este entorno de prueba no cuenta con API keys de AbuseIPDB/VirusTotal/Shodan/MISP/OTX. Antes de citarlos en un reporte formal deben confirmarse con URL, score y fecha de consulta de cada fuente:
  * **AbuseIPDB:** se esperaría alta puntuación de abuso (categorías: *Tor Exit Node*, *Brute-Force*, *Web App Attack*) dado que la IP pertenece a un nodo de salida Tor conocido.
  * **VirusTotal:** se esperaría clasificación maliciosa/sospechosa por varios motores, por actividad de anonimización Tor y escaneo.
  * **Shodan:** se esperaría exposición de puertos típicos de relay/exit node de Tor sin servicios corporativos legítimos.
  * **Feeds MISP / AlienVault OTX:** se esperaría presencia en pulsos públicos de *Tor Exit Nodes* y listas de IPs asociadas a accesos no autorizados en la nube.

> **Nota de nomenclatura:** el bucket `fleetsec-audit-logs-worm-123456789012` de esta sección es el de ingesta de logs/threat-intel para GuardDuty (convención de IaC con sufijo de account-id). Es distinto del bucket de evidencia forense usado por el playbook de contención (`EVIDENCE_BUCKET`, por defecto `fleetsec-evidence-worm-local` en `ir/playbook_contencion_floci.sh`) — ambos deben tener Object Lock/WORM en modo `COMPLIANCE`, pero cumplen propósitos distintos y no deben confundirse.

## 4. Carga del Threat Intel Set en AWS GuardDuty
Archivo generado en `ir/threat_intel_set.txt` (formato TXT plano, una IP por línea, sin comentarios ni líneas en blanco).

### Proceso de carga vía AWS CLI
1. Subir el archivo a un bucket S3 restringido:
```bash
aws s3 cp ir/threat_intel_set.txt s3://fleetsec-audit-logs-worm-123456789012/threat-intel/threat_intel_set.txt
```
2. Registrar y activar el Threat Intel Set en GuardDuty:
```bash
DETECTOR_ID=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)

aws guardduty create-threat-intel-set \
  --detector-id "$DETECTOR_ID" \
  --name "fleetsec-incident-iocs" \
  --format TXT \
  --location "s3://fleetsec-audit-logs-worm-123456789012/threat-intel/threat_intel_set.txt" \
  --activate
```

### Alternativa declarativa en Terraform
```hcl
resource "aws_guardduty_threatintelset" "incident_iocs" {
  activate    = true
  detector_id = aws_guardduty_detector.fleetsec_gd.id
  format      = "TXT"
  location    = "https://s3.amazonaws.com/${aws_s3_bucket.audit_logs_worm.bucket}/threat-intel/threat_intel_set.txt"
  name        = "fleetsec-incident-iocs"
}
```