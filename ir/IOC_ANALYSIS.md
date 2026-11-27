# Análisis de IOCs y Threat Intelligence — Incidente FleetSec (T+00:00 a T+02:00)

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
* **Geolocalización:** Alemania (DE) — fuera de la región operativa de FleetSec (`CO`, `PE`, `US`).
* **ASN:** `AS213151` (infraestructura asociada a nodos de salida de la red Tor).
* **Reputación (Fuentes OSINT Free Tier):**
  * **AbuseIPDB:** Reportada consistentemente con alta puntuación de abuso (categorías: *Tor Exit Node*, *Brute-Force*, *Web App Attack*).
  * **VirusTotal:** Múltiples motores de seguridad la clasifican como maliciosa/sospechosa por actividad de anonimización Tor y escaneo.
  * **Shodan:** Expone puertos típicos de relay/exit node de Tor sin servicios corporativos legítimos.
  * **Feeds MISP / AlienVault OTX:** Presente en pulsos públicos de *Tor Exit Nodes* y listas de IPs asociadas a accesos no autorizados en la nube.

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