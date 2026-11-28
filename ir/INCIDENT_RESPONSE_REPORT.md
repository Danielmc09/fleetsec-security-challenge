# Respuesta a Incidentes y Artefactos Forenses — FleetSec S.A.S.

## 1. Playbook de Contención (Comandos AWS CLI y Rollback)
Script ejecutable en `ir/playbook_contencion_floci.sh` validado contra Floci (`http://localhost:4566`):

1. **Revocar credenciales IAM (`svc-monitoring`):** Desactiva todas las `AccessKeyId` activas.
   * *Rollback:* `aws iam update-access-key --user-name svc-monitoring --access-key-id <KEY_ID> --status Active`
2. **Desactivar usuario / escalación IAM:** Elimina el `LoginProfile` interactivo y desadjunta `AdministratorAccess`.
   * *Rollback:* `aws iam create-login-profile --user-name svc-monitoring --password '<PASS>' --password-reset-required` y `aws iam attach-user-policy --user-name svc-monitoring --policy-arn arn:aws:iam::aws:policy/AdministratorAccess`
3. **Revocar sesiones activas:** Adjunta política `Deny` explícita (`EmergencyRevokeActiveSessions`) para invalidar sesiones temporales en curso.
   * *Rollback:* `aws iam delete-user-policy --user-name svc-monitoring --policy-name EmergencyRevokeActiveSessions`
4. **Aislar instancia EC2 (`i-0abc1234def56789`):** Reemplaza Security Groups por SG de cuarentena sin acceso a internet ni red interna productiva.
   * *Rollback:* `aws ec2 modify-instance-attribute --instance-id i-0abc1234def56789 --groups <SG_ORIGINAL_ID>`
5. **Preservar evidencia:** Crea snapshot EBS del volumen de `i-0abc1234def56789` y copia registros/cadena de custodia al bucket WORM.
   * *Rollback:* `aws ec2 delete-snapshot --snapshot-id <SNAP_ID>` (únicamente tras autorización legal/forense).

## 2. Mapeo MITRE ATT&CK v14

| ID | Técnica (MITRE ATT&CK v14) | Manifestación en el Incidente | Control de Mitigación |
|---|---|---|---|
| **T1078.004** | *Valid Accounts: Cloud Accounts* | Login en consola desde IP Tor `185.220.101.22` (`T+00:00`) y uso de `svc-monitoring` | MFA obligatorio, bloqueo geográfico/Tor y SCP/condiciones de origen |
| **T1098** | *Account Manipulation* | `iam:CreateLoginProfile` (`T+00:15`) y `iam:AttachUserPolicy` (`AdministratorAccess`, `T+00:22`) | Mínimo privilegio, alarma CIS 3.4 y regla Sigma de escalación IAM |
| **T1530** | *Data from Cloud Storage* | 387 llamadas `s3:GetObject` (45.7 GB) sobre `fleetpay-prod-drivers` (`T+00:35`) | S3 Block Public Access, SSE-KMS y regla Sigma de descarga masiva |
| **T1041** | *Exfiltration Over C2 Channel* | ~49 GB salientes desde `10.0.2.45` hacia `185.220.101.22:443` (`T+01:10`) | Egress restringido, bloqueo de IP en perímetro/GuardDuty y SG cuarentena |
| **T1048** | *Exfiltration Over Alternative Protocol* | Alerta `Trojan:EC2/DNSDataExfiltration` desde `i-0abc1234def56789` (`T+01:50`) | Inspección/filtrado DNS (Route 53 Resolver DNS Firewall) y aislamiento a SG cuarentena |
| **T1525** | *Implant Internal Image* | `ecs:RegisterTaskDefinition` con `docker.io/attacker/exfil:latest` (`T+01:40`) | Registry privado/permitido, firma/digest de imagen y control IAM en ECS |
| **T1562.008** | *Impair Defenses: Disable or Modify Cloud Logs* | Intento de `cloudtrail:DeleteTrail` (`T+01:45`), bloqueado por SCP | SCP de protección de logs, bucket S3 Object Lock `COMPLIANCE` y regla Sigma CRITICAL |

## 3. Root Cause Analysis (RCA)
* **Vector inicial (hipótesis de trabajo, no confirmada por fuente documental):** Compromiso de credenciales o sesión de consola/API asociada al entorno de monitoreo (`svc-monitoring`) desde una IP de salida Tor (`185.220.101.22`, AS213151) a `T+00:00`. Se planteó como consistente con "la alerta de threat intelligence reportada 48h antes del incidente" mencionada en el enunciado del challenge, pero ese documento no está disponible en este repositorio ni en `ir/IOC_ANALYSIS.md` para citarla con fuente verificable — se deja marcada como hipótesis hasta confirmar esa fuente.
* **Attack path completo:**
  1. `T+00:00`: Acceso inicial vía consola desde nodo Tor `185.220.101.22`.
  2. `T+00:15–T+00:22`: Persistencia y escalación de privilegios sobre `svc-monitoring` (`CreateLoginProfile` + `AdministratorAccess`).
  3. `T+00:35–T+00:58`: Reconocimiento/lectura masiva de `fleetpay-prod-drivers` (45.7 GB en 387 `GetObject`) y 12 operaciones `kms:Decrypt` sobre `prod-data-key`.
  4. `T+01:10–T+01:50`: Exfiltración masiva (~49 GB por TCP/443 desde `10.0.2.45`), despliegue de tarea ECS con imagen externa (`attacker/exfil:latest`), intento fallido de `DeleteTrail` (`T+01:45`) y exfiltración secundaria vía DNS desde `i-0abc1234def56789`.
* **Por qué fallaron los controles existentes:** No existía madurez previa de seguridad (primer Ingeniero de Ciberseguridad): la cuenta `svc-monitoring` carecía de restricción de acceso de consola y mínimo privilegio, no había alerta temprana ni bloqueo automático sobre nodos Tor/exfiltración saliente de alto volumen, y el monitoreo no estaba centralizado antes de este hardening.

## 4. Resumen Ejecutivo para el CEO
* **Qué ocurrió:** Se detectó un incidente de seguridad activo durante dos horas en nuestra infraestructura AWS donde un atacante accedió usando una cuenta de servicio (`svc-monitoring`) desde una red de anonimización (Tor) y extrajo información del repositorio de conductores (`fleetpay-prod-drivers`), intentando además borrar registros de auditoría.
* **Datos expuestos:** Se descargaron **45.7 GB** de datos de `fleetpay-prod-drivers` y se registraron **~49 GB** de salida de red (incluyendo descifrado con `prod-data-key`), lo que compromete potencialmente datos personales (PII) de conductores.
* **Impacto legal (Ley 1581):** Al involucrar potencialmente datos personales bajo la Ley 1581 de 2012, debemos evaluar el alcance exacto de los titulares afectados y realizar la **notificación formal ante la Superintendencia de Industria y Comercio (SIC) dentro del plazo de 15 días hábiles**, además de atender los deberes de información a los titulares si aplica.
* **3 acciones inmediatas:**
  1. Revocar de inmediato las credenciales, sesión y privilegios de administrador de `svc-monitoring` y rotar claves/secretos afectados.
  2. Aislar la instancia `i-0abc1234def56789` y bloquear la IP `185.220.101.22` en perímetro/DNS/GuardDuty mientras se preserva toda la evidencia forense.
  3. Activar el comité de crisis (Legal, Cumplimiento, Infraestructura y Gerencia) para cuantificar la PII expuesta y preparar la notificación a la SIC dentro de los 15 días hábiles.

## 5. Plan de Remediación Post-Incidente (P1 / P2 / P3)

| Prioridad | Acción de Remediación | Esfuerzo Estimado | Área Responsable |
|---|---|---|---|
| **P1 (0–24 h)** | Rotar todas las credenciales/claves expuestas, auditar roles IAM sin `AdministratorAccess` y bloquear `185.220.101.22` + exfiltración DNS anómala | Alto (1–2 días) | Ciberseguridad / Cloud & IAM |
| **P2 (1–2 sem)** | Desplegar baseline Terraform (`modules/security-baseline`: VPC 3 capas, KMS por servicio, S3 WORM, GuardDuty/CloudTrail/Config y WAF v2) | Medio (1 semana) | DevSecOps / Infraestructura |
| **P3 (2–4 sem)** | Integrar reglas Sigma en SIEM/alertas, automatizar escaneos CI/CD (`devsecops.yml`) y realizar simulacro de respuesta a incidentes | Medio (2–3 semanas) | Ciberseguridad / Ingeniería |
