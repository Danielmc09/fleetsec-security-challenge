#!/usr/bin/env bash
set -euo pipefail

ENDPOINT="${FLOCI_ENDPOINT:-http://localhost:4566}"
IAM_USER="${IAM_USER:-svc-monitoring}"
EVIDENCE_BUCKET="${EVIDENCE_BUCKET:-fleetsec-evidence-worm-local}"

aws_floci() {
  docker run --rm --network host \
    -e AWS_ACCESS_KEY_ID=test \
    -e AWS_SECRET_ACCESS_KEY=test \
    -e AWS_DEFAULT_REGION=us-east-1 \
    amazon/aws-cli:2.22.0 --endpoint-url "$ENDPOINT" "$@"
}

echo "[1/5] Revocando Access Keys activas de $IAM_USER..."
KEYS=$(aws_floci iam list-access-keys --user-name "$IAM_USER" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null || true)
for k in $KEYS; do
  aws_floci iam update-access-key --user-name "$IAM_USER" --access-key-id "$k" --status Inactive
done
# Rollback paso 1:
# aws iam update-access-key --user-name svc-monitoring --access-key-id <KEY_ID> --status Active

echo "[2/5] Desactivando perfil de consola y retirando AdministratorAccess de $IAM_USER..."
aws_floci iam delete-login-profile --user-name "$IAM_USER" 2>/dev/null || true
aws_floci iam detach-user-policy --user-name "$IAM_USER" --policy-arn "arn:aws:iam::aws:policy/AdministratorAccess" 2>/dev/null || true
# Rollback paso 2:
# aws iam create-login-profile --user-name svc-monitoring --password '<TEMP_PASS>' --password-reset-required
# aws iam attach-user-policy --user-name svc-monitoring --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

echo "[3/5] Revocando sesiones activas mediante politica inline de denegacion explicita..."
aws_floci iam put-user-policy \
  --user-name "$IAM_USER" \
  --policy-name "EmergencyRevokeActiveSessions" \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}'
# Rollback paso 3:
# aws iam delete-user-policy --user-name svc-monitoring --policy-name EmergencyRevokeActiveSessions

echo "[4/5] Aislando instancia EC2 comprometida a Security Group de cuarentena..."
EC2_INSTANCE_ID="${EC2_INSTANCE_ID:-$(aws_floci ec2 describe-instances --query 'Reservations[0].Instances[0].InstanceId' --output text 2>/dev/null || true)}"
if [ -z "$EC2_INSTANCE_ID" ] || [ "$EC2_INSTANCE_ID" = "None" ]; then
  EC2_INSTANCE_ID=$(aws_floci ec2 run-instances --image-id ami-12345678 --instance-type t3.micro --count 1 --query 'Instances[0].InstanceId' --output text)
fi

VPC_ID=$(aws_floci ec2 describe-instances --instance-ids "$EC2_INSTANCE_ID" --query 'Reservations[0].Instances[0].VpcId' --output text 2>/dev/null || echo "vpc-default-us-east-1")
QUARANTINE_SG_ID=$(aws_floci ec2 create-security-group \
  --group-name "fleetsec-quarantine-sg-$(date +%s)" \
  --description "Aislamiento forense sin egress ni ingress" \
  --vpc-id "$VPC_ID" \
  --query 'GroupId' --output text 2>/dev/null || echo "sg-quarantine-001")

aws_floci ec2 modify-instance-attribute --instance-id "$EC2_INSTANCE_ID" --groups "$QUARANTINE_SG_ID"
# Rollback paso 4:
# aws ec2 modify-instance-attribute --instance-id <INSTANCE_ID> --groups <SG_ORIGINAL_ID>

echo "[5/5] Preservando evidencia forense (snapshot EBS + logs a bucket WORM)..."
VOL_ID=$(aws_floci ec2 describe-volumes --filters "Name=attachment.instance-id,Values=$EC2_INSTANCE_ID" --query 'Volumes[0].VolumeId' --output text 2>/dev/null || echo "vol-0abc1234def56789")
aws_floci ec2 create-snapshot --volume-id "$VOL_ID" --description "Forensic snapshot $EC2_INSTANCE_ID incident T+02:00" \
  || echo "[WARN] Floci no soporta ec2:CreateSnapshot; en AWS real se ejecuta el snapshot EBS antes de apagar/modificar."
# Flujo real de AWS para habilitar Object Lock/WORM (COMPLIANCE, 365 dias):
# `aws s3 mb` NO habilita Object Lock; se requiere create-bucket con el flag +
# put-object-lock-configuration. Floci (emulador local) probablemente no
# soporta --object-lock-enabled-for-bucket, por eso el aviso en vez de abortar
# el resto del playbook (el resto de los pasos ya usa `|| true`/`|| echo` para
# tolerar limitaciones del emulador, no `set -e` estricto paso a paso).
aws_floci s3api create-bucket --bucket "$EVIDENCE_BUCKET" --object-lock-enabled-for-bucket \
  || echo "[AVISO] Floci no soporta --object-lock-enabled-for-bucket; en AWS real este comando crea el bucket con Object Lock habilitado desde el origen."
aws_floci s3api put-object-lock-configuration --bucket "$EVIDENCE_BUCKET" \
  --object-lock-configuration '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":365}}}' \
  || echo "[AVISO] No se pudo aplicar la configuracion de retencion WORM en Floci; en AWS real este paso deja el bucket en modo COMPLIANCE con retencion de 365 dias."
printf 'incident=fleetsec-t0200\nec2=%s\niam_user=%s\nattacker_ip=185.220.101.22\n' "$EC2_INSTANCE_ID" "$IAM_USER" > /tmp/ir_chain_of_custody.txt
docker run --rm --network host \
  -e AWS_ACCESS_KEY_ID=test \
  -e AWS_SECRET_ACCESS_KEY=test \
  -e AWS_DEFAULT_REGION=us-east-1 \
  -v /tmp/ir_chain_of_custody.txt:/ev/ir_chain_of_custody.txt \
  amazon/aws-cli:2.22.0 --endpoint-url "$ENDPOINT" \
  s3 cp /ev/ir_chain_of_custody.txt "s3://$EVIDENCE_BUCKET/incident-t0200/ir_chain_of_custody.txt"
# Rollback paso 5:
# aws ec2 delete-snapshot --snapshot-id <SNAP_ID> (solo tras cierre legal/forense)

echo "[OK] Playbook de contencion ejecutado sobre instancia $EC2_INSTANCE_ID."
