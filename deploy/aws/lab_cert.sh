#!/usr/bin/env bash
# Certificat HTTPS de l'ALB quand on n'a pas de nom de domaine (AWS Academy Learner Lab : achat de domaine
# interdit, donc pas de certificat public ACM). La mini-PKI du projet (scripts/gen_certs.sh) signe un
# certificat pour *.<région>.elb.amazonaws.com, qui correspond au nom DNS de l'ALB, puis on l'importe dans ACM.
# Le navigateur fait confiance au site une fois pki/ca.crt importé, exactement comme pour la pile locale.
#   AWS_REGION=us-east-1 bash deploy/aws/lab_cert.sh      -> affiche l'ARN du certificat importé
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash : empêche la conversion de "/CN=..." en chemin Windows
cd "$(dirname "$0")/../.."

REGION="${AWS_REGION:?définissez AWS_REGION (ex. us-east-1)}"
NAME="*.${REGION}.elb.amazonaws.com"
PKI_DIR=pki
[ -f "$PKI_DIR/ca.key" ] || { echo "CA absente : lancez d'abord bash scripts/gen_certs.sh" >&2; exit 1; }

# Clé RSA 2048 : type accepté par ACM pour un certificat importé et par tous les navigateurs
openssl genrsa -out "$PKI_DIR/aws-alb.key" 2048
openssl req -new -key "$PKI_DIR/aws-alb.key" -subj "/CN=${NAME}" -out "$PKI_DIR/aws-alb.csr"
cat > "$PKI_DIR/aws-alb.ext" <<EOF
basicConstraints = CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${NAME}
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid, issuer
EOF
openssl x509 -req -in "$PKI_DIR/aws-alb.csr" \
  -CA "$PKI_DIR/ca.crt" -CAkey "$PKI_DIR/ca.key" -CAcreateserial \
  -out "$PKI_DIR/aws-alb.crt" -days 365 -sha256 -extfile "$PKI_DIR/aws-alb.ext"
chmod 600 "$PKI_DIR/aws-alb.key"

aws acm import-certificate --region "$REGION" \
  --certificate "fileb://$PKI_DIR/aws-alb.crt" \
  --private-key "fileb://$PKI_DIR/aws-alb.key" \
  --certificate-chain "fileb://$PKI_DIR/ca.crt" \
  --tags Key=Name,Value=secureauth-lab \
  --query CertificateArn --output text
