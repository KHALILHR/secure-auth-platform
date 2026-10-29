#!/usr/bin/env bash
# Remplace IAM Access Analyzer (interdit dans le AWS Academy Learner Lab) par Prowler (Apache-2.0).
# Audit en LECTURE SEULE du compte : ressources publiques ou partagées hors du compte (S3, KMS, secrets,
# ECR, instantanés RDS), groupes de sécurité ouverts, chiffrement, journalisation, IAM.
# Rapport HTML + CSV dans deploy/aws/reports/ (ignoré par Git : il décrit votre compte).
#   AWS_REGION=us-east-1 bash deploy/aws/audit.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."

REGION="${AWS_REGION:?définissez AWS_REGION (ex. us-east-1)}"
PROWLER="prowlercloud/prowler:5.0.0"
mkdir -p deploy/aws/reports
OUT="$(cd deploy/aws/reports && (pwd -W 2>/dev/null || pwd))"

# Identifiants temporaires transmis par l'environnement du conteneur (jamais écrits dans un fichier)
eval "$(aws configure export-credentials --format env)"

# Code de sortie 3 = l'audit a trouvé des points en échec (normal) : on ne le traite pas comme une erreur
docker run --rm \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$OUT:/home/prowler/output" \
  "$PROWLER" aws --region "$REGION" \
  --service s3 iam kms secretsmanager ecr rds elasticache ec2 vpc elbv2 wafv2 ecs cloudtrail guardduty \
  --status FAIL --output-formats csv html --output-directory /home/prowler/output \
  || [ $? -eq 3 ]

echo "Rapport : deploy/aws/reports/ (ouvrez le fichier .html)"
