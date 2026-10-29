#!/usr/bin/env bash
# Lance une commande ponctuelle dans la tâche ECS « secureauth-ops » (même image que l'application,
# mêmes sous-réseaux privés), attend sa fin, affiche ses journaux et renvoie son code de sortie.
#   deploy/aws/ops.sh 'flask --app wsgi init-db'
# Les secrets (ADMIN_PASSWORD, MASTER_PASSWORD…) sont des variables d'environnement DANS la tâche :
# écrivez "$ADMIN_PASSWORD" entre apostrophes simples pour qu'il ne soit pas développé sur votre poste.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash : ne pas transformer /secureauth/ecs en chemin Windows

[ $# -eq 1 ] || { echo "Usage : $0 '<commande shell>'" >&2; exit 2; }
STACK="${STACK:-secureauth}"
PY="$(command -v python || command -v python3)"

output() {
  aws cloudformation describe-stacks --stack-name "$STACK" \
    --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text
}
CLUSTER="$(output ClusterName)"
TASKDEF="$(output OpsTaskDefinition)"
SUBNETS="$(output AppSubnets)"
SG="$(output AppSecurityGroup)"

OVERRIDES="$("$PY" -c 'import json, sys; print(json.dumps({"containerOverrides": [{"name": "app", "command": ["sh", "-c", sys.argv[1]]}]}))' "$1")"

TASK_ARN="$(aws ecs run-task --cluster "$CLUSTER" --task-definition "$TASKDEF" --launch-type FARGATE \
  --network-configuration "awsvpcConfiguration={subnets=[$SUBNETS],securityGroups=[$SG],assignPublicIp=DISABLED}" \
  --overrides "$OVERRIDES" --query 'tasks[0].taskArn' --output text)"
echo "Tâche lancée : $TASK_ARN (attente de la fin, 1 à 2 minutes)"
aws ecs wait tasks-stopped --cluster "$CLUSTER" --tasks "$TASK_ARN"

TASK_ID="${TASK_ARN##*/}"
echo "----- journaux -----"
aws logs get-log-events --log-group-name /secureauth/ecs --log-stream-name "ops/app/$TASK_ID" \
  --query 'events[].[message]' --output text || true
echo "--------------------"

EXIT_CODE="$(aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$TASK_ARN" --query 'tasks[0].containers[0].exitCode' --output text)"
if [ "$EXIT_CODE" != "0" ]; then
  echo "Échec (code $EXIT_CODE) : $(aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$TASK_ARN" --query 'tasks[0].stoppedReason' --output text)" >&2
  exit 1
fi
echo "OK (code 0)"
