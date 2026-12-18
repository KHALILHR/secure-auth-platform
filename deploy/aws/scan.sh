#!/usr/bin/env bash
# Remplace Amazon Inspector (interdit dans le AWS Academy Learner Lab) par Trivy (Aqua Security, Apache-2.0).
#   1. images Docker : CVE des paquets du système et de Python, secrets oubliés dans les couches ;
#   2. configuration : Dockerfiles et template CloudFormation (mauvaises pratiques de sécurité).
# Code de sortie 1 s'il reste une vulnérabilité HIGH/CRITICAL corrigeable : à lancer AVANT docker push.
#   bash deploy/aws/scan.sh "$REGISTRY/secureauth-app:$TAG" "$REGISTRY/secureauth-nginx:$TAG"
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash : ne pas transformer /var/run/docker.sock en chemin Windows
cd "$(dirname "$0")/../.."

[ $# -ge 1 ] || { echo "Usage : $0 <image> [<image>…]" >&2; exit 2; }
TRIVY="public.ecr.aws/aquasecurity/trivy:0.67.2"   # ECR Public : plus fiable que Docker Hub ici
SRC="$(pwd -W 2>/dev/null || pwd)"   # chemin Windows (C:/…) pour Docker Desktop
# Le cache (base de vulnérabilités, ~130 Mo) est gardé dans un volume : seul le premier lancement la télécharge.
# Délai de 30 min : sur une connexion lente, le délai par défaut (5 min) coupe le téléchargement.
RUN=(docker run --rm -v trivy-cache:/root/.cache/ -v /var/run/docker.sock:/var/run/docker.sock "$TRIVY")
# Miroirs essayés dans l'ordre : ECR Public (AWS) d'abord, puis Google et GitHub si un téléchargement échoue
DB_REPOS="public.ecr.aws/aquasecurity/trivy-db:2,mirror.gcr.io/aquasec/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2"
OPTS=(--no-progress --timeout 30m --db-repository "$DB_REPOS")

echo "===== Base de vulnérabilités (mise à jour)"
"${RUN[@]}" image "${OPTS[@]}" --download-db-only

status=0
for image in "$@"; do
  echo "===== Image : $image"
  "${RUN[@]}" image "${OPTS[@]}" --skip-db-update --scanners vuln,secret --severity HIGH,CRITICAL \
    --ignore-unfixed --exit-code 1 "$image" || status=1
done

echo "===== Template CloudFormation : ASCII uniquement"
# L'API CloudFormation renvoie « ? » pour tout caractère non ASCII du template (description, commentaires) :
# les accents s'afficheraient « ?? » dans la console. Écrire le template sans accents.
if LC_ALL=C grep -n $'[\x80-\xff]' deploy/aws/secureauth.yaml; then
  echo "Caractères non ASCII dans deploy/aws/secureauth.yaml (lignes ci-dessus)." >&2
  status=1
fi

echo "===== Configuration : Dockerfiles et CloudFormation"
# « trivy config » n'accepte ni --no-progress ni --db-repository : seulement le délai
docker run --rm -v trivy-cache:/root/.cache/ -v "$SRC:/src:ro" "$TRIVY" config --timeout 30m \
  --severity HIGH,CRITICAL --ignorefile /src/deploy/aws/.trivyignore --exit-code 1 /src/deploy/aws || status=1
docker run --rm -v trivy-cache:/root/.cache/ -v "$SRC:/src:ro" "$TRIVY" config --timeout 30m \
  --severity HIGH,CRITICAL --exit-code 1 /src/app || status=1

if [ $status -ne 0 ]; then
  echo "ÉCHEC : corrigez les points HIGH/CRITICAL ci-dessus avant de pousser les images." >&2
  exit 1
fi
echo "OK : aucune vulnérabilité HIGH/CRITICAL corrigeable, configuration conforme."
