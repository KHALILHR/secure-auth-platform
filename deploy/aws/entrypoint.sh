#!/bin/sh
# Construit DATABASE_URL et REDIS_URL (attendues par secureauth/config.py) à partir des valeurs injectées
# par ECS : adresses issues de la pile CloudFormation, mots de passe issus de Secrets Manager.
set -eu

: "${DB_HOST:?DB_HOST manquante}"
: "${DB_PASSWORD:?DB_PASSWORD manquante}"
: "${REDIS_HOST:?REDIS_HOST manquante}"
: "${REDIS_AUTH_TOKEN:?REDIS_AUTH_TOKEN manquante}"
DB_NAME="${DB_NAME:-secureauth}"
DB_USER="${DB_USER:-secureauth_app}"

# Mots de passe en hexadécimal (voir le guide) : aucun caractère à échapper dans les URL.
# ssl_ca : TLS vers RDS avec vérification du certificat ; rediss:// : TLS vers ElastiCache.
export DATABASE_URL="mysql+pymysql://${DB_USER}:${DB_PASSWORD}@${DB_HOST}:3306/${DB_NAME}?charset=utf8mb4&ssl_ca=/srv/rds-ca.pem"
export REDIS_URL="rediss://:${REDIS_AUTH_TOKEN}@${REDIS_HOST}:6379/0"
unset REDIS_AUTH_TOKEN

exec "$@"
