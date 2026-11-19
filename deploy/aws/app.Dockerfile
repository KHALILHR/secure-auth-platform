# Image de l'application pour AWS : l'image locale (app/Dockerfile) + ce qu'il faut pour RDS et ElastiCache.
#   docker build -t secureauth-app:base ./app
#   docker build -f deploy/aws/app.Dockerfile --build-arg BASE_IMAGE=secureauth-app:base -t <ecr>/secureauth-app:<tag> deploy/aws
ARG BASE_IMAGE=secureauth-app:base
FROM ${BASE_IMAGE}

USER root
# Correctifs Debian publiés après la construction de l'image python:3.12-slim (comme apk upgrade côté Nginx) :
# Trivy refuse sinon de pousser une image ayant une CVE HIGH/CRITICAL corrigeable (ex. zlib1g, CVE-2026-85091).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
# Autorité de certification RDS : PyMySQL vérifie le certificat du serveur (connexion TLS obligatoire)
ADD https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem /srv/rds-ca.pem
COPY entrypoint.sh /usr/local/bin/aws-entrypoint
COPY bootstrap_db.py /srv/bootstrap_db.py
# ADD d'une URL crée un fichier 600 appartenant à root : on le rend lisible par appuser
RUN chmod 644 /srv/rds-ca.pem /srv/bootstrap_db.py && chmod 755 /usr/local/bin/aws-entrypoint
# Fargate monte le volume /tmp de la tâche (racine en lecture seule) avec root:root 0755 par défaut, donc
# inaccessible à appuser (Gunicorn ne démarre pas, les dépôts de fichiers échouent). Déclaré en VOLUME, il
# reprend le contenu et le propriétaire du /tmp de l'image ; containerPath doit être exactement /tmp.
RUN chown appuser:appuser /tmp && chmod 1777 /tmp
VOLUME ["/tmp"]
USER appuser

ENTRYPOINT ["aws-entrypoint"]
# Gunicorn n'écoute que sur la boucle locale : seul Nginx (même tâche Fargate) peut l'atteindre
CMD ["gunicorn", "--bind", "127.0.0.1:8000", "--workers", "3", "--worker-tmp-dir", "/tmp", "--access-logfile", "-", "wsgi:app"]
