# Image Nginx pour Fargate : variante « unprivileged » (utilisateur 101, écoute sur 8080, fichiers temporaires dans /tmp)
# Branche mainline 1.31 (recommandée par NGINX, reçoit tous les correctifs), depuis ECR Public ; apk upgrade applique les correctifs Alpine publiés après la construction de l'image de base
# (Trivy relevait 58 CVE HIGH/CRITICAL avec 1.27-alpine, dont 1 CRITICAL dans nginx 1.28.2).
FROM public.ecr.aws/nginx/nginx-unprivileged:1.31-alpine
USER root
RUN apk upgrade --no-cache
USER 101
COPY nginx.conf /etc/nginx/conf.d/default.conf
