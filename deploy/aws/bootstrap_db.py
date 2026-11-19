"""Crée (ou resynchronise) le compte MariaDB de l'application sur RDS.

Lancé une seule fois par la tâche ECS « secureauth-ops », avec le compte maître de RDS. L'application
ne reçoit jamais ce compte maître : elle utilise secureauth_app, limité à la base secureauth, TLS obligatoire.
Idempotent : relancer le script remet simplement le mot de passe de Secrets Manager.
"""
import os

import pymysql

DB_NAME = os.environ.get("DB_NAME", "secureauth")
DB_USER = os.environ.get("DB_USER", "secureauth_app")
# Pas de DROP : l'application crée et complète ses tables (flask init-db) mais ne peut pas en supprimer
PRIVILEGES = "SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES"

connection = pymysql.connect(
    host=os.environ["DB_HOST"],
    user=os.environ["MASTER_USERNAME"],
    password=os.environ["MASTER_PASSWORD"],
    ssl={"ca": "/srv/rds-ca.pem"},
    autocommit=True,
)
with connection.cursor() as cursor:
    cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
    # RDS a pu créer la base lui-même (DBName) avec le jeu de caractères du serveur : on l'impose. Ne touche que
    # les tables créées ensuite, d'où l'ordre du guide (ce script AVANT flask init-db).
    cursor.execute(f"ALTER DATABASE `{DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
    cursor.execute(
        "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = %s",
        (DB_NAME,),
    )
    charset, collation = cursor.fetchone()
    # Avec des paramètres, PyMySQL formate la requête avec % : l'hôte « % » s'écrit donc « %% »
    cursor.execute(f"CREATE USER IF NOT EXISTS '{DB_USER}'@'%%' IDENTIFIED BY %s REQUIRE SSL", (os.environ["DB_PASSWORD"],))
    cursor.execute(f"ALTER USER '{DB_USER}'@'%%' IDENTIFIED BY %s REQUIRE SSL", (os.environ["DB_PASSWORD"],))
    cursor.execute(f"GRANT {PRIVILEGES} ON `{DB_NAME}`.* TO '{DB_USER}'@'%'")
connection.close()
print(f"OK : compte {DB_USER} prêt sur la base {DB_NAME} ({charset} / {collation}, TLS obligatoire).")
