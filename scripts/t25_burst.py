"""T25 : rafale de connexions contre /auth/login (équivalent Burp Intruder).

Envoie 16 tentatives de connexion consécutives avec un mauvais mot de passe et affiche le
code HTTP de chacune. Au-delà du seuil de limitation de débit, la réponse doit passer à 429.

Prérequis : la pile Docker en marche (`docker compose up -d`) et la CA locale
(`pki/ca.crt`, générée par `scripts/gen_certs.sh`).

Usage :
    pip install requests
    python scripts/t25_burst.py
"""
import re
import ssl

import requests
from requests.adapters import HTTPAdapter

BASE = "https://localhost"
LOGIN_URL = f"{BASE}/auth/login"
CAFILE = "pki/ca.crt"
ATTEMPTS = 16

# L'ordre des attributs HTML (id avant name, ou l'inverse) n'est pas garanti :
# on cherche le champ csrf_token quel que soit cet ordre, pas une sous-chaîne figée.
CSRF_RE = re.compile(r'<input[^>]*name="csrf_token"[^>]*value="([^"]+)"')


def extract_csrf(html: str) -> str:
    match = CSRF_RE.search(html)
    if not match:
        raise RuntimeError("jeton CSRF introuvable sur la page de connexion")
    return match.group(1)


class RelaxedStrictX509Adapter(HTTPAdapter):
    """Vérifie quand même la CA locale, sans exiger l'extension keyUsage sur son certificat.

    Python 3.13+ active VERIFY_X509_STRICT par défaut : il refuse une CA qui n'a pas
    cette extension, même si openssl verify l'accepte. scripts/gen_certs.sh l'ajoute aux
    nouvelles CA, mais une CA existante regénérée avant ce correctif ne l'a pas forcément.
    """

    def init_poolmanager(self, *args, **kwargs):
        ctx = ssl.create_default_context(cafile=CAFILE)
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        kwargs["ssl_context"] = ctx
        super().init_poolmanager(*args, **kwargs)


def main():
    session = requests.Session()
    session.mount("https://", RelaxedStrictX509Adapter())
    # Flask-WTF exige un en-tête Referer sur un POST en HTTPS (protection CSRF supplémentaire,
    # contre les requêtes cross-origin) ; requests n'en envoie pas de lui-même.
    session.headers["Referer"] = f"{BASE}/"

    for i in range(ATTEMPTS):
        page = session.get(LOGIN_URL)
        csrf = extract_csrf(page.text)
        resp = session.post(
            LOGIN_URL,
            data={"identifier": "alice", "password": f"wrong{i}", "csrf_token": csrf},
        )
        print(i, resp.status_code, resp.text.count("Identifiants invalides"), resp.text.count("verrouillé"))


if __name__ == "__main__":
    main()
