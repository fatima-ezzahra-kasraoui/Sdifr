"""
Contrôle d'accès à l'API (piste d'amélioration §1 - sécurité)
==================================================================
L'ancien dashboard ne proposait AUCUNE authentification propre au
serveur web local, au-delà de la connexion au firewall lui-même :
n'importe qui pouvant atteindre 127.0.0.1:8765 (ou l'hôte, si exposé
au-delà du loopback) pouvait tout voir et tout piloter (y compris
approuver/rejeter des changements du twin).

Ce module ajoute une couche d'authentification légère, à base de clé
d'application + cookie de session signé (HMAC), sans dépendance
externe supplémentaire :

  - Si la variable d'environnement SDIFR_API_KEY n'est PAS définie :
    l'authentification est désactivée (AUTH_REQUIRED = False) - usage
    assumé et documenté comme outil mono-utilisateur/local (127.0.0.1
    uniquement). C'est le comportement par défaut, identique à
    l'ancien dashboard, pour ne rien casser en usage lab isolé.

  - Si SDIFR_API_KEY est définie (recommandé dès que l'outil est
    accessible au-delà de 127.0.0.1, ex: déployé sur un serveur
    partagé) : toutes les routes protégées exigent une session valide,
    obtenue via POST /api/auth/login avec cette clé. La session est un
    cookie HttpOnly + SameSite=Strict, signé (HMAC-SHA256) et borné
    dans le temps - pas de base de données de sessions nécessaire.

Ce n'est pas un système d'authentification multi-utilisateurs avec
RBAC (mentionné comme piste d'évolution future dans le rapport) : une
seule clé partagée, adaptée à l'usage "outil interne d'une petite
équipe", pas à une exposition publique large échelle.
"""

import hashlib
import hmac
import os
import time

from fastapi import Request, Response, HTTPException

SESSION_COOKIE_NAME = "sdifr_session"
SESSION_TTL_SECONDS = int(os.environ.get("SDIFR_SESSION_TTL", str(12 * 3600)))  # 12h par défaut

API_KEY = os.environ.get("SDIFR_API_KEY", "").strip()
AUTH_REQUIRED = bool(API_KEY)

# Secret de signature des cookies de session : dérivé de la clé API si
# présente (stable entre redémarrages), sinon généré aléatoirement (les
# sessions ne survivent pas à un redémarrage si l'auth est désactivée -
# sans conséquence puisqu'elle n'est de toute façon pas exigée).
_SECRET = hashlib.sha256((API_KEY or os.urandom(32).hex()).encode()).digest()


def _sign(value: str) -> str:
    return hmac.new(_SECRET, value.encode(), hashlib.sha256).hexdigest()


def _make_token(expires_at: int) -> str:
    payload = str(expires_at)
    return f"{payload}.{_sign(payload)}"


def _verify_token(token: str) -> bool:
    try:
        payload, signature = token.rsplit(".", 1)
    except ValueError:
        return False
    if not hmac.compare_digest(_sign(payload), signature):
        return False
    try:
        expires_at = int(payload)
    except ValueError:
        return False
    return time.time() < expires_at


def create_session(provided_api_key: str, response: Response) -> dict:
    if not AUTH_REQUIRED:
        return {"ok": True, "auth_required": False}

    if not hmac.compare_digest(provided_api_key.strip(), API_KEY):
        raise HTTPException(401, "Clé d'accès invalide.")

    expires_at = int(time.time()) + SESSION_TTL_SECONDS
    token = _make_token(expires_at)
    response.set_cookie(
        key=SESSION_COOKIE_NAME, value=token, httponly=True, samesite="strict",
        secure=os.environ.get("SDIFR_COOKIE_SECURE", "false").lower() == "true",
        max_age=SESSION_TTL_SECONDS,
    )
    return {"ok": True, "auth_required": True, "expires_in": SESSION_TTL_SECONDS}


def destroy_session(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE_NAME)


def require_session(request: Request) -> None:
    """Dépendance FastAPI à ajouter sur toute route sensible. Ne bloque
    rien si AUTH_REQUIRED est False (mode outil local par défaut)."""
    if not AUTH_REQUIRED:
        return
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token or not _verify_token(token):
        raise HTTPException(401, "Session absente ou expirée. Authentifie-toi via /api/auth/login.")
