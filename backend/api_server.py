"""
API du dashboard SDIFR (FastAPI)
====================================
Remplace le serveur HTTP fait main de l'ancienne version
(dashboard_live.py, basé sur BaseHTTPRequestHandler - mono-thread et
fragile pour un usage prolongé, piste d'amélioration §4) par une vraie
API REST servie par FastAPI/Uvicorn.

Le frontend (React, dossier ../frontend) consomme cette API et gère
lui-même tout le rendu HTML : plus aucune concaténation de chaînes
HTML/JS côté serveur, donc plus de surface pour une faille XSS
(piste d'amélioration §1) - toutes les réponses sont du JSON, jamais
du HTML construit à partir de données utilisateur.

Composants réutilisés tels quels (aucune logique métier F1-F5 modifiée
par ce fichier, uniquement l'enrobage HTTP) :
    connecteur_api / demo_connector, moteur_comparaison, scoring_ml,
    gestionnaire_alertes, simulateur_twin, auto_remediation

Endpoints principaux :
    GET  /api/health              - ping, aucune authentification
    POST /api/auth/login          - authentification à l'API (clé applicative)
    POST /api/auth/logout
    GET  /api/session
    POST /api/connect             - connexion à un firewall (réel ou démo)
    POST /api/disconnect
    GET  /api/data                - snapshot complet (référence scorée, changements, alertes, twin)
    GET  /api/stream               - Server-Sent Events, pousse /api/data toutes les REFRESH_SECONDS
    POST /api/twin/add-rule
    POST /api/twin/decide
    POST /api/twin/reset
    GET  /api/metrics/model        - historique des métriques du modèle ML (models/metrics_history.json)

Lancement :
    uvicorn api_server:app --host 127.0.0.1 --port 8765
"""

import asyncio
import json
import os
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from logging_config import setup_logging
setup_logging()
import logging
logger = logging.getLogger(__name__)

from connecteur_api import PaloAltoConnector, build_state_snapshot, save_snapshot, AuthenticationRequiredError
from demo_connector import DemoPaloAltoConnector
from moteur_comparaison import compare_states, load_snapshot
from scoring_ml import score_rule
from gestionnaire_alertes import compute_severity_ml
from simulateur_twin import (
    create_twin_from_current, load_twin, simulate_add_rule,
    what_if_analysis, approve_change, reject_change, load_staged_changes, reset_twin,
)
from security import require_session, create_session, destroy_session, AUTH_REQUIRED

REFERENCE_FILE = "snapshots/reference.json"
CURRENT_FILE = "snapshots/etat_courant.json"
ALERT_SEVERITIES = ("ELEVEE", "CRITIQUE")
CHECK_INTERVAL_SECONDS = int(os.environ.get("SDIFR_CHECK_INTERVAL", "30"))
STREAM_INTERVAL_SECONDS = int(os.environ.get("SDIFR_STREAM_INTERVAL", "5"))

FRONTEND_ORIGINS = [
    o.strip() for o in os.environ.get("SDIFR_FRONTEND_ORIGINS", "http://localhost:5173").split(",")
    if o.strip()
]

@asynccontextmanager
async def _lifespan(app: FastAPI):
    thread = threading.Thread(target=acquisition_loop, daemon=True)
    thread.start()
    logger.info("SDIFR API démarrée. Acquisition F1 en arrière-plan toutes les %ds.", CHECK_INTERVAL_SECONDS)
    yield


app = FastAPI(title="SDIFR API", version="2.0.0", lifespan=_lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ----------------------------------------------------------------------
# État de connexion partagé (identique en substance à l'ancien dashboard)
# ----------------------------------------------------------------------
_state_lock = threading.Lock()
connection_state = {
    "connected": False, "host": None, "username": None,
    "error": None, "connector": None, "demo": False,
}


def connect_to_firewall(host: str, username: str, password: str, demo: bool = False):
    if demo:
        connector = DemoPaloAltoConnector(host=host or "demo-firewall.local")
        connector.authenticate(username or "demo", password or "demo")
    else:
        connector = PaloAltoConnector(host=host)
        connector.authenticate(username, password)  # lève ConnectionError si refusé

    with _state_lock:
        previous_host = connection_state["host"]
        connection_state.update({
            "connected": True, "host": connector.host, "username": username or "demo",
            "error": None, "connector": connector, "demo": demo,
        })

    if previous_host and previous_host != connector.host:
        Path(REFERENCE_FILE).unlink(missing_ok=True)
        Path(CURRENT_FILE).unlink(missing_ok=True)
        logger.info("Changement de firewall (%s -> %s) : ancienne référence supprimée.",
                    previous_host, connector.host)

    return connector


def disconnect_firewall():
    with _state_lock:
        connection_state.update({
            "connected": False, "host": None, "username": None,
            "error": None, "connector": None, "demo": False,
        })


def ensure_reference_exists(connector) -> None:
    if Path(REFERENCE_FILE).exists():
        return
    logger.info("Aucune référence trouvée. Création de la référence initiale...")
    rules = connector.get_security_rules()
    snapshot = build_state_snapshot(rules)
    Path(REFERENCE_FILE).parent.mkdir(parents=True, exist_ok=True)
    save_snapshot(snapshot, REFERENCE_FILE)
    logger.info("Référence initiale créée (%d règle(s)) : %s", len(rules), REFERENCE_FILE)


def acquisition_loop() -> None:
    """Thread d'arrière-plan : connexion auto via .env si présent, sinon
    attend qu'une connexion soit établie via l'API, puis rafraîchit
    etat_courant.json toutes les CHECK_INTERVAL_SECONDS."""
    pa_host = os.environ.get("PA_HOST")
    pa_username = os.environ.get("PA_USERNAME", "admin")
    pa_password = os.environ.get("PA_PASSWORD")
    demo_mode = os.environ.get("SDIFR_DEMO_MODE", "false").lower() == "true"

    if demo_mode:
        try:
            connect_to_firewall("demo-firewall.local", "demo", "demo", demo=True)
            logger.info("Mode démo activé automatiquement (SDIFR_DEMO_MODE=true).")
        except Exception as e:
            logger.error("Échec de l'activation du mode démo : %s", e)
    elif pa_host and pa_password:
        try:
            connect_to_firewall(pa_host, pa_username, pa_password)
            logger.info("Connecté automatiquement à %s (.env détecté).", pa_host)
        except Exception as e:
            logger.warning("Échec de connexion automatique via .env : %s. "
                            "Connecte-toi via l'API/le frontend.", e)
    else:
        logger.info("Aucun .env complet détecté. Connecte-toi via l'API (host/utilisateur/mot de passe).")

    while True:
        with _state_lock:
            connected = connection_state["connected"]
            connector = connection_state["connector"]
            host = connection_state["host"]

        if not connected or connector is None:
            time.sleep(2)
            continue

        try:
            ensure_reference_exists(connector)
            rules = connector.get_security_rules()
            snapshot = build_state_snapshot(rules)
            save_snapshot(snapshot, CURRENT_FILE)
            logger.info("Acquisition (%s) : %d règle(s) (%s).",
                        host, len(rules), datetime.now().strftime("%H:%M:%S"))
            with _state_lock:
                connection_state["error"] = None
        except AuthenticationRequiredError as e:
            logger.error("Réauthentification automatique impossible (%s) : reconnexion manuelle requise.", e)
            with _state_lock:
                connection_state["error"] = str(e)
                connection_state["connected"] = False
        except Exception as e:
            logger.error("Erreur pendant l'acquisition (%s) : %s. Nouvelle tentative au prochain cycle.", host, e)
            with _state_lock:
                connection_state["error"] = str(e)

        time.sleep(CHECK_INTERVAL_SECONDS)


# ----------------------------------------------------------------------
# Lecture + calcul (recalculé à chaque requête /api/data)
# ----------------------------------------------------------------------
def _file_age_seconds(filepath: str) -> Optional[float]:
    path = Path(filepath)
    if not path.exists():
        return None
    return datetime.now().timestamp() - path.stat().st_mtime


def score_reference_rules(reference: dict) -> list[dict]:
    scored = []
    for rule in reference.get("rules", []):
        try:
            result = score_rule(rule)
            scored.append({
                "name": rule.get("name"), "uuid": rule.get("uuid"),
                "from_zone": rule.get("from_zone"), "to_zone": rule.get("to_zone"),
                "action": rule.get("action"), "service": rule.get("service"),
                "severity_predite": result["predicted_risk"], "confidence": result["confidence"],
            })
        except Exception as e:
            scored.append({
                "name": rule.get("name"), "uuid": rule.get("uuid"),
                "from_zone": rule.get("from_zone"), "to_zone": rule.get("to_zone"),
                "action": rule.get("action"), "service": rule.get("service"),
                "severity_predite": "ERREUR", "confidence": None, "error": str(e),
            })
    order = {"CRITIQUE": 0, "ELEVEE": 1, "MOYENNE": 2, "FAIBLE": 3, "ERREUR": 4}
    scored.sort(key=lambda r: order.get(r["severity_predite"], 9))
    return scored


def compute_changes_with_scores(reference: dict, current: dict) -> list[dict]:
    events = compare_states(reference, current)
    results = []
    for event in events:
        severity, ml_info = compute_severity_ml(event)
        results.append({
            "type": event["type"].value if hasattr(event["type"], "value") else event["type"],
            "rule_name": event.get("rule_name"), "uuid": event.get("uuid"),
            "severity_predite": severity, "confidence": ml_info.get("confidence"),
            "scoring_method": ml_info.get("scoring_method", "ml"),
            "detected_at": event.get("detected_at"),
            "details": event.get("details"), "changes": event.get("changes"),
        })
    order = {"CRITIQUE": 0, "ELEVEE": 1, "MOYENNE": 2, "FAIBLE": 3}
    results.sort(key=lambda r: order.get(r["severity_predite"], 9))
    return results


def get_twin_pending() -> list[dict]:
    """Retourne les propositions en attente (statut PROPOSE), enrichies
    du détail avant/après (details/changes) nécessaire au diff visuel
    du frontend - contrairement au simple registre de staging, qui ne
    conserve que le statut."""
    try:
        impacts = what_if_analysis()
    except FileNotFoundError:
        return []
    return [i for i in impacts if i.get("status") == "PROPOSE"]


def gather_data() -> dict:
    with _state_lock:
        connection = {
            "connected": connection_state["connected"], "host": connection_state["host"],
            "username": connection_state["username"], "error": connection_state["error"],
            "demo": connection_state["demo"],
        }

    if not Path(REFERENCE_FILE).exists() or not Path(CURRENT_FILE).exists():
        error = ("Connecté - récupération du premier état en cours (patiente quelques secondes)…"
                 if connection["connected"] else
                 "Aucun firewall connecté. Utilise le formulaire de connexion (ou le mode démo).")
        return {"ready": False, "connection": connection, "error": error}

    reference = load_snapshot(REFERENCE_FILE)
    current = load_snapshot(CURRENT_FILE)

    reference_scored = score_reference_rules(reference)
    changes = compute_changes_with_scores(reference, current)
    alerts = [c for c in changes if c["severity_predite"] in ALERT_SEVERITIES]

    return {
        "ready": True, "connection": connection,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "current_age_seconds": _file_age_seconds(CURRENT_FILE),
        "reference_timestamp": reference.get("timestamp"),
        "current_timestamp": current.get("timestamp"),
        "reference_rule_count": reference.get("rule_count", len(reference.get("rules", []))),
        "current_rule_count": current.get("rule_count", len(current.get("rules", []))),
        "reference_rules": reference_scored,
        "changes": changes, "alerts": alerts,
        "twin_pending": get_twin_pending(),
    }


# ----------------------------------------------------------------------
# Digital twin - glue (identique en substance à l'ancien dashboard)
# ----------------------------------------------------------------------
def _split_list(value: str) -> list[str]:
    if not value or not value.strip():
        return ["any"]
    return [v.strip() for v in value.split(",") if v.strip()]


def build_rule_from_form(fields: dict) -> dict:
    name = (fields.get("name") or "").strip()
    if not name:
        raise ValueError("Le nom de la règle est obligatoire.")
    return {
        "name": name,
        "from_zone": _split_list(fields.get("from_zone", "untrust")),
        "to_zone": _split_list(fields.get("to_zone", "trust")),
        "source": _split_list(fields.get("source", "any")),
        "destination": _split_list(fields.get("destination", "any")),
        "application": _split_list(fields.get("application", "any")),
        "service": _split_list(fields.get("service", "any")),
        "action": fields.get("action", "allow"),
        "disabled": "yes" if fields.get("disabled") else "no",
    }


def add_rule_to_twin(fields: dict) -> dict:
    if not Path(CURRENT_FILE).exists():
        raise RuntimeError(
            f"{CURRENT_FILE} introuvable - le twin a besoin d'un état réel du firewall "
            "comme point de départ (connecte-toi d'abord, ou active le mode démo)."
        )
    try:
        twin = load_twin()
    except FileNotFoundError:
        twin = create_twin_from_current()

    rule = build_rule_from_form(fields)
    twin = simulate_add_rule(twin, rule)
    new_uuid = twin["rules"][-1]["uuid"]

    impacts = what_if_analysis(twin)
    impact = next((i for i in impacts if i.get("uuid") == new_uuid), None)

    return {"rule_name": rule["name"], "uuid": new_uuid, "twin_rule_count": twin["rule_count"], "impact": impact}


def decide_twin_change(change_id: str, decision: str, reason: str = "") -> None:
    if decision == "APPROUVE":
        approve_change(change_id)
    elif decision == "REJETE":
        reject_change(change_id, reason=reason)
    else:
        raise ValueError(f"Décision inconnue : {decision} (attendu APPROUVE ou REJETE)")


# ========================================================================
# Schémas de requêtes
# ========================================================================
class ConnectPayload(BaseModel):
    host: str = ""
    username: str = ""
    password: str = ""
    demo: bool = False


class TwinRulePayload(BaseModel):
    name: str
    action: str = "allow"
    from_zone: str = "untrust"
    to_zone: str = "trust"
    source: str = "any"
    destination: str = "any"
    application: str = "any"
    service: str = "any"
    disabled: bool = False


class TwinDecisionPayload(BaseModel):
    change_id: str
    decision: str
    reason: str = ""


class LoginPayload(BaseModel):
    api_key: str


# ========================================================================
# Routes
# ========================================================================
@app.get("/api/health")
def health():
    return {"status": "ok", "auth_required": AUTH_REQUIRED}


@app.post("/api/auth/login")
def login(payload: LoginPayload, response: Response):
    return create_session(payload.api_key, response)


@app.post("/api/auth/logout")
def logout(response: Response):
    destroy_session(response)
    return {"ok": True}


@app.get("/api/session")
def session_status(request: Request):
    try:
        require_session(request)
        return {"authenticated": True}
    except HTTPException:
        return {"authenticated": not AUTH_REQUIRED}


@app.post("/api/connect", dependencies=[Depends(require_session)])
def connect(payload: ConnectPayload):
    try:
        if not payload.demo and (not payload.host or not payload.username or not payload.password):
            raise HTTPException(400, "Hôte, utilisateur et mot de passe sont obligatoires (ou active le mode démo).")
        connector = connect_to_firewall(payload.host, payload.username, payload.password, demo=payload.demo)
        return {"ok": True, "host": connector.host, "demo": payload.demo}
    except ConnectionError as e:
        raise HTTPException(400, str(e))
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, f"Erreur inattendue : {e}")


@app.post("/api/disconnect", dependencies=[Depends(require_session)])
def disconnect():
    disconnect_firewall()
    return {"ok": True}


@app.get("/api/data", dependencies=[Depends(require_session)])
def data():
    try:
        return gather_data()
    except Exception as e:
        logger.exception("Erreur inattendue dans /api/data")
        raise HTTPException(500, f"Erreur inattendue : {e}")


@app.get("/api/stream")
async def stream(request: Request):
    """Server-Sent Events : pousse l'état complet toutes les
    STREAM_INTERVAL_SECONDS, au lieu du polling toutes les 30s de
    l'ancien dashboard (piste d'amélioration §4 - 'temps réel sans
    polling'). Le navigateur reçoit une mise à jour quasi immédiate,
    avec notification possible côté frontend dès qu'une alerte
    CRITIQUE apparaît."""
    if AUTH_REQUIRED:
        require_session(request)

    async def event_generator():
        while True:
            if await request.is_disconnected():
                break
            try:
                payload = gather_data()
            except Exception as e:
                payload = {"ready": False, "error": str(e)}
            yield f"data: {json.dumps(payload, ensure_ascii=False, default=str)}\n\n"
            await asyncio.sleep(STREAM_INTERVAL_SECONDS)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.post("/api/twin/add-rule", dependencies=[Depends(require_session)])
def twin_add_rule(payload: TwinRulePayload):
    try:
        fields = payload.model_dump()
        fields["disabled"] = fields["disabled"]  # bool, build_rule_from_form gère la conversion
        return add_rule_to_twin(fields)
    except (ValueError, RuntimeError, FileNotFoundError) as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        raise HTTPException(500, f"Erreur inattendue : {e}")


@app.post("/api/twin/decide", dependencies=[Depends(require_session)])
def twin_decide(payload: TwinDecisionPayload):
    try:
        decide_twin_change(payload.change_id, payload.decision, payload.reason)
        return {"ok": True}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/twin/reset", dependencies=[Depends(require_session)])
def twin_reset():
    try:
        twin = reset_twin()
        return {"ok": True, "rule_count": twin["rule_count"]}
    except FileNotFoundError as e:
        raise HTTPException(400, str(e))


@app.get("/api/metrics/model", dependencies=[Depends(require_session)])
def model_metrics():
    """Historique des métriques du modèle ML (piste d'amélioration §2 -
    'sauvegarder à chaque entraînement les scores... pour suivre
    l'évolution du modèle dans le temps')."""
    path = Path("models/metrics_history.json")
    if not path.exists():
        return {"history": []}
    try:
        history = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        history = []
    return {"history": history}

