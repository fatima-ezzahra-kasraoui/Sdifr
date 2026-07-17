"""
Gestionnaire d'alertes (F4)
=============================
Composant F4 de l'architecture SDIFR : Générer une alerte.

Prend les événements détectés par le Moteur de comparaison (F3a) et :
  - leur attribue un niveau de gravité VIA LE MODÈLE ML (F3b - scoring_ml)
    en priorité, avec repli sur des règles manuelles (compute_severity)
    si le modèle est indisponible ou si le type d'événement n'est pas
    encore supporté par le modèle (ex: RULE_MODIFIED / RULE_REMOVED)
  - les journalise dans un fichier de log persistant (append)
  - les affiche en console de façon lisible

NOTE (correctif) : avant ce correctif, compute_severity() (règles
manuelles) était utilisée pour TOUTES les alertes, et le modèle ML
(scoring_ml.py) n'était jamais appelé en conditions réelles malgré ce
qu'annonçait le README ("gravité calculée via ML en priorité, repli
sur règles manuelles"). Les champs confidence/probabilities calculés
par scoring_ml.score_rule() étaient donc perdus - jamais écrits dans
alertes.json. Ce fichier corrige l'intégration : le ML est maintenant
réellement appelé pour les événements RULE_ADDED, et son score de
confiance est conservé dans l'alerte.

Usage : importé par l'orchestrateur, ou testable seul avec
    python gestionnaire_alertes.py
"""

import json
import logging
from datetime import datetime
from pathlib import Path

from scoring_ml import score_rule

logger = logging.getLogger(__name__)

ALERTS_LOG_FILE = "snapshots/alertes.log"
ALERTS_JSON_FILE = "snapshots/alertes.json"
SEEN_EVENTS_FILE = "snapshots/evenements_vus.json"

# Zones considérées comme sensibles : une règle qui ouvre un accès
# depuis une zone non fiable vers une zone fiable est plus critique.
UNTRUSTED_ZONES = {"untrust", "outside", "internet"}
TRUSTED_ZONES = {"trust", "inside", "dmz"}


def compute_severity(event: dict) -> str:
    """Évalue la gravité d'un événement selon des règles simples.
    Sert de REPLI si le modèle ML (scoring_ml) est indisponible, ou
    pour les types d'événements que le modèle ne couvre pas encore
    (RULE_MODIFIED, RULE_REMOVED)."""

    event_type = event["type"]

    if event_type == "RULE_ADDED":
        details = event.get("details", {})
        from_zones = set(details.get("from_zone", []))
        to_zones = set(details.get("to_zone", []))
        action = details.get("action", "")

        # Règle ajoutée qui AUTORISE un flux venant d'une zone non fiable
        # vers une zone fiable -> très critique (backdoor potentielle)
        if action == "allow" and from_zones & UNTRUSTED_ZONES and to_zones & TRUSTED_ZONES:
            return "CRITIQUE"
        if action == "allow":
            return "ELEVEE"
        return "MOYENNE"

    if event_type == "RULE_MODIFIED":
        changes = event.get("changes", {})
        # Passage de deny -> allow, ou activation d'une règle désactivée
        if "action" in changes and changes["action"]["apres"] == "allow":
            return "CRITIQUE"
        if "disabled" in changes and changes["disabled"]["apres"] == "no":
            return "ELEVEE"
        return "MOYENNE"

    if event_type == "RULE_REMOVED":
        # Une règle de blocage qui disparaît peut être aussi grave qu'un ajout
        return "ELEVEE"

    return "FAIBLE"


def compute_severity_ml(event: dict) -> tuple[str, dict]:
    """Calcule la gravité d'un événement en utilisant le modèle ML
    (F3b - scoring_ml.score_rule) en priorité. Retourne un tuple
    (severity, ml_info) où ml_info contient confidence/probabilities
    si le ML a été utilisé, ou un dict vide si on est passé par le
    repli sur règles manuelles (compute_severity).

    Repli sur compute_severity() dans deux cas :
      - le type d'événement n'est pas RULE_ADDED (le modèle a été
        entraîné sur le format d'une règle ajoutée ; RULE_MODIFIED et
        RULE_REMOVED ne sont pas encore couverts)
      - le modèle échoue à charger ou à scorer (ex: modèle absent,
        feature manquante) - le système reste fonctionnel même sans ML
    """
    event_type = event["type"]
    if hasattr(event_type, "value"):
        event_type = event_type.value

    if event_type != "RULE_ADDED":
        return compute_severity(event), {}

    details = event.get("details") or {}

    try:
        result = score_rule(details)
        return result["predicted_risk"], {
            "confidence": result["confidence"],
            "probabilities": result["probabilities"],
            "scoring_method": "ml",
        }
    except Exception as e:
        logger.warning("Scoring ML indisponible (%s), repli sur règles manuelles.", e)
        return compute_severity(event), {"scoring_method": "regles_manuelles"}


SEVERITY_ICONS = {
    "CRITIQUE": "🔴",
    "ELEVEE": "🟠",
    "MOYENNE": "🟡",
    "FAIBLE": "🟢",
}


def format_alert(event: dict) -> dict:
    severity, ml_info = compute_severity_ml(event)
    event_type = event["type"]
    if hasattr(event_type, "value"):
        event_type = event_type.value

    alert = {
        "severity": severity,
        "type": event_type,
        "rule_name": event.get("rule_name"),
        "uuid": event.get("uuid"),
        "detected_at": event.get("detected_at", datetime.now().isoformat()),
        "details": event.get("details") or event.get("changes"),
    }
    alert.update(ml_info)
    return alert


def append_to_log(alert: dict, filepath: str = ALERTS_LOG_FILE) -> None:
    Path(filepath).parent.mkdir(parents=True, exist_ok=True)
    icon = SEVERITY_ICONS.get(alert["severity"], "")
    confidence_part = ""
    if "confidence" in alert:
        confidence_part = f" (confiance ML: {alert['confidence']*100:.1f}%)"
    line = (f"[{alert['detected_at']}] {icon} {alert['severity']} - "
            f"{alert['type']} - règle='{alert['rule_name']}' uuid={alert['uuid']}"
            f"{confidence_part}\n")
    with open(filepath, "a", encoding="utf-8") as f:
        f.write(line)


def append_to_json(alert: dict, filepath: str = ALERTS_JSON_FILE) -> None:
    Path(filepath).parent.mkdir(parents=True, exist_ok=True)
    history = []
    if Path(filepath).exists():
        with open(filepath, "r", encoding="utf-8") as f:
            try:
                history = json.load(f)
            except json.JSONDecodeError:
                history = []
    history.append(alert)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2, ensure_ascii=False, default=str)


def _event_signature(event: dict) -> str:
    """Construit une signature unique pour un événement, utilisée pour
    éviter de ré-alerter à chaque cycle pour le même changement déjà vu."""
    event_type = event["type"]
    if hasattr(event_type, "value"):
        event_type = event_type.value
    # Pour une modification, on inclut le détail du changement dans la
    # signature : si la règle change à nouveau, ça redeviendra une
    # nouvelle alerte (légitime).
    changes_part = json.dumps(event.get("changes", {}), sort_keys=True, default=str)
    return f"{event_type}::{event.get('uuid')}::{changes_part}"


def load_seen_signatures(filepath: str = SEEN_EVENTS_FILE) -> set:
    if not Path(filepath).exists():
        return set()
    with open(filepath, "r", encoding="utf-8") as f:
        try:
            return set(json.load(f))
        except json.JSONDecodeError:
            return set()


def save_seen_signatures(signatures: set, filepath: str = SEEN_EVENTS_FILE) -> None:
    Path(filepath).parent.mkdir(parents=True, exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(sorted(signatures), f, indent=2, ensure_ascii=False)


def process_events(events: list[dict]) -> list[dict]:
    """Traite une liste d'événements détectés : calcule la gravité
    (via ML en priorité), journalise, affiche - UNIQUEMENT pour les
    événements pas encore vus. Retourne la liste des nouvelles alertes
    formatées."""
    seen = load_seen_signatures()
    alerts = []
    new_signatures_added = False

    for event in events:
        sig = _event_signature(event)
        if sig in seen:
            continue  # déjà alerté pour ce changement exact, on n'y revient pas

        alert = format_alert(event)
        append_to_log(alert)
        append_to_json(alert)
        icon = SEVERITY_ICONS.get(alert["severity"], "")
        confidence_part = ""
        if "confidence" in alert:
            confidence_part = f" [ML: {alert['confidence']*100:.1f}% confiance]"
        logger.info("%s [%s] %s - '%s' (uuid=%s)%s", icon, alert["severity"], alert["type"],
                    alert["rule_name"], alert["uuid"], confidence_part)
        alerts.append(alert)

        seen.add(sig)
        new_signatures_added = True

    if new_signatures_added:
        save_seen_signatures(seen)

    if events and not alerts:
        print("  (i) Anomalies déjà connues et journalisées précédemment - pas de nouvelle alerte)")

    return alerts


if __name__ == "__main__":
    # Test manuel à partir des événements déjà détectés par le moteur de comparaison
    events_file = "snapshots/evenements_detectes.json"
    if not Path(events_file).exists():
        print("[i] Aucun fichier d'événements trouvé. Lance d'abord moteur_comparaison.py")
    else:
        with open(events_file, "r", encoding="utf-8") as f:
            events = json.load(f)
        print(f"[*] Traitement de {len(events)} événement(s)...\n")
        process_events(events)
        print(f"\n[+] Alertes journalisées dans : {ALERTS_LOG_FILE} et {ALERTS_JSON_FILE}")