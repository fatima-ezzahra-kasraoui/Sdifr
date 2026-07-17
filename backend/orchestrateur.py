"""
Orchestrateur / Scheduler
===========================
Composant "Scheduler (exécution périodique)" de l'architecture de
déploiement SDIFR.

Exécute automatiquement, toutes les N secondes, le cycle complet :
  1. Récupérer l'état actuel des règles (F1)
  2. Le comparer à l'état de référence (F3a)
  3. Générer et journaliser les alertes en cas d'écart (F4)

C'est ce script qu'on laisse tourner en continu pour avoir une
détection réellement automatique, sans intervention manuelle.

Usage :
    python orchestrateur.py
    (Ctrl+C pour arrêter proprement)
"""

import os
import time
import sys
from datetime import datetime
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

try:
    from dotenv import load_dotenv
    load_dotenv()  # charge automatiquement le fichier .env s'il existe
except ImportError:
    pass  # python-dotenv non installé : on retombe sur les vraies variables d'environnement système

from logging_config import setup_logging
setup_logging()

from connecteur_api import PaloAltoConnector, build_state_snapshot, save_snapshot
from moteur_comparaison import load_snapshot, compare_states, save_events, print_report
from gestionnaire_alertes import process_events
from auto_remediation import process_alerts_for_remediation, AUTO_REMEDIATION_ENABLED

# ----------------------------------------------------------------------
# Configuration (à adapter)
# ----------------------------------------------------------------------
# Identifiants lus depuis l'environnement - jamais en dur dans le code.
# Sous PowerShell (session courante) :
#   $env:PA_HOST = "192.168.0.163"
#   $env:PA_USERNAME = "admin"
#   $env:PA_PASSWORD = "ton_mot_de_passe"
# Ou place-les dans un fichier .env (non commité) et charge-les avec
# python-dotenv si tu préfères ne pas les retaper à chaque session.
HOST = os.environ.get("PA_HOST", "192.168.0.163")
USERNAME = os.environ.get("PA_USERNAME", "admin")
PASSWORD = os.environ.get("PA_PASSWORD")
if not PASSWORD:
    print("[X] Variable d'environnement PA_PASSWORD non définie. "
          "Configure-la avant de lancer l'orchestrateur (voir commentaire ci-dessus).")
    sys.exit(1)

CHECK_INTERVAL_SECONDS = 30       # fréquence du cycle de surveillance

REFERENCE_FILE = "snapshots/reference.json"
CURRENT_FILE = "snapshots/etat_courant.json"
EVENTS_FILE = "snapshots/evenements_detectes.json"


def ensure_reference_exists(connector: PaloAltoConnector) -> None:
    """Si aucune référence n'existe encore, crée la référence initiale
    à partir de l'état actuel du firewall."""
    if Path(REFERENCE_FILE).exists():
        return
    print("[i] Aucune référence trouvée. Création de la référence initiale...")
    rules = connector.get_security_rules()
    snapshot = build_state_snapshot(rules)
    Path(REFERENCE_FILE).parent.mkdir(parents=True, exist_ok=True)
    save_snapshot(snapshot, REFERENCE_FILE)
    print(f"[+] Référence initiale créée ({len(rules)} règle(s)) : {REFERENCE_FILE}")


def run_cycle(connector: PaloAltoConnector) -> None:
    """Exécute un cycle complet : acquisition -> comparaison -> alertes."""
    timestamp = datetime.now().strftime("%H:%M:%S")
    print(f"\n[{timestamp}] --- Nouveau cycle de surveillance ---")

    # 1. Acquisition (F1)
    rules = connector.get_security_rules()
    current_snapshot = build_state_snapshot(rules)
    save_snapshot(current_snapshot, CURRENT_FILE)
    print(f"[*] {len(rules)} règle(s) récupérée(s) depuis le firewall.")
    logger.info("Acquisition F1 : %d règle(s) récupérée(s) depuis %s.", len(rules), connector.host)

    # 2. Comparaison (F3a)
    reference = load_snapshot(REFERENCE_FILE)
    current = load_snapshot(CURRENT_FILE)
    events = compare_states(reference, current)

    if not events:
        print("[OK] Aucun écart détecté. État conforme.")
        return

    # 3. Alertes (F4)
    print(f"[!] {len(events)} anomalie(s) détectée(s) :")
    logger.warning("%d anomalie(s) détectée(s) lors du cycle F3a.", len(events))
    save_events(events, EVENTS_FILE)
    alerts = process_events(events)

    # 4. Auto-remédiation (F5) - désactivée par défaut (AUTO_REMEDIATION_ENABLED).
    # Tant qu'elle n'est pas explicitement activée, tourne en dry-run :
    # elle journalise ce qu'elle AURAIT supprimé, sans jamais agir sur
    # le vrai firewall.
    if alerts:
        process_alerts_for_remediation(
            alerts, connector=connector,
            dry_run=not AUTO_REMEDIATION_ENABLED,
        )


def main() -> None:
    print("=" * 60)
    print(" SDIFR - Surveillance automatique du firewall Palo Alto")
    print("=" * 60)
    print(f"Cible          : {HOST}")
    print(f"Intervalle     : {CHECK_INTERVAL_SECONDS}s")
    print(f"Auto-remédiation : {'ACTIVÉE (réelle)' if AUTO_REMEDIATION_ENABLED else 'désactivée (dry-run uniquement)'}")
    print("Arrêt          : Ctrl+C")
    print("=" * 60)

    connector = PaloAltoConnector(host=HOST)

    try:
        connector.authenticate(USERNAME, PASSWORD)
        print("[+] Authentification réussie.\n")
    except Exception as e:
        print(f"[X] Échec de l'authentification initiale : {e}")
        sys.exit(1)

    ensure_reference_exists(connector)

    try:
        while True:
            try:
                run_cycle(connector)
            except Exception as e:
                # On ne stoppe jamais la boucle sur une erreur ponctuelle
                # (ex: commit en cours, coupure réseau temporaire)
                print(f"[X] Erreur pendant le cycle : {e}")
                print("[i] Nouvelle tentative au prochain cycle.")
                logger.error("Erreur pendant le cycle de surveillance : %s", e, exc_info=True)

            time.sleep(CHECK_INTERVAL_SECONDS)

    except KeyboardInterrupt:
        print("\n\n[i] Arrêt demandé par l'utilisateur. Fin de la surveillance.")
        sys.exit(0)


if __name__ == "__main__":
    main()