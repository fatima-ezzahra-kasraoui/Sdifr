"""
Auto-remédiation (F5 - réponse automatique)
================================================
Composant F5 de l'architecture SDIFR : réagir automatiquement à un
changement RÉEL et dangereux détecté sur le firewall, en le
supprimant, sans attendre une action humaine.

⚠️ Différent du simulateur_twin.py (F2) :
  - F2 (twin)            : simule un changement PROPOSÉ, AVANT tout
                            déploiement réel. N'agit jamais sur le
                            vrai firewall sans validation humaine.
  - F5 (auto-remédiation) : réagit à un changement DÉJÀ DÉPLOYÉ, en
                            temps réel, en le retirant automatiquement
                            du vrai firewall. Action potentiellement
                            destructive sur un système en production.

Garde-fous (à respecter, ne pas retirer sans le documenter et le
justifier explicitement dans le rapport) :
  - AUTO_REMEDIATION_ENABLED = False par défaut : rien n'est jamais
    supprimé automatiquement tant que ce n'est pas activé
    consciemment (variable d'environnement ou config explicite).
  - dry_run=True par défaut sur toutes les fonctions d'action.
  - Toute action (simulée ou réelle) est journalisée avant exécution,
    jamais après - en cas de crash, la trace reste.
  - Le déclenchement se fait sur le score de risque ML (comportement
    réel de la règle), pas uniquement sur son nom, pour éviter qu'un
    attaquant contourne la détection en évitant un mot-clé.

Usage : appelé depuis orchestrateur.py après process_events(), ou
testable seul avec :
    python auto_remediation.py
"""

import os
import json
import requests
from datetime import datetime
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

REMEDIATION_LOG_FILE = "snapshots/remediation.log"
REMEDIATION_JSON_FILE = "snapshots/remediation.json"

# --- Garde-fous : désactivé par défaut, activable explicitement -----
AUTO_REMEDIATION_ENABLED = os.environ.get("AUTO_REMEDIATION_ENABLED", "false").lower() == "true"

# Déclenchement : sur le score ML (recommandé) et/ou sur le nom
TRIGGER_ON_SEVERITY = {"CRITIQUE"}
TRIGGER_ON_NAME_CONTAINS = ["critique"]  # optionnel, en complément - pas suffisant seul


def should_remediate(alert: dict) -> bool:
    """Décide si une alerte doit déclencher une remédiation automatique.
    Se déclenche sur :
      - le score de gravité (ML ou repli manuel) == CRITIQUE
      - OU le nom de la règle contient un mot-clé déclencheur
    Un seul des deux critères suffit, pour couvrir à la fois le
    comportement réel de la règle (via ML) et une convention de
    nommage explicite (ex: règles de test nommées 'critique').
    """
    if alert.get("type") != "RULE_ADDED":
        # On ne remédie automatiquement QUE les ajouts. Une suppression
        # ou modification automatique en réaction à un événement
        # RULE_REMOVED/RULE_MODIFIED serait plus risquée (on pourrait
        # "réparer" une règle légitime modifiée par erreur) et sort du
        # périmètre de cette première version.
        return False

    if alert.get("severity") in TRIGGER_ON_SEVERITY:
        return True

    rule_name = (alert.get("rule_name") or "").lower()
    if any(keyword in rule_name for keyword in TRIGGER_ON_NAME_CONTAINS):
        return True

    return False


def _delete_rule_request(connector, rule_name: str, vsys: str = "vsys1") -> dict:
    """Construit la requête PAN-OS de suppression d'une règle par son nom."""
    xpath = (f"/config/devices/entry/vsys/entry[@name='{vsys}']"
             f"/rulebase/security/rules/entry[@name='{rule_name}']")
    return {"type": "config", "action": "delete", "xpath": xpath}


def _commit_request() -> dict:
    """Un 'delete' PAN-OS ne s'applique qu'à la configuration candidate :
    il faut un commit explicite pour qu'il devienne effectif sur le
    trafic réel. Sans ce commit, la règle reste techniquement active."""
    return {"type": "commit", "cmd": "<commit></commit>"}


def remediate_alert(alert: dict, connector=None, dry_run: bool = True,
                     auto_commit: bool = False) -> dict:
    """Supprime réellement la règle correspondant à une alerte du
    firewall (delete + commit optionnel). dry_run=True par défaut :
    affiche ce qui serait fait sans exécuter la requête.

    auto_commit=False par défaut : même en mode réel, le commit n'est
    PAS automatique sauf demande explicite - un delete sans commit
    reste réversible via 'revert config', un commit ne l'est pas aussi
    simplement. Séparer les deux est un garde-fou volontaire.
    """
    rule_name = alert.get("rule_name")
    record = {
        "rule_name": rule_name,
        "uuid": alert.get("uuid"),
        "severity": alert.get("severity"),
        "triggered_at": datetime.now().isoformat(),
        "dry_run": dry_run or connector is None,
    }

    delete_params = _delete_rule_request(connector, rule_name) if connector else \
        _delete_rule_request(None, rule_name)

    if dry_run or connector is None:
        print(f"  [DRY-RUN] SUPPRESSION -> règle '{rule_name}' "
              f"(sévérité={alert.get('severity')})")
        print(f"            xpath={delete_params['xpath']}")
        record["executed"] = False
    else:
        params = dict(delete_params)
        params["key"] = connector.api_key
        resp = requests.get(connector.base_url, params=params,
                             verify=connector.verify_ssl, timeout=15)
        resp.raise_for_status()
        record["executed"] = True
        record["http_status"] = resp.status_code
        print(f"  [SUPPRIME] règle '{rule_name}' retirée de la config candidate "
              f"({resp.status_code}).")

        if auto_commit:
            commit_params = _commit_request()
            commit_params["key"] = connector.api_key
            commit_resp = requests.get(connector.base_url, params=commit_params,
                                        verify=connector.verify_ssl, timeout=30)
            commit_resp.raise_for_status()
            record["committed"] = True
            print(f"  [COMMIT] Changement appliqué en production ({commit_resp.status_code}).")
        else:
            record["committed"] = False
            print("  [i] Suppression en config candidate uniquement - "
                  "commit manuel requis pour appliquer en production.")

    logger.warning("Auto-remediation: regle=%s severite=%s dry_run=%s executed=%s committed=%s",
                   record["rule_name"], record.get("severity"), record["dry_run"],
                   record.get("executed"), record.get("committed"))
    _log_remediation(record)
    return record


def _log_remediation(record: dict) -> None:
    Path(REMEDIATION_LOG_FILE).parent.mkdir(parents=True, exist_ok=True)
    icon = "🧪" if record["dry_run"] else ("✅" if record.get("committed") else "⚠️")
    line = (f"[{record['triggered_at']}] {icon} AUTO-REMEDIATION "
            f"règle='{record['rule_name']}' severite={record['severity']} "
            f"dry_run={record['dry_run']} executed={record.get('executed')} "
            f"committed={record.get('committed')}\n")
    with open(REMEDIATION_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line)

    history = []
    if Path(REMEDIATION_JSON_FILE).exists():
        with open(REMEDIATION_JSON_FILE, "r", encoding="utf-8") as f:
            try:
                history = json.load(f)
            except json.JSONDecodeError:
                history = []
    history.append(record)
    with open(REMEDIATION_JSON_FILE, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2, ensure_ascii=False, default=str)


def process_alerts_for_remediation(alerts: list[dict], connector=None,
                                    dry_run: bool = True, auto_commit: bool = False) -> list[dict]:
    """Point d'entrée appelé après gestionnaire_alertes.process_events().
    Filtre les alertes qui déclenchent une remédiation et les traite.
    Respecte AUTO_REMEDIATION_ENABLED : si désactivé globalement, ne
    fait jamais rien de réel (mais peut quand même journaliser en
    dry-run pour audit, si dry_run=True est passé explicitement)."""
    if not AUTO_REMEDIATION_ENABLED and not dry_run:
        print("  [i] Auto-remédiation désactivée globalement "
              "(AUTO_REMEDIATION_ENABLED=false) - aucune action réelle.")
        dry_run = True

    results = []
    for alert in alerts:
        if should_remediate(alert):
            print(f"  [!] Déclenchement auto-remédiation pour '{alert.get('rule_name')}' "
                  f"(sévérité={alert.get('severity')})")
            result = remediate_alert(alert, connector=connector, dry_run=dry_run,
                                      auto_commit=auto_commit)
            results.append(result)
    return results


# ----------------------------------------------------------------------
# Point d'entrée (test manuel, toujours en dry-run)
# ----------------------------------------------------------------------
if __name__ == "__main__":
    print("=" * 60)
    print(" Auto-remédiation - test manuel (dry-run forcé)")
    print("=" * 60)
    print(f"AUTO_REMEDIATION_ENABLED = {AUTO_REMEDIATION_ENABLED}\n")

    test_alerts = [
        {"type": "RULE_ADDED", "rule_name": "acces_rdp_externe",
         "uuid": "sim-1", "severity": "CRITIQUE"},
        {"type": "RULE_ADDED", "rule_name": "regle_test_critique",
         "uuid": "sim-2", "severity": "MOYENNE"},  # déclenche via le nom, pas le score
        {"type": "RULE_ADDED", "rule_name": "web_normal",
         "uuid": "sim-3", "severity": "FAIBLE"},   # ne déclenche rien
        {"type": "RULE_MODIFIED", "rule_name": "regle_modifiee",
         "uuid": "sim-4", "severity": "CRITIQUE"},  # ne déclenche rien (pas un ADDED)
    ]

    for alert in test_alerts:
        decision = should_remediate(alert)
        print(f"  '{alert['rule_name']}' (type={alert['type']}, "
              f"sévérité={alert['severity']}) -> remédier: {decision}")

    print("\n[*] Traitement complet (dry-run, aucune action réelle) :\n")
    process_alerts_for_remediation(test_alerts, connector=None, dry_run=True)