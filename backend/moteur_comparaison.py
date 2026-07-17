"""
Moteur de comparaison (F3a)
============================
Composant F3a de l'architecture SDIFR : Comparer état actuel vs référence.

Compare deux snapshots de règles de sécurité (générés par le
Connecteur API) et détecte :
  - les règles ajoutées (nouvelles, absentes de la référence)
  - les règles supprimées (présentes en référence, absentes de l'actuel)
  - les règles modifiées (même UUID, mais attributs différents)

Chaque écart détecté devient un "événement" transmis ensuite au
Gestionnaire d'alertes (F4) et, en amont du scoring, au Moteur ML (F3b).

Usage direct (test) :
    python moteur_comparaison.py
"""

import json
from datetime import datetime
from pathlib import Path
from enum import Enum


class ChangeType(str, Enum):
    ADDED = "RULE_ADDED"
    REMOVED = "RULE_REMOVED"
    MODIFIED = "RULE_MODIFIED"


# Champs comparés pour détecter une modification (on ignore les champs
# qui ne changent pas le comportement de sécurité, ex: le nom seul)
FIELDS_TO_COMPARE = [
    "from_zone", "to_zone", "source", "destination",
    "application", "service", "action", "disabled",
]


def load_snapshot(filepath: str) -> dict:
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def index_by_uuid(rules: list[dict]) -> dict[str, dict]:
    """Indexe les règles par UUID pour une comparaison rapide.
    Les règles sans UUID (rare) sont indexées par leur nom en secours."""
    return {r.get("uuid") or f"noname::{r['name']}": r for r in rules}


def compare_rule_fields(old_rule: dict, new_rule: dict) -> dict:
    """Compare les champs pertinents entre deux versions d'une même règle
    et retourne un dict {champ: (ancienne_valeur, nouvelle_valeur)}."""
    diffs = {}
    for field in FIELDS_TO_COMPARE:
        old_val = old_rule.get(field)
        new_val = new_rule.get(field)
        if old_val != new_val:
            diffs[field] = {"avant": old_val, "apres": new_val}
    return diffs


def compare_states(reference: dict, current: dict) -> list[dict]:
    """Compare l'état de référence et l'état actuel, retourne la liste
    des événements de changement détectés."""
    ref_rules = index_by_uuid(reference["rules"])
    cur_rules = index_by_uuid(current["rules"])

    events = []

    # Règles ajoutées : présentes dans l'actuel, absentes de la référence
    for uuid, rule in cur_rules.items():
        if uuid not in ref_rules:
            events.append({
                "type": ChangeType.ADDED,
                "rule_name": rule["name"],
                "uuid": uuid,
                "details": rule,
                "detected_at": datetime.now().isoformat(),
            })

    # Règles supprimées : présentes dans la référence, absentes de l'actuel
    for uuid, rule in ref_rules.items():
        if uuid not in cur_rules:
            events.append({
                "type": ChangeType.REMOVED,
                "rule_name": rule["name"],
                "uuid": uuid,
                "details": rule,
                "detected_at": datetime.now().isoformat(),
            })

    # Règles modifiées : présentes des deux côtés, mais attributs différents
    for uuid, cur_rule in cur_rules.items():
        if uuid in ref_rules:
            ref_rule = ref_rules[uuid]
            diffs = compare_rule_fields(ref_rule, cur_rule)
            if diffs:
                events.append({
                    "type": ChangeType.MODIFIED,
                    "rule_name": cur_rule["name"],
                    "uuid": uuid,
                    "changes": diffs,
                    "detected_at": datetime.now().isoformat(),
                })

    return events


def print_report(events: list[dict]) -> None:
    if not events:
        print("[OK] Aucun écart détecté. État conforme à la référence.")
        return

    print(f"[!] {len(events)} anomalie(s) détectée(s) :\n")
    for e in events:
        if e["type"] == ChangeType.ADDED:
            print(f"  🔴 RÈGLE AJOUTÉE : '{e['rule_name']}' (uuid={e['uuid']})")
            print(f"     -> {e['details']['from_zone']} vers {e['details']['to_zone']} "
                  f"= {e['details']['action']}")
        elif e["type"] == ChangeType.REMOVED:
            print(f"  🟠 RÈGLE SUPPRIMÉE : '{e['rule_name']}' (uuid={e['uuid']})")
        elif e["type"] == ChangeType.MODIFIED:
            print(f"  🟡 RÈGLE MODIFIÉE : '{e['rule_name']}' (uuid={e['uuid']})")
            for field, values in e["changes"].items():
                print(f"     - {field} : {values['avant']} -> {values['apres']}")
        print()


def save_events(events: list[dict], filepath: str) -> None:
    Path(filepath).parent.mkdir(parents=True, exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=2, ensure_ascii=False, default=str)


# --------------------------------------------------------------------
# Point d'entrée (test manuel)
# --------------------------------------------------------------------
if __name__ == "__main__":
    REFERENCE_FILE = "snapshots/reference.json"
    CURRENT_FILE = "snapshots/etat_courant.json"
    EVENTS_FILE = "snapshots/evenements_detectes.json"

    if not Path(REFERENCE_FILE).exists():
        print(f"[i] Pas encore de référence. Utilisation de '{CURRENT_FILE}' comme référence initiale.")
        Path(REFERENCE_FILE).parent.mkdir(parents=True, exist_ok=True)
        current = load_snapshot(CURRENT_FILE)
        save_events([], EVENTS_FILE)  # rien à comparer la 1ère fois
        with open(REFERENCE_FILE, "w", encoding="utf-8") as f:
            json.dump(current, f, indent=2, ensure_ascii=False)
        print(f"[+] Référence créée : {REFERENCE_FILE}")
    else:
        reference = load_snapshot(REFERENCE_FILE)
        current = load_snapshot(CURRENT_FILE)

        print(f"[*] Référence  : {reference['timestamp']} ({reference['rule_count']} règle(s))")
        print(f"[*] État actuel: {current['timestamp']} ({current['rule_count']} règle(s))\n")

        events = compare_states(reference, current)
        print_report(events)
        save_events(events, EVENTS_FILE)
        print(f"[+] Rapport sauvegardé dans : {EVENTS_FILE}")