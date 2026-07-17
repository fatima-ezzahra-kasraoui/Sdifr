"""
Simulateur de jumeau numérique (F2 - Digital Twin)
======================================================
Composant F2 de l'architecture SDIFR : maintenir une réplique locale
et modifiable de l'état du firewall ("le twin"), permettre de simuler
des changements dessus SANS toucher au firewall réel, et évaluer leur
impact (via F3a + F3b) avant toute décision de déploiement.

Différence avec valider_changements.py :
  - valider_changements.py valide un changement APRÈS qu'il a été fait
    sur le vrai firewall (il devient la nouvelle référence légitime).
  - simulateur_twin.py valide un changement AVANT de le déployer (on
    teste son impact sur une copie, on décide, puis seulement ensuite
    on pousse - ou pas - vers le vrai firewall).

Cycle de vie d'un changement simulé :
    PROPOSE -> APPROUVE -> DEPLOYE
            -> REJETE

Usage direct (démo) :
    python simulateur_twin.py
"""

import json
import copy
import uuid as uuid_lib
from datetime import datetime
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

from moteur_comparaison import load_snapshot, compare_states, ChangeType
from gestionnaire_alertes import compute_severity_ml

TWIN_FILE = "snapshots/twin_state.json"
CURRENT_FILE = "snapshots/etat_courant.json"
REFERENCE_FILE = "snapshots/reference.json"
STAGED_CHANGES_FILE = "snapshots/twin_changes.json"

STATUS_PROPOSE = "PROPOSE"
STATUS_APPROUVE = "APPROUVE"
STATUS_REJETE = "REJETE"
STATUS_DEPLOYE = "DEPLOYE"


# ----------------------------------------------------------------------
# Création et gestion du twin
# ----------------------------------------------------------------------
def create_twin_from_current(current_file: str = CURRENT_FILE) -> dict:
    """Crée le jumeau numérique à partir d'une copie de l'état réel
    actuel du firewall. Le twin est ensuite totalement indépendant :
    le modifier ne touche jamais au firewall réel ni à etat_courant.json."""
    if not Path(current_file).exists():
        raise FileNotFoundError(
            f"{current_file} introuvable. Lance d'abord le connecteur "
            "(connecteur_api.py) ou l'orchestrateur pour récupérer l'état réel."
        )
    current = load_snapshot(current_file)
    twin = copy.deepcopy(current)
    twin["twin_created_at"] = datetime.now().isoformat()
    twin["twin_based_on"] = current.get("timestamp")
    save_twin(twin)
    return twin


def load_twin() -> dict:
    if not Path(TWIN_FILE).exists():
        raise FileNotFoundError(
            f"{TWIN_FILE} introuvable. Lance d'abord create_twin_from_current()."
        )
    return load_snapshot(TWIN_FILE)


def save_twin(twin: dict) -> None:
    Path(TWIN_FILE).parent.mkdir(parents=True, exist_ok=True)
    with open(TWIN_FILE, "w", encoding="utf-8") as f:
        json.dump(twin, f, indent=2, ensure_ascii=False, default=str)


def reset_twin() -> dict:
    """Réinitialise le twin en le recopiant depuis l'état réel actuel.
    Toute simulation non déployée est perdue - c'est voulu : le twin
    n'est qu'un bac à sable, pas une source de vérité."""
    return create_twin_from_current()


# ----------------------------------------------------------------------
# Opérations de simulation (en mémoire / sur le twin uniquement)
# ----------------------------------------------------------------------
def simulate_add_rule(twin: dict, rule: dict) -> dict:
    """Ajoute une règle simulée au twin. Génère un UUID temporaire
    préfixé 'sim-' pour ne jamais entrer en collision avec un vrai
    UUID PAN-OS (les vrais UUID sont attribués par le firewall lors
    du déploiement réel)."""
    new_rule = dict(rule)
    new_rule.setdefault("uuid", f"sim-{uuid_lib.uuid4().hex[:12]}")
    twin["rules"].append(new_rule)
    twin["rule_count"] = len(twin["rules"])
    twin["timestamp"] = datetime.now().isoformat()
    save_twin(twin)
    return twin


def simulate_modify_rule(twin: dict, target_uuid: str, changes: dict) -> dict:
    """Applique des modifications à une règle existante du twin
    (identifiée par son UUID). Lève une erreur si la règle n'existe
    pas dans le twin, pour éviter les simulations silencieusement
    ignorées."""
    found = False
    for r in twin["rules"]:
        if r.get("uuid") == target_uuid:
            r.update(changes)
            found = True
            break
    if not found:
        raise ValueError(f"Règle uuid={target_uuid} introuvable dans le twin.")
    twin["timestamp"] = datetime.now().isoformat()
    save_twin(twin)
    return twin


def simulate_remove_rule(twin: dict, target_uuid: str) -> dict:
    before = len(twin["rules"])
    twin["rules"] = [r for r in twin["rules"] if r.get("uuid") != target_uuid]
    if len(twin["rules"]) == before:
        raise ValueError(f"Règle uuid={target_uuid} introuvable dans le twin.")
    twin["rule_count"] = len(twin["rules"])
    twin["timestamp"] = datetime.now().isoformat()
    save_twin(twin)
    return twin


# ----------------------------------------------------------------------
# What-if analysis (F2 + F3a + F3b) : impact prédit AVANT déploiement
# ----------------------------------------------------------------------
def _change_signature(event: dict) -> str:
    """Signature stable d'un changement simulé, utilisée pour suivre
    son statut (PROPOSE/APPROUVE/REJETE/DEPLOYE) d'un appel à l'autre."""
    event_type = event["type"]
    if hasattr(event_type, "value"):
        event_type = event_type.value
    return f"{event_type}::{event.get('uuid')}"


def load_staged_changes() -> dict:
    if not Path(STAGED_CHANGES_FILE).exists():
        return {}
    with open(STAGED_CHANGES_FILE, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return {}


def save_staged_changes(staged: dict) -> None:
    Path(STAGED_CHANGES_FILE).parent.mkdir(parents=True, exist_ok=True)
    with open(STAGED_CHANGES_FILE, "w", encoding="utf-8") as f:
        json.dump(staged, f, indent=2, ensure_ascii=False, default=str)


def what_if_analysis(twin: dict = None, reference_file: str = REFERENCE_FILE) -> list[dict]:
    """Compare le twin (avec ses modifications simulées) à la référence
    légitime, et prédit la gravité de chaque écart AVANT tout
    déploiement réel - c'est le cœur du digital twin : savoir ce qui
    se passerait sans le faire réellement.

    Réutilise tel quel le moteur de comparaison (F3a) et le scoring ML
    (F3b), qui travaillent déjà sur des snapshots indépendants du
    firewall réel - aucune modification nécessaire de ces modules."""
    if twin is None:
        twin = load_twin()
    reference = load_snapshot(reference_file)

    events = compare_states(reference, twin)
    staged = load_staged_changes()

    impacts = []
    for event in events:
        sig = _change_signature(event)
        severity, ml_info = compute_severity_ml(event)

        status = staged.get(sig, {}).get("status", STATUS_PROPOSE)

        event_type = event["type"]
        if hasattr(event_type, "value"):
            event_type = event_type.value

        impact = {
            "change_id": sig,
            "type": event_type,
            "rule_name": event.get("rule_name"),
            "uuid": event.get("uuid"),
            "severity_predite": severity,
            "status": status,
            "details": event.get("details"),
            "changes": event.get("changes"),
            **ml_info,
        }
        impacts.append(impact)

        # Enregistre/actualise l'entrée dans le registre de staging,
        # sans écraser un statut déjà décidé par l'utilisateur.
        if sig not in staged:
            staged[sig] = {
                "status": STATUS_PROPOSE,
                "type": event_type,
                "rule_name": event.get("rule_name"),
                "uuid": event.get("uuid"),
                "severity_predite": severity,
                "first_seen": datetime.now().isoformat(),
            }

    save_staged_changes(staged)
    return impacts


def print_what_if_report(impacts: list[dict]) -> None:
    icons = {"CRITIQUE": "🔴", "ELEVEE": "🟠", "MOYENNE": "🟡", "FAIBLE": "🟢"}
    if not impacts:
        print("[OK] Le twin est identique à la référence. Aucun changement à évaluer.")
        return

    print(f"[*] {len(impacts)} changement(s) simulé(s) en attente d'analyse :\n")
    for imp in impacts:
        icon = icons.get(imp["severity_predite"], "")
        conf = f" (confiance ML: {imp['confidence']*100:.1f}%)" if "confidence" in imp else ""
        print(f"  {icon} [{imp['severity_predite']}] {imp['type']} - "
              f"'{imp['rule_name']}' - statut: {imp['status']}{conf}")


# ----------------------------------------------------------------------
# Workflow de validation (gouvernance avant déploiement)
# ----------------------------------------------------------------------
def approve_change(change_id: str) -> None:
    staged = load_staged_changes()
    if change_id not in staged:
        raise ValueError(f"Changement {change_id} inconnu. Lance what_if_analysis() d'abord.")
    staged[change_id]["status"] = STATUS_APPROUVE
    staged[change_id]["decided_at"] = datetime.now().isoformat()
    save_staged_changes(staged)
    print(f"[+] Changement approuvé : {change_id}")


def reject_change(change_id: str, reason: str = "") -> None:
    staged = load_staged_changes()
    if change_id not in staged:
        raise ValueError(f"Changement {change_id} inconnu. Lance what_if_analysis() d'abord.")
    staged[change_id]["status"] = STATUS_REJETE
    staged[change_id]["decided_at"] = datetime.now().isoformat()
    staged[change_id]["reason"] = reason
    save_staged_changes(staged)
    print(f"[+] Changement rejeté : {change_id}" + (f" ({reason})" if reason else ""))


# ----------------------------------------------------------------------
# Validation par le moteur RÉEL PAN-OS (oracle du twin)
# ----------------------------------------------------------------------
# what_if_analysis() ci-dessus reste un diff + score ML entièrement
# hors-ligne (aucun appel réseau) : rapide, utilisable sans connexion au
# firewall, mais ce n'est qu'une PRÉDICTION du comportement.
#
# validate_impact_with_real_engine() va plus loin : elle pousse la/les
# règle(s) simulée(s) dans la config CANDIDATE du firewall réel, pose
# la question au moteur de matching PAN-OS lui-même (test
# security-policy-match) pour un ou plusieurs flux représentatifs, PUIS
# annule systématiquement les changements (revert_candidate_config) -
# via un bloc try/finally, y compris si une exception survient en
# cours de route. Aucun commit n'est jamais effectué : la prod n'est
# jamais touchée. C'est ce qui transforme la simulation en un vrai
# digital twin : le résultat n'est plus une estimation, c'est la
# réponse du firewall lui-même sur une config qui n'a jamais été
# déployée.


def _flows_from_rule(rule: dict) -> list[dict]:
    """Dérive un flux de test représentatif à partir des attributs d'une
    règle simulée (si aucun flux explicite n'est fourni par l'appelant).
    Ce flux est construit pour matcher la règle elle-même si elle est
    censée s'appliquer (mêmes zones/service), afin de vérifier qu'elle
    produit bien l'action attendue une fois en place - et surtout que
    RIEN d'AUTRE de plus prioritaire ne l'intercepte avant."""

    def first_or(values, default):
        return values[0] if values else default

    source = first_or(rule.get("source"), "any")
    destination = first_or(rule.get("destination"), "any")
    service = first_or(rule.get("service"), "any")

    # "any"/"application-default" ne sont pas des IP valides pour l'API
    # test security-policy-match : on retombe sur des valeurs neutres
    # exploitables (0.0.0.0 est accepté par PAN-OS comme joker source).
    source_ip = source if source not in ("any",) else "0.0.0.0"
    dest_ip = destination if destination not in ("any",) else "0.0.0.0"

    port_map = {"tcp-3389": 3389, "tcp-22": 22, "tcp-23": 23, "tcp-445": 445,
                "tcp-3306": 3306, "tcp-1433": 1433, "service-http": 80,
                "service-https": 443}
    port = port_map.get(service, 80)

    return [{
        "source": source_ip,
        "destination": dest_ip,
        "protocol": 6,
        "destination_port": port,
        "from_zone": first_or(rule.get("from_zone"), None),
        "to_zone": first_or(rule.get("to_zone"), None),
        "application": first_or(rule.get("application"), None),
    }]


def validate_impact_with_real_engine(connector, twin: dict = None,
                                      change_ids: list = None,
                                      extra_flows: dict = None) -> list[dict]:
    """Valide, via le moteur PAN-OS réel, l'impact des changements en
    statut PROPOSE du twin (ou une liste restreinte via change_ids).

    connector      : PaloAltoConnector déjà authentifié.
    change_ids     : sous-ensemble de changements à valider (défaut :
                      tous ceux en attente, statut PROPOSE).
    extra_flows    : dict optionnel {change_id: [flux...]} pour tester
                      des flux précis en plus de celui dérivé automati-
                      quement de la règle (ex: un flux qui ne DEVRAIT
                      pas être affecté par le changement, pour vérifier
                      l'absence d'effet de bord).

    Retourne la liste des résultats, et journalise le résultat de
    l'oracle réel dans le registre de staging (clé 'validation_reelle'),
    à côté de la prédiction ML déjà présente - les deux sont conservées
    pour comparaison dans le rapport (prédiction vs réalité)."""
    twin = twin or load_twin()
    staged = load_staged_changes()
    twin_rules_by_uuid = {r.get("uuid"): r for r in twin["rules"]}

    targets = {
        cid: info for cid, info in staged.items()
        if info["status"] == STATUS_PROPOSE and (change_ids is None or cid in change_ids)
    }
    if not targets:
        print("[i] Aucun changement en statut PROPOSE à valider.")
        return []

    results = []
    pushed_rule_names = []

    try:
        # 1. Pousse chaque règle ajoutée/modifiée dans la config candidate
        for change_id, info in targets.items():
            if info["type"] not in ("RULE_ADDED", "RULE_MODIFIED"):
                continue  # RULE_REMOVED : rien à pousser, testé nativement absent
            rule = twin_rules_by_uuid.get(info["uuid"])
            if rule is None:
                continue
            print(f"  [*] Push candidate -> '{rule['name']}' ({change_id})")
            connector.set_rule_candidate(rule)
            pushed_rule_names.append(rule["name"])

        # 2. Interroge le moteur réel pour chaque changement
        for change_id, info in targets.items():
            rule = twin_rules_by_uuid.get(info["uuid"], {})
            flows = list(extra_flows.get(change_id, [])) if extra_flows else []
            flows += _flows_from_rule(rule) if rule else []

            flow_results = []
            for flow in flows:
                verdict = connector.test_policy_match(**flow)
                flow_results.append({"flow": flow, "verdict": verdict})
                icon = "✅" if verdict["matched_rule"] == info.get("rule_name") else "⚠️"
                print(f"      {icon} flux {flow['source']}->{flow['destination']}:"
                      f"{flow.get('destination_port')} matché par "
                      f"'{verdict['matched_rule']}' (action={verdict['action']})")

            result = {
                "change_id": change_id,
                "rule_name": info.get("rule_name"),
                "prediction_ml": info.get("severity_predite"),
                "flow_results": flow_results,
                "validated_at": datetime.now().isoformat(),
            }
            results.append(result)
            staged[change_id]["validation_reelle"] = result

    finally:
        # 3. Nettoyage systématique : jamais de commit, jamais de trace
        # laissée sur le firewall réel, même si une étape a échoué.
        print("  [*] Revert de la config candidate (annulation de la simulation)...")
        connector.revert_candidate_config()
        print("  [+] Config candidate restaurée à l'état running - aucun impact réel.")

    save_staged_changes(staged)
    return results


# ----------------------------------------------------------------------
# Déploiement (dry-run par défaut, réel en option)
# ----------------------------------------------------------------------
def _rule_to_xml_element(rule: dict) -> str:
    """Construit le fragment XML PAN-OS <entry> pour une règle, au
    format attendu par action=set / action=edit."""
    def members(tag, values):
        vals = values if values else ["any"]
        inner = "".join(f"<member>{v}</member>" for v in vals)
        return f"<{tag}>{inner}</{tag}>"

    return (
        f'<entry name="{rule["name"]}">'
        + members("from", rule.get("from_zone"))
        + members("to", rule.get("to_zone"))
        + members("source", rule.get("source"))
        + members("destination", rule.get("destination"))
        + members("application", rule.get("application"))
        + members("service", rule.get("service"))
        + f'<action>{rule.get("action", "allow")}</action>'
        + f'<disabled>{rule.get("disabled", "no")}</disabled>'
        + "</entry>"
    )


def push_to_firewall(connector=None, vsys: str = "vsys1", dry_run: bool = True) -> list[dict]:
    """Déploie sur le vrai firewall UNIQUEMENT les changements du twin
    dont le statut est APPROUVE. Par défaut en dry_run=True : affiche
    la requête PAN-OS qui serait envoyée sans rien exécuter - c'est le
    mode recommandé pour la démo/soutenance. Passer dry_run=False et un
    PaloAltoConnector authentifié pour un déploiement réel (à faire
    uniquement sur un lab de test isolé)."""
    twin = load_twin()
    staged = load_staged_changes()
    twin_rules_by_uuid = {r.get("uuid"): r for r in twin["rules"]}

    results = []
    for change_id, info in staged.items():
        if info["status"] != STATUS_APPROUVE:
            continue

        change_type = info["type"]
        target_uuid = info["uuid"]

        if change_type == ChangeType.ADDED.value or change_type == "RULE_ADDED":
            rule = twin_rules_by_uuid.get(target_uuid)
            if rule is None:
                continue
            xpath = f"/config/devices/entry/vsys/entry[@name='{vsys}']/rulebase/security/rules"
            element = _rule_to_xml_element(rule)
            action = "set"
        elif change_type in ("RULE_MODIFIED", "RULE_REMOVED"):
            xpath = (f"/config/devices/entry/vsys/entry[@name='{vsys}']"
                      f"/rulebase/security/rules/entry[@uuid='{target_uuid}']")
            element = _rule_to_xml_element(twin_rules_by_uuid.get(target_uuid, {})) \
                if change_type == "RULE_MODIFIED" else None
            action = "edit" if change_type == "RULE_MODIFIED" else "delete"
        else:
            continue

        params = {"type": "config", "action": action, "xpath": xpath}
        if element:
            params["element"] = element

        if dry_run or connector is None:
            print(f"  [DRY-RUN] {action.upper()} -> xpath={xpath}")
            if element:
                print(f"            element={element}")
            results.append({"change_id": change_id, "dry_run": True, "params": params})
        else:
            import requests
            params["key"] = connector.api_key
            resp = requests.get(connector.base_url, params=params, verify=connector.verify_ssl, timeout=15)
            resp.raise_for_status()
            print(f"  [DEPLOYE] {action.upper()} -> {info['rule_name']} : {resp.status_code}")
            results.append({"change_id": change_id, "dry_run": False, "http_status": resp.status_code})

        staged[change_id]["status"] = STATUS_DEPLOYE
        staged[change_id]["deployed_at"] = datetime.now().isoformat()
        staged[change_id]["deployed_dry_run"] = dry_run or connector is None

    save_staged_changes(staged)
    return results


# ----------------------------------------------------------------------
# Point d'entrée (démo manuelle)
# ----------------------------------------------------------------------
if __name__ == "__main__":
    print("=" * 60)
    print(" Simulateur de jumeau numérique (Digital Twin) - démo")
    print("=" * 60)

    if not Path(CURRENT_FILE).exists():
        print(f"[X] {CURRENT_FILE} introuvable. Lance d'abord connecteur_api.py "
              "(ou orchestrateur.py) pour récupérer un état réel.")
        raise SystemExit(1)

    print("\n[1] Création du twin à partir de l'état réel actuel...")
    twin = create_twin_from_current()
    print(f"    -> Twin créé avec {twin['rule_count']} règle(s).")

    print("\n[2] Simulation : ajout d'une règle dangereuse (untrust -> trust, RDP, allow)...")
    risky_rule = {
        "name": "demo_rdp_ouverture",
        "from_zone": ["untrust"], "to_zone": ["trust"],
        "source": ["any"], "destination": ["any"],
        "application": ["rdp"], "service": ["tcp-3389"],
        "action": "allow", "disabled": "no",
    }
    twin = simulate_add_rule(twin, risky_rule)
    print(f"    -> Règle simulée ajoutée au twin (uuid={twin['rules'][-1]['uuid']}).")

    print("\n[3] Analyse d'impact (what-if) AVANT tout déploiement réel...")
    impacts = what_if_analysis(twin)
    print_what_if_report(impacts)

    if impacts:
        severity_order = {"CRITIQUE": 3, "ELEVEE": 2, "MOYENNE": 1, "FAIBLE": 0}
        most_severe = max(impacts, key=lambda imp: severity_order.get(imp["severity_predite"], -1))
        change_id = most_severe["change_id"]
        print(f"\n[4] Décision : rejet du changement le plus risqué "
              f"({most_severe['rule_name']}, {most_severe['severity_predite']})...")
        reject_change(change_id, reason="Démo - accès RDP depuis untrust jugé trop risqué")

        print("\n[5] Tentative de déploiement (dry-run) - rien ne devrait être poussé "
              "car le changement est REJETE, pas APPROUVE :")
        results = push_to_firewall(dry_run=True)
        if not results:
            print("    -> Aucun changement APPROUVE. Rien à déployer. Comportement attendu.")

    print("\n[6] Validation par le moteur réel PAN-OS (optionnelle - nécessite une "
          "connexion authentifiée) :")
    try:
        import os
        try:
            from dotenv import load_dotenv
            load_dotenv()  # charge .env s'il existe - sans ça, seules les
                            # variables déjà définies dans LA session courante
                            # du terminal sont vues (piège fréquent : $env:...
                            # tapé dans un autre terminal, ou fermé entre-temps)
        except ImportError:
            pass

        from connecteur_api import PaloAltoConnector
        host = os.environ.get("PA_HOST", "192.168.0.163")
        username = os.environ.get("PA_USERNAME", "admin")
        password = os.environ.get("PA_PASSWORD")
        if not password:
            raise RuntimeError("PA_PASSWORD non défini - étape sautée en démo hors-ligne.")

        connector = PaloAltoConnector(host=host)
        connector.authenticate(username, password)

        # Ne valide que les changements encore en PROPOSE (le RDP a été
        # rejeté ci-dessus, donc rien à pousser dans cette démo - pour
        # tester cette étape, ajoute une seconde règle simulée avant).
        real_results = validate_impact_with_real_engine(connector)
        if not real_results:
            print("    -> Rien à valider (tous les changements simulés sont déjà "
                  "rejetés/décidés dans cette démo).")
    except Exception as e:
        print(f"    [i] Étape sautée : {e}")

    print("\n[i] Le twin reste modifiable : reset_twin() pour repartir de l'état réel actuel.")