"""
Connecteur de démonstration (mode "mock")
=============================================
Piste d'amélioration §6 : "créer un connecteur factice qui rejoue des
snapshots enregistrés, permettant de faire une démonstration complète
sans accès à un vrai firewall PAN-OS".

`DemoPaloAltoConnector` implémente exactement la même interface que
`PaloAltoConnector` (authenticate, get_security_rules,
set_rule_candidate, delete_rule_candidate, revert_candidate_config,
test_policy_match) mais ne fait jamais d'appel réseau : il rejoue un
jeu de règles fixe en mémoire, avec une petite dérive simulée à chaque
appel de `get_security_rules()` pour illustrer la détection de
changements dans le dashboard (une règle "temporaire" apparaît après
quelques cycles, comme le ferait un vrai attaquant ou une erreur
d'exploitation).

Toute la logique F2/F3a/F3b/F4/F5 en aval reste identique : le mode
démo n'est qu'une source de données différente pour F1.

Activation : POST /api/connect avec {"demo": true} (host/username/
password ignorés), ou variable d'environnement SDIFR_DEMO_MODE=true.
"""

import copy
import random
from datetime import datetime

_BASE_RULES = [
    {
        "name": "allow_web_outbound", "uuid": "demo-0001",
        "from_zone": ["trust"], "to_zone": ["untrust"],
        "source": ["any"], "destination": ["any"],
        "application": ["ssl", "web-browsing"], "service": ["service-https"],
        "action": "allow", "disabled": "no",
    },
    {
        "name": "allow_dns", "uuid": "demo-0002",
        "from_zone": ["trust"], "to_zone": ["untrust"],
        "source": ["any"], "destination": ["any"],
        "application": ["dns"], "service": ["service-http"],
        "action": "allow", "disabled": "no",
    },
    {
        "name": "block_untrust_to_trust", "uuid": "demo-0003",
        "from_zone": ["untrust"], "to_zone": ["trust"],
        "source": ["any"], "destination": ["any"],
        "application": ["any"], "service": ["any"],
        "action": "deny", "disabled": "no",
    },
    {
        "name": "allow_admin_mgmt", "uuid": "demo-0004",
        "from_zone": ["trust"], "to_zone": ["trust"],
        "source": ["10.0.0.0/24"], "destination": ["192.168.0.163"],
        "application": ["ssl"], "service": ["service-https"],
        "action": "allow", "disabled": "no",
    },
    {
        "name": "allow_db_internal", "uuid": "demo-0005",
        "from_zone": ["trust"], "to_zone": ["trust"],
        "source": ["10.0.0.0/24"], "destination": ["172.16.50.0/24"],
        "application": ["mysql"], "service": ["tcp-3306"],
        "action": "allow", "disabled": "no",
    },
]

# Règle "dérive" injectée après quelques cycles pour illustrer une
# vraie détection d'anomalie CRITIQUE en démo (accès RDP depuis
# l'extérieur vers la zone de confiance - backdoor classique).
_DRIFT_RULE = {
    "name": "tmp_debug_access", "uuid": "demo-0099",
    "from_zone": ["untrust"], "to_zone": ["trust"],
    "source": ["any"], "destination": ["192.168.0.163"],
    "application": ["rdp"], "service": ["tcp-3389"],
    "action": "allow", "disabled": "no",
}


class DemoPaloAltoConnector:
    """Interface compatible avec PaloAltoConnector, sans aucun appel
    réseau. Prévu pour la soutenance / démonstration jury."""

    def __init__(self, host: str = "demo-firewall.local", vsys: str = "vsys1", **_ignored):
        self.host = host
        self.vsys = vsys
        self.api_key = "demo-key"
        self._calls = 0
        self._candidate_rules = {}

    def authenticate(self, username: str, password: str) -> str:
        return self.api_key

    def get_security_rules(self) -> list[dict]:
        self._calls += 1
        rules = copy.deepcopy(_BASE_RULES)
        # À partir du 2e appel, la règle de dérive apparaît - simule un
        # changement détecté en direct pendant la démonstration.
        if self._calls >= 2:
            rules.append(copy.deepcopy(_DRIFT_RULE))
        return rules

    def set_rule_candidate(self, rule: dict, position: str = None, reference_rule: str = None) -> None:
        self._candidate_rules[rule["name"]] = rule

    def delete_rule_candidate(self, rule_name: str) -> None:
        self._candidate_rules.pop(rule_name, None)

    def revert_candidate_config(self) -> None:
        self._candidate_rules.clear()

    def test_policy_match(self, source: str, destination: str, protocol: int = 6,
                           destination_port: int = None, from_zone: str = None,
                           to_zone: str = None, application: str = None) -> dict:
        """Simule une réponse plausible du moteur de matching PAN-OS :
        retourne la première règle candidate/base qui "pourrait"
        matcher selon les zones, à titre illustratif uniquement (ce
        n'est PAS un vrai moteur de policy-matching)."""
        all_rules = list(self._candidate_rules.values()) + _BASE_RULES
        for rule in all_rules:
            if from_zone and from_zone not in rule["from_zone"]:
                continue
            if to_zone and to_zone not in rule["to_zone"]:
                continue
            return {"matched_rule": rule["name"], "action": rule["action"],
                    "raw_response": "<demo-mode/>"}
        return {"matched_rule": None, "action": None, "raw_response": "<demo-mode/>"}
