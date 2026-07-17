"""
Connecteur API Palo Alto (PAN-OS)
==================================
Composant F1 de l'architecture SDIFR : Acquérir l'état des règles.

Ce module se connecte à l'API PAN-OS d'un firewall Palo Alto,
récupère la rulebase de sécurité, la parse, et retourne un état
structuré (liste de règles avec leurs attributs) exploitable
par le Moteur de comparaison (F3).

Amélioration (pistes d'amélioration §1 - sécurité) : réauthentification
automatique. PAN-OS invalide une clé API après un certain temps
d'inactivité ou selon la politique du firewall ; sur une session
longue (dashboard/orchestrateur qui tourne des heures/jours), une
requête peut échouer avec un statut d'erreur "Invalid credential"
(clé expirée) même si le connecteur pense toujours être authentifié.
Toutes les méthodes qui appellent l'API passent maintenant par
`_request()`, qui détecte ce cas précis et retente UNE fois après
avoir régénéré la clé avec les identifiants mémorisés - de façon
transparente pour l'appelant (dashboard, orchestrateur, twin).

Usage direct (test) :
    python connecteur_api.py
"""

import logging
import requests
import xml.etree.ElementTree as ET
import json
import urllib3
from datetime import datetime
from pathlib import Path

# Désactive les avertissements SSL (certificat auto-signé en lab)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)

# Messages PAN-OS connus pour signaler une clé API expirée/invalide
# (le firewall répond en HTTP 200 avec status="error" dans le corps XML,
# donc `response.raise_for_status()` seul ne détecte rien : il faut
# inspecter le contenu).
_EXPIRED_KEY_MARKERS = ("invalid credential", "invalid key", "expired")


class AuthenticationRequiredError(RuntimeError):
    """Levée si une reauthentification automatique échoue (identifiants
    absents ou refusés) - distincte de RuntimeError générique pour que
    l'appelant (dashboard) puisse spécifiquement proposer une reconnexion."""


class PaloAltoConnector:
    """Gère l'authentification et la récupération des règles de sécurité
    depuis un firewall Palo Alto via l'API PAN-OS."""

    def __init__(self, host: str, vsys: str = "vsys1", verify_ssl: bool = False):
        self.host = host
        self.vsys = vsys
        self.verify_ssl = verify_ssl
        self.api_key = None
        self.base_url = f"https://{self.host}/api/"
        # Identifiants mémorisés UNIQUEMENT en RAM (jamais journalisés,
        # jamais écrits sur disque) - servent exclusivement à la
        # réauthentification automatique en cas de clé expirée.
        self._username = None
        self._password = None

    # ------------------------------------------------------------------
    # Authentification
    # ------------------------------------------------------------------
    def authenticate(self, username: str, password: str) -> str:
        """Génère et stocke la clé API à partir des identifiants.

        Envoyé en POST (corps de requête), pas en GET : en GET, le mot
        de passe finit dans l'URL - donc potentiellement dans les logs
        du serveur web, l'historique proxy, ou (vécu en le corrigeant)
        dans le message d'une exception HTTPError qui inclut l'URL
        complète. PAN-OS accepte les deux méthodes pour type=keygen ;
        POST est la seule qui garde le mot de passe hors de l'URL."""
        params = {"type": "keygen", "user": username, "password": password}
        try:
            response = requests.post(self.base_url, data=params, verify=self.verify_ssl, timeout=10)
            response.raise_for_status()
        except requests.exceptions.HTTPError as e:
            raise ConnectionError(
                f"Échec de l'authentification (HTTP {e.response.status_code if e.response else '?'})."
            ) from None
        except requests.exceptions.ConnectionError as e:
            raise ConnectionError(f"Impossible de joindre le firewall à {self.host}.") from None

        root = ET.fromstring(response.text)
        status = root.attrib.get("status")

        if status != "success":
            raise ConnectionError("Échec de l'authentification : identifiants refusés par le firewall.")

        key_element = root.find(".//key")
        if key_element is None or not key_element.text:
            raise ConnectionError("Clé API introuvable dans la réponse.")

        self.api_key = key_element.text
        self._username = username
        self._password = password
        logger.info("Authentification réussie sur %s (utilisateur=%s).", self.host, username)
        return self.api_key

    def _reauthenticate(self) -> None:
        """Régénère la clé API à partir des identifiants mémorisés.
        Utilisée en interne par `_request()` sur détection de clé
        expirée - jamais appelée directement par le code applicatif."""
        if not self._username or not self._password:
            raise AuthenticationRequiredError(
                "Clé API expirée et aucun identifiant mémorisé pour se reconnecter "
                "automatiquement. Reconnexion manuelle nécessaire."
            )
        logger.warning("Clé API expirée détectée sur %s : réauthentification automatique...", self.host)
        self.authenticate(self._username, self._password)

    @staticmethod
    def _looks_like_expired_key(response_text: str) -> bool:
        try:
            root = ET.fromstring(response_text)
        except ET.ParseError:
            return False
        if root.attrib.get("status") != "error":
            return False
        msg = "".join(root.itertext()).lower()
        return any(marker in msg for marker in _EXPIRED_KEY_MARKERS)

    def _request(self, method: str, params: dict, timeout=15) -> requests.Response:
        """Point de passage unique pour tous les appels API authentifiés.
        Détecte une clé expirée (HTTP 401, ou PAN-OS status="error" avec
        un message d'identifiant invalide) et retente une seule fois
        après réauthentification automatique, pour éviter qu'une session
        longue (orchestrateur, dashboard) ne s'arrête sur une simple
        expiration de clé."""
        if not self.api_key:
            raise RuntimeError("Non authentifié. Appelle authenticate() d'abord.")

        params = dict(params, key=self.api_key)
        do_request = requests.post if method == "POST" else requests.get
        response = do_request(self.base_url, params=params if method == "GET" else None,
                               data=params if method == "POST" else None,
                               verify=self.verify_ssl, timeout=timeout)

        needs_reauth = response.status_code == 401 or self._looks_like_expired_key(response.text)
        if needs_reauth:
            self._reauthenticate()
            params["key"] = self.api_key
            response = do_request(self.base_url, params=params if method == "GET" else None,
                                   data=params if method == "POST" else None,
                                   verify=self.verify_ssl, timeout=timeout)

        response.raise_for_status()
        return response

    # ------------------------------------------------------------------
    # Récupération des règles de sécurité
    # ------------------------------------------------------------------
    def get_security_rules(self) -> list[dict]:
        """Récupère la rulebase de sécurité et la retourne sous forme
        de liste de dictionnaires structurés."""
        xpath = (
            f"/config/devices/entry/vsys/entry[@name='{self.vsys}']"
            f"/rulebase/security/rules"
        )
        params = {"type": "config", "action": "get", "xpath": xpath}

        try:
            response = self._request("GET", params, timeout=(5, 15))
        except requests.exceptions.ReadTimeout:
            raise TimeoutError(
                "Le firewall n'a pas répondu à temps (peut-être occupé par un "
                "commit en cours). Réessaie dans quelques secondes."
            )
        except requests.exceptions.ConnectionError as e:
            raise ConnectionError(f"Impossible de joindre le firewall à {self.host}.") from None

        root = ET.fromstring(response.text)
        status = root.attrib.get("status")
        if status != "success":
            raise RuntimeError(f"Échec de la récupération des règles : {response.text}")

        return [self._parse_rule_entry(entry) for entry in root.findall(".//rules/entry")]

    # ------------------------------------------------------------------
    # Écriture sur la configuration CANDIDATE (jamais commitée ici)
    # ------------------------------------------------------------------
    def set_rule_candidate(self, rule: dict, position: str = None,
                            reference_rule: str = None) -> None:
        """Crée ou remplace une règle dans la config CANDIDATE (action=set),
        sans commit."""
        rule_name = rule["name"]
        xpath = (
            f"/config/devices/entry/vsys/entry[@name='{self.vsys}']"
            f"/rulebase/security/rules/entry[@name='{rule_name}']"
        )
        element = self._build_rule_element_xml(rule)
        params = {"type": "config", "action": "set", "xpath": xpath, "element": element}
        response = self._request("POST", params, timeout=15)
        self._raise_if_error(response.text, f"création/mise à jour candidate de '{rule_name}'")

        if position in ("before", "after") and reference_rule:
            self._move_rule_candidate(rule_name, position, reference_rule)

    def _move_rule_candidate(self, rule_name: str, position: str, reference_rule: str) -> None:
        xpath = (
            f"/config/devices/entry/vsys/entry[@name='{self.vsys}']"
            f"/rulebase/security/rules/entry[@name='{rule_name}']"
        )
        params = {"type": "config", "action": "move", "xpath": xpath, "where": position, "dst": reference_rule}
        response = self._request("GET", params, timeout=15)
        self._raise_if_error(response.text, f"repositionnement candidate de '{rule_name}'")

    def delete_rule_candidate(self, rule_name: str) -> None:
        xpath = (
            f"/config/devices/entry/vsys/entry[@name='{self.vsys}']"
            f"/rulebase/security/rules/entry[@name='{rule_name}']"
        )
        params = {"type": "config", "action": "delete", "xpath": xpath}
        response = self._request("GET", params, timeout=15)
        self._raise_if_error(response.text, f"suppression candidate de '{rule_name}'")

    def revert_candidate_config(self) -> None:
        """Annule TOUS les changements non commités de la config candidate.
        À appeler systématiquement après une simulation, y compris en cas
        d'erreur (via try/finally côté appelant)."""
        params = {"type": "op", "cmd": "<revert><config></config></revert>"}
        response = self._request("GET", params, timeout=30)
        self._raise_if_error(response.text, "revert de la config candidate")

    # ------------------------------------------------------------------
    # Test du moteur de matching réel PAN-OS (F2 - oracle du twin)
    # ------------------------------------------------------------------
    def test_policy_match(self, source: str, destination: str,
                           protocol: int = 6, destination_port: int = None,
                           from_zone: str = None, to_zone: str = None,
                           application: str = None) -> dict:
        parts = [f"<source>{source}</source>", f"<destination>{destination}</destination>",
                 f"<protocol>{protocol}</protocol>"]
        if destination_port is not None:
            parts.append(f"<destination-port>{destination_port}</destination-port>")
        if from_zone:
            parts.append(f"<from>{from_zone}</from>")
        if to_zone:
            parts.append(f"<to>{to_zone}</to>")
        if application:
            parts.append(f"<application>{application}</application>")

        cmd = f"<test><security-policy-match>{''.join(parts)}</security-policy-match></test>"
        params = {"type": "op", "cmd": cmd}
        response = self._request("GET", params, timeout=15)

        root = ET.fromstring(response.text)
        self._raise_if_error(response.text, "test security-policy-match")

        result_node = root.find(".//result")
        rule_node = root.find(".//rules/entry") or root.find(".//result/rules/entry")

        matched_rule = None
        action = None
        if rule_node is not None:
            matched_rule = rule_node.attrib.get("name")
            action_node = rule_node.find(".//action")
            action = action_node.text if action_node is not None else None

        return {"matched_rule": matched_rule, "action": action, "raw_response": response.text}

    # ------------------------------------------------------------------
    # Construction XML pour set_rule_candidate
    # ------------------------------------------------------------------
    @staticmethod
    def _build_rule_element_xml(rule: dict) -> str:
        def members_xml(tag: str, values: list) -> str:
            values = values or ["any"]
            members = "".join(f"<member>{v}</member>" for v in values)
            return f"<{tag}>{members}</{tag}>"

        from_zone = members_xml("from", rule.get("from_zone"))
        to_zone = members_xml("to", rule.get("to_zone"))
        source = members_xml("source", rule.get("source"))
        destination = members_xml("destination", rule.get("destination"))
        application = members_xml("application", rule.get("application"))
        service = members_xml("service", rule.get("service"))
        action = rule.get("action", "deny")
        disabled = rule.get("disabled", "no")

        return (
            f"{from_zone}{to_zone}{source}{destination}{application}{service}"
            f"<action>{action}</action><disabled>{disabled}</disabled>"
        )

    @staticmethod
    def _raise_if_error(response_text: str, context: str) -> None:
        root = ET.fromstring(response_text)
        status = root.attrib.get("status")
        if status != "success":
            raise RuntimeError(f"Échec ({context}) : {response_text}")

    @staticmethod
    def _parse_rule_entry(entry: ET.Element) -> dict:
        def get_members(tag: str) -> list[str]:
            node = entry.find(tag)
            if node is None:
                return []
            return [m.text for m in node.findall("member") if m.text]

        def get_text(tag: str, default: str = "") -> str:
            node = entry.find(tag)
            return node.text if node is not None and node.text else default

        return {
            "name": entry.attrib.get("name"),
            "uuid": entry.attrib.get("uuid"),
            "from_zone": get_members("from"),
            "to_zone": get_members("to"),
            "source": get_members("source"),
            "destination": get_members("destination"),
            "application": get_members("application"),
            "service": get_members("service"),
            "action": get_text("action"),
            "disabled": get_text("disabled", "no"),
        }


# --------------------------------------------------------------------
# État structuré + sauvegarde
# --------------------------------------------------------------------
def build_state_snapshot(rules: list[dict]) -> dict:
    return {"timestamp": datetime.now().isoformat(), "rule_count": len(rules), "rules": rules}


def save_snapshot(snapshot: dict, filepath: str) -> None:
    Path(filepath).parent.mkdir(parents=True, exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2, ensure_ascii=False)


# --------------------------------------------------------------------
# Point d'entrée (test manuel)
# --------------------------------------------------------------------
if __name__ == "__main__":
    import os
    import sys
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    from logging_config import setup_logging
    setup_logging()

    HOST = os.environ.get("PA_HOST", "192.168.0.163")
    USERNAME = os.environ.get("PA_USERNAME", "admin")
    PASSWORD = os.environ.get("PA_PASSWORD")
    if not PASSWORD:
        print("[X] Variable d'environnement PA_PASSWORD non définie (voir .env / orchestrateur.py).")
        sys.exit(1)
    OUTPUT_FILE = "snapshots/etat_courant.json"

    print(f"[*] Connexion à {HOST} ...")
    connector = PaloAltoConnector(host=HOST)
    connector.authenticate(USERNAME, PASSWORD)
    print("[+] Authentification réussie, clé API récupérée.")

    rules = connector.get_security_rules()
    print(f"[+] {len(rules)} règle(s) de sécurité récupérée(s).")

    snapshot = build_state_snapshot(rules)
    save_snapshot(snapshot, OUTPUT_FILE)
    print(f"[+] Snapshot sauvegardé dans : {OUTPUT_FILE}")

    for r in rules:
        print(f"  - {r['name']} ({r['uuid']}) : {r['from_zone']} -> {r['to_zone']} = {r['action']}")
