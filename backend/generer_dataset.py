"""
Génération du jeu de données d'entraînement (F3b - préparation)
====================================================================
Génère un jeu de données synthétique de règles de pare-feu, labellisées
par niveau de risque, pour entraîner le modèle de scoring ML.

Pourquoi synthétique : il n'existe pas de dataset public de règles de
firewall labellisées par risque. On s'appuie donc sur des règles
métier de cybersécurité connues (ports sensibles, zones non fiables,
actions permissives) pour générer des exemples réalistes et bruités.
Ce choix est documenté et assumé dans le rapport - il ne s'agit pas
de prétendre que ce sont des données réelles.

Usage :
    python generer_dataset.py

NOTE (correctif) : la génération des IP "source malveillante" pioche
désormais dans les réseaux réellement chargés par threat_intel.py
(load_malicious_networks(), càd le cache téléchargé ou, à défaut,
SAMPLE_FALLBACK) plutôt que dans SAMPLE_FALLBACK codé en dur. Avant ce
correctif, generer_dataset.py et is_malicious_ip() utilisaient deux
sources différentes (SAMPLE_FALLBACK vs cache réel téléchargé), ce qui
faisait que quasiment aucune IP générée comme "malveillante" n'était
reconnue comme telle au moment du scoring (0/500 dans nos tests).

NOTE (renforcement manuel) : le cas "trafic web sortant normal"
(trust -> untrust, allow, source ET destination "any", service web)
est structurellement rare en génération purement aléatoire (5-6
exemples sur 4000-10000), car il nécessite le croisement de plusieurs
conditions peu fréquentes simultanément. Un sur-échantillonnage du
tirage de `service` seul s'est révélé insuffisant (l'effet se dilue à
travers les autres conditions cumulées). On ajoute donc un petit lot
de cas construits directement dans cette configuration précise, en
complément de la génération aléatoire - choix assumé et documenté
plutôt que dissimulé (cf. rapport, section limites/data augmentation).
"""

import random
import ipaddress
import pandas as pd
from pathlib import Path

from threat_intel import is_malicious_ip, load_malicious_networks
from actifs_sensibles import is_sensitive_destination, SENSITIVE_NETWORKS_RAW

random.seed(42)

# Échantillons d'IP utilisés pour générer des règles réalistes :
# certaines tirées des plages malveillantes réellement chargées par
# threat_intel.py, certaines tirées des actifs sensibles, certaines
# "propres"/aléatoires.
def _sample_ip_from_network(net_str: str) -> str:
    net = ipaddress.ip_network(net_str, strict=False)
    # tire une IP hôte à l'intérieur du réseau
    hosts = list(net.hosts()) if net.num_addresses > 1 else [net.network_address]
    return str(random.choice(hosts[:254])) if hosts else str(net.network_address)


def random_clean_public_ip() -> str:
    return f"{random.randint(20, 200)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def random_source_ip() -> tuple[str, bool]:
    """Retourne (ip_ou_any, est_ip_litterale). ~15% de chance de tirer
    une IP dans une plage malveillante connue pour enrichir le dataset.

    Correctif : on pioche désormais dans load_malicious_networks(), la
    même source que celle utilisée par is_malicious_ip() pour vérifier,
    afin que génération et vérification soient cohérentes."""
    roll = random.random()
    if roll < 0.5:
        return "any", False
    if roll < 0.65:
        malicious_networks = load_malicious_networks()
        chosen_net = random.choice(malicious_networks)
        return _sample_ip_from_network(str(chosen_net)), True
    return random_clean_public_ip(), True


def random_destination_ip() -> tuple[str, bool]:
    """~20% de chance de cibler un actif sensible connu."""
    roll = random.random()
    if roll < 0.5:
        return "any", False
    if roll < 0.70:
        sensitive_net = random.choice(SENSITIVE_NETWORKS_RAW)
        return _sample_ip_from_network(sensitive_net), True
    return f"172.20.{random.randint(0,255)}.{random.randint(1,254)}", True

ZONES = ["trust", "untrust", "dmz"]
ACTIONS = ["allow", "deny"]

# Services/ports classés par sensibilité (uplift de risque si exposés
# depuis une zone non fiable)
SENSITIVE_SERVICES = ["tcp-3389", "tcp-22", "tcp-23", "tcp-445", "tcp-3306", "tcp-1433"]
WEB_SERVICES = ["service-http", "service-https"]
OTHER_SERVICES = ["any", "tcp-53", "tcp-25"]
ALL_SERVICES = SENSITIVE_SERVICES + WEB_SERVICES + OTHER_SERVICES

APPLICATIONS = ["any", "web-browsing", "ssl", "ssh", "rdp", "telnet",
                "ftp", "smb", "dns", "ping", "ms-sql-db"]

SENSITIVE_APPS = {"rdp", "ssh", "telnet", "smb", "ftp", "ms-sql-db"}


SEVERITY_ORDER = ["FAIBLE", "MOYENNE", "ELEVEE", "CRITIQUE"]


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.index(a) >= SEVERITY_ORDER.index(b) else b


def compute_ground_truth_label(rule: dict) -> str:
    """Règles métier utilisées pour générer les labels du jeu de données
    synthétique (sert de vérité terrain pour l'entraînement).

    Combine 3 sources de risque :
      1. Zones/action/service/application (logique originale)
      2. IP source connue comme malveillante (threat intelligence)
      3. Destination correspondant à un actif sensible, avec des
         conditions trop permissives (source/service "any", action allow)
    """

    if rule["action"] == "deny":
        base_label = "FAIBLE"
    elif rule["disabled"] == "yes":
        base_label = "FAIBLE"
    else:
        from_untrusted = rule["from_zone"] == "untrust"
        to_trusted = rule["to_zone"] in ("trust", "dmz")

        is_sensitive_service = rule["service"] in SENSITIVE_SERVICES
        is_sensitive_app = rule["application"] in SENSITIVE_APPS
        is_any_service = rule["service"] == "any"
        is_any_app = rule["application"] == "any"

        if from_untrusted and to_trusted:
            if is_sensitive_service or is_sensitive_app or (is_any_service and is_any_app):
                base_label = "CRITIQUE"
            elif rule["service"] in WEB_SERVICES:
                base_label = "ELEVEE"
            else:
                base_label = "ELEVEE"
        elif not from_untrusted and not to_trusted:
            base_label = "MOYENNE" if (is_sensitive_service or is_sensitive_app) else "FAIBLE"
        else:
            base_label = "MOYENNE" if (is_sensitive_service or is_sensitive_app) else "FAIBLE"

    # --- Surcouche Threat Intelligence : IP source malveillante ---
    if rule["action"] == "allow" and rule["disabled"] == "no" and rule.get("source_ip_malicious"):
        base_label = _max_severity(base_label, "CRITIQUE")

    # --- Surcouche Actifs sensibles : destination critique + règle permissive ---
    if rule["action"] == "allow" and rule["disabled"] == "no" and rule.get("destination_is_sensitive"):
        permissive = (rule["source_any"] == 1) or (rule["service"] == "any") or (rule["application"] == "any")
        if permissive:
            base_label = _max_severity(base_label, "CRITIQUE")
        else:
            base_label = _max_severity(base_label, "ELEVEE")

    return base_label


def generate_random_rule() -> dict:
    from_zone = random.choice(ZONES)
    to_zone = random.choice(ZONES)
    action = random.choices(ACTIONS, weights=[0.7, 0.3])[0]  # + de règles "allow" en pratique
    service = random.choice(ALL_SERVICES)
    application = random.choice(APPLICATIONS)
    disabled = random.choices(["no", "yes"], weights=[0.9, 0.1])[0]

    source_ip, source_is_literal = random_source_ip()
    destination_ip, destination_is_literal = random_destination_ip()

    source_any = 1 if source_ip == "any" else 0
    destination_any = 1 if destination_ip == "any" else 0

    source_ip_malicious = is_malicious_ip(source_ip) if source_is_literal else False
    destination_is_sensitive = is_sensitive_destination(destination_ip) if destination_is_literal else False

    return {
        "from_zone": from_zone,
        "to_zone": to_zone,
        "action": action,
        "service": service,
        "application": application,
        "disabled": disabled,
        "source_any": source_any,
        "destination_any": destination_any,
        "source_ip_malicious": source_ip_malicious,
        "destination_is_sensitive": destination_is_sensitive,
    }


def generate_dataset(n_samples: int = 1200) -> pd.DataFrame:
    rows = []
    for _ in range(n_samples):
        rule = generate_random_rule()
        label = compute_ground_truth_label(rule)
        rule["risk_label"] = label
        rows.append(rule)
    return pd.DataFrame(rows)


def generate_manual_cases(n_cases: int = 80) -> list[dict]:
    """Cas ajoutés manuellement pour renforcer une combinaison rare mais
    importante, sous-représentée par la génération purement aléatoire :
    trafic web sortant normal (trust -> untrust, allow, source ET
    destination "any", service web). Seulement 5-6 exemples de ce cas
    précis apparaissaient sur 4000-10000 lignes générées aléatoirement,
    ce qui laissait le modèle hésiter entre FAIBLE et MOYENNE sur ce cas
    pourtant censé être clairement FAIBLE.

    Le volume (80) est choisi pour rester une correction ciblée : assez
    pour influencer la frontière de décision du modèle, assez peu pour
    ne pas dominer artificiellement le dataset ni fausser la répartition
    globale des classes.
    """
    cases = []
    for _ in range(n_cases):
        service = random.choice(WEB_SERVICES)
        application = random.choice(["web-browsing", "ssl"])
        rule = {
            "from_zone": "trust",
            "to_zone": "untrust",
            "action": "allow",
            "service": service,
            "application": application,
            "disabled": "no",
            "source_any": 1,
            "destination_any": 1,
            "source_ip_malicious": False,
            "destination_is_sensitive": False,
        }
        label = compute_ground_truth_label(rule)
        rule["risk_label"] = label
        cases.append(rule)
    return cases


if __name__ == "__main__":
    df = generate_dataset(n_samples=10000)

    # Renforcement manuel de cas rares mais importants (documenté,
    # cf. docstring de generate_manual_cases)
    manual_cases = generate_manual_cases(n_cases=80)
    df_manual = pd.DataFrame(manual_cases)
    df = pd.concat([df, df_manual], ignore_index=True)

    output_path = "datasets/firewall_rules_dataset.csv"
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)

    print(f"[+] Dataset généré : {len(df)} règles -> {output_path}")
    print(f"    dont {len(manual_cases)} cas manuels ajoutés (web trust->untrust, any/any)")
    print("\nRépartition des labels de risque :")
    print(df["risk_label"].value_counts())
    print("\nRépartition source_ip_malicious :")
    print(df["source_ip_malicious"].value_counts())