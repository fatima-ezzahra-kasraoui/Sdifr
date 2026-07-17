"""
Threat Intelligence - Détection d'IP malveillantes connues
================================================================
Charge une liste d'adresses IP/réseaux connus comme malveillants
(botnets, C2, IPs abusives) à partir de flux publics de threat
intelligence, et fournit une fonction pour vérifier si une IP
donnée y figure.

Sources publiques utilisées (flux ouverts, largement utilisés en
cybersécurité défensive) :
  - Feodo Tracker (abuse.ch)   : https://feodotracker.abuse.ch/downloads/ipblocklist.txt
  - FireHOL level1 (agrégat)  : https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset

En l'absence de connexion Internet (environnement de lab isolé), un
petit échantillon local de démonstration est utilisé à la place -
clairement identifié comme tel, pas comme un flux réel exhaustif.

Usage :
    python threat_intel.py            # télécharge/rafraîchit la liste
"""

import ipaddress
import requests
from pathlib import Path
from datetime import datetime
import logging

logger = logging.getLogger(__name__)

CACHE_FILE = "threat_intel/malicious_ips_cache.txt"

SOURCES = {
    "feodo_tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "firehol_level1": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
}

# Échantillon de démonstration utilisé UNIQUEMENT si aucune source
# publique n'est accessible (lab hors ligne). Ce ne sont que des
# exemples illustratifs, pas un flux de threat intel réel à jour.
SAMPLE_FALLBACK = [
    "185.220.101.0/24",   # plage Tor exit-node fréquemment associée à des abus
    "45.155.205.0/24",
    "194.165.16.0/24",
    "91.219.236.0/24",
]

_malicious_networks_cache = None


def _parse_feed(text: str) -> list[str]:
    """Extrait les IP/réseaux d'un flux texte brut (ignore commentaires
    et lignes vides)."""
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        entries.append(line.split()[0])  # certains flux ont des colonnes supplémentaires
    return entries


def download_threat_intel() -> list[str]:
    """Tente de télécharger les flux publics ; retourne la liste brute
    d'entrées IP/CIDR récupérées (vide si aucune source accessible)."""
    all_entries = []
    for name, url in SOURCES.items():
        try:
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            entries = _parse_feed(resp.text)
            all_entries.extend(entries)
            print(f"[+] {name} : {len(entries)} entrée(s) récupérée(s).")
        except Exception as e:
            print(f"[!] {name} inaccessible ({e}), ignoré.")
    return all_entries


def _to_networks(entries: list[str]) -> list[ipaddress.ip_network]:
    networks = []
    for entry in entries:
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue  # entrée mal formée, ignorée
    return networks


def refresh_cache() -> int:  # noqa: D401 - voir docstring ci-dessous
    """Rafraîchit le cache local à partir des sources publiques.
    Retourne le nombre d'entrées valides sauvegardées."""
    entries = download_threat_intel()

    if not entries:
        print("[!] Aucune source accessible - utilisation de l'échantillon de démonstration.")
        entries = SAMPLE_FALLBACK

    networks = _to_networks(entries)

    Path(CACHE_FILE).parent.mkdir(parents=True, exist_ok=True)
    with open(CACHE_FILE, "w", encoding="utf-8") as f:
        f.write(f"# Cache généré le {datetime.now().isoformat()}\n")
        for net in networks:
            f.write(f"{net}\n")

    logger.info("Cache threat intel rafraichi : %d reseau(x)/IP.", len(networks))
    return len(networks)


def load_malicious_networks() -> list[ipaddress.ip_network]:
    """Charge la liste des réseaux malveillants depuis le cache local ;
    le télécharge d'abord s'il n'existe pas encore."""
    global _malicious_networks_cache
    if _malicious_networks_cache is not None:
        return _malicious_networks_cache

    if not Path(CACHE_FILE).exists():
        refresh_cache()

    networks = []
    with open(CACHE_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                networks.append(ipaddress.ip_network(line, strict=False))
            except ValueError:
                continue

    _malicious_networks_cache = networks
    return networks


def is_malicious_ip(ip_str: str) -> bool:
    """Vérifie si une IP (ou une chaîne non-IP, ex: 'any') correspond
    à une entrée connue comme malveillante."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False  # pas une IP littérale (ex: "any", nom d'objet Palo Alto)

    for network in load_malicious_networks():
        if ip in network:
            return True
    return False


if __name__ == "__main__":
    count = refresh_cache()
    print(f"\n[+] {count} réseau(x)/IP malveillant(e)(s) en cache : {CACHE_FILE}")

    # Petits tests de démonstration
    test_ips = ["185.220.101.5", "8.8.8.8", "192.168.1.10"]
    for ip in test_ips:
        result = is_malicious_ip(ip)
        print(f"  {ip} -> {'MALVEILLANTE' if result else 'inconnue/propre'}")