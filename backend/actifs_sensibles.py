"""
Actifs sensibles internes
============================
Liste des adresses/réseaux internes considérés comme critiques
(serveurs d'administration, bases de données, contrôleurs de
domaine...). À adapter précisément à l'organisation cible.

Une règle qui autorise un accès trop permissif (source "any", service
"any" ou sensible) vers l'une de ces adresses est considérée comme
un risque élevé, même si l'IP source n'est pas connue comme
malveillante.
"""

import ipaddress

# ⚠️ Exemple pour le lab - à remplacer par les vraies adresses de
# l'infrastructure surveillée (serveurs critiques, subnet admin...).
SENSITIVE_NETWORKS_RAW = [
    "192.168.0.163/32",   # ex : l'interface de management du firewall lui-même
    "10.0.0.0/24",        # ex : subnet des serveurs d'administration
    "172.16.50.0/24",     # ex : subnet base de données / actifs critiques
]

_sensitive_networks_cache = None


def load_sensitive_networks() -> list[ipaddress.ip_network]:
    global _sensitive_networks_cache
    if _sensitive_networks_cache is None:
        _sensitive_networks_cache = [
            ipaddress.ip_network(n, strict=False) for n in SENSITIVE_NETWORKS_RAW
        ]
    return _sensitive_networks_cache


def is_sensitive_destination(ip_str: str) -> bool:
    """Vérifie si une IP littérale correspond à un actif sensible connu."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False  # "any" ou nom d'objet, pas une IP littérale

    return any(ip in net for net in load_sensitive_networks())


if __name__ == "__main__":
    tests = ["192.168.0.163", "10.0.0.5", "1.2.3.4"]
    for ip in tests:
        print(f"  {ip} -> {'SENSIBLE' if is_sensitive_destination(ip) else 'standard'}")