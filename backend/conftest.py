"""
Fixtures partagées entre les fichiers de test.

Toutes les données ici sont fabriquées à la main (pas de connexion au
firewall, pas de dépendance à un état réel) - les tests doivent pouvoir
tourner sur n'importe quelle machine, y compris sans PA_PASSWORD ni
accès réseau.
"""

import pytest


def make_rule(name="test_rule", uuid="uuid-0001", from_zone=None, to_zone=None,
              source=None, destination=None, application=None, service=None,
              action="allow", disabled="no"):
    """Fabrique un dict de règle au même format que celui produit par
    connecteur_api._parse_rule_entry, pour ne pas dépendre du firewall."""
    return {
        "name": name,
        "uuid": uuid,
        "from_zone": from_zone or ["trust"],
        "to_zone": to_zone or ["untrust"],
        "source": source or ["any"],
        "destination": destination or ["any"],
        "application": application or ["any"],
        "service": service or ["any"],
        "action": action,
        "disabled": disabled,
    }


@pytest.fixture
def rule_factory():
    """Permet d'appeler make_rule(...) directement dans un test."""
    return make_rule


@pytest.fixture
def reference_snapshot():
    """Deux règles considérées comme 'normales'."""
    return {
        "timestamp": "2026-01-01T00:00:00",
        "rule_count": 2,
        "rules": [
            make_rule(name="web_out", uuid="uuid-web",
                      from_zone=["trust"], to_zone=["untrust"],
                      application=["ssl"], service=["service-https"], action="allow"),
            make_rule(name="block_all", uuid="uuid-block",
                      from_zone=["untrust"], to_zone=["trust"],
                      action="deny"),
        ],
    }


@pytest.fixture
def current_snapshot_identical(reference_snapshot):
    """Même contenu que la référence : aucun changement ne doit être détecté."""
    return {
        "timestamp": "2026-01-01T00:05:00",
        "rule_count": 2,
        "rules": [dict(r) for r in reference_snapshot["rules"]],
    }


@pytest.fixture
def current_snapshot_with_added_rule(reference_snapshot):
    """La référence + une règle RDP untrust->trust en plus (dangereuse)."""
    rules = [dict(r) for r in reference_snapshot["rules"]]
    rules.append(make_rule(
        name="rdp_ouverture", uuid="uuid-rdp",
        from_zone=["untrust"], to_zone=["trust"],
        application=["rdp"], service=["tcp-3389"], action="allow",
    ))
    return {"timestamp": "2026-01-01T01:00:00", "rule_count": 3, "rules": rules}


@pytest.fixture
def current_snapshot_with_removed_rule(reference_snapshot):
    """La référence sans 'block_all' : une règle de blocage a disparu."""
    rules = [dict(r) for r in reference_snapshot["rules"] if r["name"] != "block_all"]
    return {"timestamp": "2026-01-01T01:00:00", "rule_count": 1, "rules": rules}


@pytest.fixture
def current_snapshot_with_modified_rule(reference_snapshot):
    """'block_all' passe de deny à allow - changement de comportement critique."""
    rules = [dict(r) for r in reference_snapshot["rules"]]
    for r in rules:
        if r["name"] == "block_all":
            r["action"] = "allow"
    return {"timestamp": "2026-01-01T01:00:00", "rule_count": 2, "rules": rules}