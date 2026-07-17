"""
Tests du gestionnaire d'alertes (F4) - gestionnaire_alertes.py

compute_severity() est le repli manuel (utilisé quand le ML n'est pas
disponible, ou pour RULE_MODIFIED/RULE_REMOVED qu'il ne couvre pas
encore) : ce sont ces règles-là qui sont testées ici, sans dépendre du
modèle ML ni d'aucun fichier sur disque.
"""

from moteur_comparaison import ChangeType
from gestionnaire_alertes import compute_severity, format_alert, _event_signature


def added_event(from_zone, to_zone, action, uuid="uuid-1", rule_name="r"):
    return {
        "type": ChangeType.ADDED,
        "rule_name": rule_name,
        "uuid": uuid,
        "details": {"from_zone": from_zone, "to_zone": to_zone, "action": action},
        "detected_at": "2026-01-01T00:00:00",
    }


class TestComputeSeverityRuleAdded:
    def test_allow_from_untrusted_to_trusted_is_critique(self):
        # Cas emblématique : accès autorisé depuis internet vers
        # l'intérieur - c'est le scénario "backdoor" du projet.
        event = added_event(["untrust"], ["trust"], "allow")
        assert compute_severity(event) == "CRITIQUE"

    def test_allow_between_trusted_zones_is_elevee(self):
        event = added_event(["trust"], ["dmz"], "allow")
        assert compute_severity(event) == "ELEVEE"

    def test_deny_rule_added_is_moyenne(self):
        event = added_event(["untrust"], ["trust"], "deny")
        assert compute_severity(event) == "MOYENNE"

    def test_outside_and_internet_count_as_untrusted(self):
        # UNTRUSTED_ZONES = {"untrust", "outside", "internet"}
        for zone in ("untrust", "outside", "internet"):
            event = added_event([zone], ["trust"], "allow")
            assert compute_severity(event) == "CRITIQUE", f"zone={zone}"

    def test_inside_and_dmz_count_as_trusted(self):
        for zone in ("trust", "inside", "dmz"):
            event = added_event(["untrust"], [zone], "allow")
            assert compute_severity(event) == "CRITIQUE", f"zone={zone}"


class TestComputeSeverityRuleModified:
    def test_deny_to_allow_is_critique(self):
        event = {
            "type": ChangeType.MODIFIED, "rule_name": "r", "uuid": "u",
            "changes": {"action": {"avant": "deny", "apres": "allow"}},
        }
        assert compute_severity(event) == "CRITIQUE"

    def test_rule_reenabled_is_elevee(self):
        event = {
            "type": ChangeType.MODIFIED, "rule_name": "r", "uuid": "u",
            "changes": {"disabled": {"avant": "yes", "apres": "no"}},
        }
        assert compute_severity(event) == "ELEVEE"

    def test_unrelated_field_change_is_moyenne(self):
        event = {
            "type": ChangeType.MODIFIED, "rule_name": "r", "uuid": "u",
            "changes": {"service": {"avant": ["any"], "apres": ["tcp-22"]}},
        }
        assert compute_severity(event) == "MOYENNE"


class TestComputeSeverityRuleRemoved:
    def test_removed_rule_is_elevee(self):
        event = {"type": ChangeType.REMOVED, "rule_name": "block_all", "uuid": "u"}
        assert compute_severity(event) == "ELEVEE"


class TestFormatAlert:
    def test_includes_severity_and_identifying_fields(self, monkeypatch):
        # On isole ce test du modèle ML réel : format_alert() appelle
        # compute_severity_ml(), qui retombe sur compute_severity() pour
        # tout ce qui n'est pas RULE_ADDED - donc un événement REMOVED
        # suffit à tester le formatage sans dépendre du modèle.
        event = {
            "type": ChangeType.REMOVED, "rule_name": "block_all",
            "uuid": "u-1", "detected_at": "2026-01-01T00:00:00",
        }
        alert = format_alert(event)
        assert alert["severity"] == "ELEVEE"
        assert alert["type"] == "RULE_REMOVED"
        assert alert["rule_name"] == "block_all"
        assert alert["uuid"] == "u-1"


class TestEventSignature:
    def test_same_event_has_same_signature(self):
        event = {"type": ChangeType.ADDED, "uuid": "u-1", "changes": {}}
        assert _event_signature(event) == _event_signature(dict(event))

    def test_different_uuid_changes_signature(self):
        e1 = {"type": ChangeType.ADDED, "uuid": "u-1", "changes": {}}
        e2 = {"type": ChangeType.ADDED, "uuid": "u-2", "changes": {}}
        assert _event_signature(e1) != _event_signature(e2)

    def test_different_modification_content_changes_signature(self):
        # Deux MODIFIED sur la même règle mais avec un contenu de
        # changement différent doivent être traités comme deux
        # alertes distinctes (une nouvelle modif = une nouvelle alerte
        # légitime, pas un doublon à supprimer par la dédup).
        e1 = {"type": ChangeType.MODIFIED, "uuid": "u-1",
              "changes": {"action": {"avant": "deny", "apres": "allow"}}}
        e2 = {"type": ChangeType.MODIFIED, "uuid": "u-1",
              "changes": {"action": {"avant": "allow", "apres": "deny"}}}
        assert _event_signature(e1) != _event_signature(e2)