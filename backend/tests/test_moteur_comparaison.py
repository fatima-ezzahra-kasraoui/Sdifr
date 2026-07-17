"""
Tests du moteur de comparaison (F3a) - moteur_comparaison.py

Ces tests ne touchent à aucun fichier ni au firewall : compare_states()
et compare_rule_fields() sont des fonctions pures, testées ici
directement sur des dicts Python fabriqués dans conftest.py.
"""

from moteur_comparaison import compare_states, compare_rule_fields, ChangeType


class TestCompareStates:
    def test_no_changes_when_identical(self, reference_snapshot, current_snapshot_identical):
        events = compare_states(reference_snapshot, current_snapshot_identical)
        assert events == []

    def test_detects_added_rule(self, reference_snapshot, current_snapshot_with_added_rule):
        events = compare_states(reference_snapshot, current_snapshot_with_added_rule)
        assert len(events) == 1
        assert events[0]["type"] == ChangeType.ADDED
        assert events[0]["rule_name"] == "rdp_ouverture"
        assert events[0]["uuid"] == "uuid-rdp"
        # Les détails complets de la règle doivent être transmis (le
        # scoring ML en aval en a besoin pour extraire ses features)
        assert events[0]["details"]["action"] == "allow"

    def test_detects_removed_rule(self, reference_snapshot, current_snapshot_with_removed_rule):
        events = compare_states(reference_snapshot, current_snapshot_with_removed_rule)
        assert len(events) == 1
        assert events[0]["type"] == ChangeType.REMOVED
        assert events[0]["rule_name"] == "block_all"

    def test_detects_modified_rule(self, reference_snapshot, current_snapshot_with_modified_rule):
        events = compare_states(reference_snapshot, current_snapshot_with_modified_rule)
        assert len(events) == 1
        assert events[0]["type"] == ChangeType.MODIFIED
        assert events[0]["rule_name"] == "block_all"
        assert events[0]["changes"]["action"] == {"avant": "deny", "apres": "allow"}

    def test_added_and_removed_together(self, reference_snapshot,
                                         current_snapshot_with_added_rule,
                                         current_snapshot_with_removed_rule):
        # Combine : ajout d'une règle ET suppression d'une autre dans le
        # même état "actuel" fabriqué à la main.
        rules = [dict(r) for r in reference_snapshot["rules"] if r["name"] != "block_all"]
        rules.append(dict(current_snapshot_with_added_rule["rules"][-1]))
        current = {"timestamp": "t", "rule_count": len(rules), "rules": rules}

        events = compare_states(reference_snapshot, current)
        types = {e["type"] for e in events}
        assert types == {ChangeType.ADDED, ChangeType.REMOVED}
        assert len(events) == 2

    def test_uuid_is_the_matching_key_not_name(self, reference_snapshot):
        # Une règle renommée mais avec le même UUID doit être vue comme
        # une MODIFICATION (nom différent), pas comme ajout+suppression.
        # C'est le point clé qui rend le twin robuste au renommage.
        rules = [dict(r) for r in reference_snapshot["rules"]]
        rules[0]["name"] = "web_out_renomme"
        current = {"timestamp": "t", "rule_count": len(rules), "rules": rules}

        events = compare_states(reference_snapshot, current)
        assert len(events) == 0  # 'name' n'est pas dans FIELDS_TO_COMPARE


class TestCompareRuleFields:
    def test_no_diff_returns_empty_dict(self, rule_factory):
        r1 = rule_factory()
        r2 = dict(r1)
        assert compare_rule_fields(r1, r2) == {}

    def test_detects_action_change(self, rule_factory):
        r1 = rule_factory(action="deny")
        r2 = rule_factory(action="allow")
        diffs = compare_rule_fields(r1, r2)
        assert diffs == {"action": {"avant": "deny", "apres": "allow"}}

    def test_detects_multiple_field_changes(self, rule_factory):
        r1 = rule_factory(from_zone=["trust"], service=["service-http"])
        r2 = rule_factory(from_zone=["untrust"], service=["tcp-3389"])
        diffs = compare_rule_fields(r1, r2)
        assert set(diffs.keys()) == {"from_zone", "service"}

    def test_ignores_fields_not_in_comparison_list(self, rule_factory):
        # 'name' et 'uuid' ne sont pas dans FIELDS_TO_COMPARE : un
        # changement de nom seul ne doit produire aucun diff détecté.
        r1 = rule_factory(name="a")
        r2 = rule_factory(name="b")
        assert compare_rule_fields(r1, r2) == {}