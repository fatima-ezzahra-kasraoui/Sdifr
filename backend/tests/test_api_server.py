"""
Tests de la couche "glue" de dashboard_live.py : parsing du formulaire
du twin, et l'enchaînement F3a+F3b recalculé en direct.

Les appels au modèle ML réel (score_rule, compute_severity_ml) sont
remplacés par des doublures (monkeypatch) : ces tests vérifient la
LOGIQUE D'ASSEMBLAGE du dashboard (tri, structure du JSON renvoyé,
gestion d'erreur), pas la qualité des prédictions ML elle-même - ça,
c'est le rôle de test_scoring_ml.py.
"""

import pytest

import api_server as dashboard_live
from moteur_comparaison import ChangeType


class TestSplitList:
    def test_empty_string_defaults_to_any(self):
        assert dashboard_live._split_list("") == ["any"]

    def test_whitespace_only_defaults_to_any(self):
        assert dashboard_live._split_list("   ") == ["any"]

    def test_single_value(self):
        assert dashboard_live._split_list("untrust") == ["untrust"]

    def test_comma_separated_values_are_trimmed(self):
        assert dashboard_live._split_list("untrust,  dmz ,trust") == ["untrust", "dmz", "trust"]


class TestBuildRuleFromForm:
    def test_builds_expected_rule_dict(self):
        fields = {
            "name": "test_rdp", "action": "allow",
            "from_zone": "untrust", "to_zone": "trust",
            "source": "any", "destination": "10.0.0.5",
            "application": "rdp", "service": "tcp-3389",
        }
        rule = dashboard_live.build_rule_from_form(fields)
        assert rule["name"] == "test_rdp"
        assert rule["from_zone"] == ["untrust"]
        assert rule["destination"] == ["10.0.0.5"]
        assert rule["disabled"] == "no"

    def test_missing_name_raises_value_error(self):
        with pytest.raises(ValueError):
            dashboard_live.build_rule_from_form({"action": "allow"})

    def test_blank_name_raises_value_error(self):
        with pytest.raises(ValueError):
            dashboard_live.build_rule_from_form({"name": "   "})

    def test_missing_optional_fields_default_to_any(self):
        rule = dashboard_live.build_rule_from_form({"name": "minimal"})
        assert rule["from_zone"] == ["untrust"]  # défaut du formulaire, pas de _split_list
        assert rule["source"] == ["any"]
        assert rule["action"] == "allow"

    def test_disabled_checkbox_true_sets_disabled_yes(self):
        rule = dashboard_live.build_rule_from_form({"name": "r", "disabled": True})
        assert rule["disabled"] == "yes"


class TestScoreReferenceRules:
    def test_scores_every_rule_and_sorts_by_severity(self, monkeypatch, reference_snapshot):
        # Doublure : la 1ère règle (web_out) sera FAIBLE, la 2e
        # (block_all) sera CRITIQUE - on vérifie que le tri met
        # CRITIQUE en premier, peu importe l'ordre d'entrée.
        fake_results = {
            "web_out": {"predicted_risk": "FAIBLE", "confidence": 0.9, "probabilities": {}},
            "block_all": {"predicted_risk": "CRITIQUE", "confidence": 0.8, "probabilities": {}},
        }
        monkeypatch.setattr(dashboard_live, "score_rule",
                             lambda rule: fake_results[rule["name"]])

        scored = dashboard_live.score_reference_rules(reference_snapshot)

        assert len(scored) == 2
        assert scored[0]["name"] == "block_all"
        assert scored[0]["severity_predite"] == "CRITIQUE"
        assert scored[1]["name"] == "web_out"

    def test_scoring_failure_is_captured_not_raised(self, monkeypatch, reference_snapshot):
        # Si le modèle est absent ou plante sur une règle, le dashboard
        # doit rester utilisable (afficher ERREUR pour cette règle),
        # jamais faire planter toute la page.
        def boom(rule):
            raise RuntimeError("modèle indisponible")
        monkeypatch.setattr(dashboard_live, "score_rule", boom)

        scored = dashboard_live.score_reference_rules(reference_snapshot)

        assert len(scored) == 2
        assert all(r["severity_predite"] == "ERREUR" for r in scored)
        assert all("error" in r for r in scored)


class TestComputeChangesWithScores:
    def test_added_rule_is_scored_and_returned(self, monkeypatch, reference_snapshot,
                                                current_snapshot_with_added_rule):
        monkeypatch.setattr(
            dashboard_live, "compute_severity_ml",
            lambda event: ("CRITIQUE", {"confidence": 0.9, "scoring_method": "ml"}),
        )

        changes = dashboard_live.compute_changes_with_scores(
            reference_snapshot, current_snapshot_with_added_rule
        )

        assert len(changes) == 1
        assert changes[0]["type"] == "RULE_ADDED"
        assert changes[0]["rule_name"] == "rdp_ouverture"
        assert changes[0]["severity_predite"] == "CRITIQUE"
        assert changes[0]["confidence"] == 0.9

    def test_no_changes_returns_empty_list(self, monkeypatch, reference_snapshot,
                                            current_snapshot_identical):
        monkeypatch.setattr(dashboard_live, "compute_severity_ml",
                             lambda event: ("FAIBLE", {}))
        changes = dashboard_live.compute_changes_with_scores(
            reference_snapshot, current_snapshot_identical
        )
        assert changes == []

    def test_alerts_filter_keeps_only_elevee_and_critique(self, monkeypatch, reference_snapshot):
        # Simule 3 règles ajoutées, scorées différemment, et vérifie
        # que la logique de filtrage des alertes (dans gather_data)
        # ne garde bien que ELEVEE/CRITIQUE - cœur de la demande
        # "si score elevee ou critique, une alerte s'affiche".
        rules = [dict(r) for r in reference_snapshot["rules"]]
        for name, uid in [("r_faible", "u1"), ("r_moyenne", "u2"), ("r_critique", "u3")]:
            rules.append({
                "name": name, "uuid": uid, "from_zone": ["untrust"], "to_zone": ["trust"],
                "source": ["any"], "destination": ["any"], "application": ["any"],
                "service": ["any"], "action": "allow", "disabled": "no",
            })
        current = {"timestamp": "t", "rule_count": len(rules), "rules": rules}

        severities = {"u1": "FAIBLE", "u2": "MOYENNE", "u3": "CRITIQUE"}

        def fake_severity_ml(event):
            return severities[event["uuid"]], {"confidence": 0.5}
        monkeypatch.setattr(dashboard_live, "compute_severity_ml", fake_severity_ml)

        changes = dashboard_live.compute_changes_with_scores(reference_snapshot, current)
        alerts = [c for c in changes if c["severity_predite"] in dashboard_live.ALERT_SEVERITIES]

        assert len(changes) == 3
        assert len(alerts) == 1
        assert alerts[0]["rule_name"] == "r_critique"