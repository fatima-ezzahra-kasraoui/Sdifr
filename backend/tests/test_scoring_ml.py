"""
Tests du moteur de scoring ML (F3b) - scoring_ml.py

Contrairement aux autres fichiers de test, celui-ci a besoin du modèle
entraîné (models/scoring_model.joblib + encoders.joblib) pour
fonctionner - rule_to_features() et score_rule() chargent ces
artefacts. Si le modèle n'a pas encore été entraîné sur la machine qui
exécute les tests, ces tests sont marqués "skipped" plutôt qu'en échec
(voir skip_if_no_model ci-dessous) : c'est un pré-requis d'environnement,
pas un bug du code.

Pour générer le modèle avant de lancer ces tests :
    python generer_dataset.py
    python entrainer_modele.py
"""

from pathlib import Path

import pytest

from scoring_ml import score_rule, rule_to_features, MODEL_PATH, ENCODERS_PATH

skip_if_no_model = pytest.mark.skipif(
    not (Path(MODEL_PATH).exists() and Path(ENCODERS_PATH).exists()),
    reason="Modèle non entraîné sur cette machine (voir docstring du fichier).",
)

VALID_LABELS = {"FAIBLE", "MOYENNE", "ELEVEE", "CRITIQUE"}


@skip_if_no_model
class TestScoreRule:
    def test_returns_a_known_severity_label(self, rule_factory):
        result = score_rule(rule_factory())
        assert result["predicted_risk"] in VALID_LABELS

    def test_confidence_is_a_probability(self, rule_factory):
        result = score_rule(rule_factory())
        assert 0.0 <= result["confidence"] <= 1.0

    def test_probabilities_sum_to_approximately_one(self, rule_factory):
        result = score_rule(rule_factory())
        assert sum(result["probabilities"].values()) == pytest.approx(1.0, abs=1e-6)

    def test_rdp_from_untrust_scores_higher_than_deny_rule(self, rule_factory):
        # Ne teste pas un label exact (le modèle peut évoluer avec le
        # dataset), mais l'ordre relatif attendu : un flux RDP ouvert
        # depuis l'extérieur doit être jugé au moins aussi risqué qu'une
        # règle de blocage pure. C'est la propriété qui doit rester
        # vraie quel que soit le ré-entraînement du modèle.
        dangerous = rule_factory(
            from_zone=["untrust"], to_zone=["trust"],
            application=["rdp"], service=["tcp-3389"], action="allow",
        )
        safe = rule_factory(from_zone=["untrust"], to_zone=["trust"], action="deny")

        severity_order = {"FAIBLE": 0, "MOYENNE": 1, "ELEVEE": 2, "CRITIQUE": 3}
        dangerous_score = severity_order[score_rule(dangerous)["predicted_risk"]]
        safe_score = severity_order[score_rule(safe)["predicted_risk"]]
        assert dangerous_score >= safe_score

    def test_unknown_categorical_value_does_not_crash(self, rule_factory):
        # _safe_encode() doit retomber sur un code par défaut plutôt que
        # de lever une exception face à un service/application jamais
        # vu à l'entraînement (garantie de robustesse du système face à
        # une vraie rulebase, plus variée que le dataset synthétique).
        rule = rule_factory(service=["service-jamais-vue-a-l-entrainement"])
        result = score_rule(rule)
        assert result["predicted_risk"] in VALID_LABELS


@skip_if_no_model
class TestRuleToFeatures:
    def test_output_has_expected_columns(self, rule_factory):
        df = rule_to_features(rule_factory())
        expected = {"from_zone", "to_zone", "action", "service", "application",
                    "disabled", "source_any", "destination_any",
                    "source_ip_malicious", "destination_is_sensitive"}
        assert set(df.columns) == expected
        assert len(df) == 1

    def test_source_any_flag_reflects_rule(self, rule_factory):
        rule_any = rule_factory(source=["any"])
        rule_specific = rule_factory(source=["10.0.0.5"])
        assert rule_to_features(rule_any)["source_any"].iloc[0] == 1
        assert rule_to_features(rule_specific)["source_any"].iloc[0] == 0