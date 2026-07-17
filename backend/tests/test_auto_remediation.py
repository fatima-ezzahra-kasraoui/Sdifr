"""
Tests d'auto_remediation.py (F5) - piste d'amélioration §3.
should_remediate() et la logique de remédiation sont "les parties les
plus critiques du système" (le rapport le souligne explicitement) :
elles décident si une règle est supprimée automatiquement.
"""

import json
import pytest

import auto_remediation as ar


class TestShouldRemediate:
    def test_critical_added_rule_triggers(self):
        alert = {"type": "RULE_ADDED", "rule_name": "backdoor", "severity": "CRITIQUE"}
        assert ar.should_remediate(alert) is True

    def test_non_added_event_never_triggers_even_if_critical(self):
        """Garde-fou explicite : RULE_MODIFIED/RULE_REMOVED ne déclenchent
        jamais de remédiation automatique, même en sévérité CRITIQUE."""
        for event_type in ("RULE_MODIFIED", "RULE_REMOVED"):
            alert = {"type": event_type, "rule_name": "x", "severity": "CRITIQUE"}
            assert ar.should_remediate(alert) is False

    def test_low_severity_added_rule_does_not_trigger(self):
        alert = {"type": "RULE_ADDED", "rule_name": "web_normal", "severity": "FAIBLE"}
        assert ar.should_remediate(alert) is False

    def test_name_keyword_triggers_even_at_moderate_severity(self):
        alert = {"type": "RULE_ADDED", "rule_name": "regle_test_critique", "severity": "MOYENNE"}
        assert ar.should_remediate(alert) is True

    def test_name_matching_is_case_insensitive(self):
        alert = {"type": "RULE_ADDED", "rule_name": "ACCES_CRITIQUE_TEST", "severity": "FAIBLE"}
        assert ar.should_remediate(alert) is True


class TestRemediateAlertDryRun:
    def test_dry_run_never_calls_connector(self):
        """Garde-fou : en dry_run=True (défaut), aucune requête HTTP ne
        doit être déclenchée - on vérifie qu'aucun connecteur n'est
        nécessaire (None accepté) et que rien ne lève d'exception."""
        alert = {"rule_name": "backdoor", "uuid": "u1", "severity": "CRITIQUE", "type": "RULE_ADDED"}
        record = ar.remediate_alert(alert, connector=None, dry_run=True)
        assert record["dry_run"] is True
        assert record["executed"] is False

    def test_dry_run_is_logged_to_files(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        alert = {"rule_name": "backdoor", "uuid": "u1", "severity": "CRITIQUE", "type": "RULE_ADDED"}
        ar.remediate_alert(alert, connector=None, dry_run=True)

        json_file = tmp_path / ar.REMEDIATION_JSON_FILE
        assert json_file.exists()
        history = json.loads(json_file.read_text(encoding="utf-8"))
        assert len(history) == 1
        assert history[0]["rule_name"] == "backdoor"


class TestRemediateAlertReal:
    def test_real_execution_calls_connector_and_respects_auto_commit_flag(self, monkeypatch, tmp_path):
        monkeypatch.chdir(tmp_path)

        calls = []

        class FakeResponse:
            status_code = 200
            def raise_for_status(self):
                pass

        class FakeConnector:
            api_key = "fake-key"
            base_url = "https://fake/api/"
            verify_ssl = False

        def fake_get(url, params=None, verify=None, timeout=None):
            calls.append(params)
            return FakeResponse()

        monkeypatch.setattr(ar.requests, "get", fake_get)

        alert = {"rule_name": "backdoor", "uuid": "u1", "severity": "CRITIQUE", "type": "RULE_ADDED"}
        record = ar.remediate_alert(alert, connector=FakeConnector(), dry_run=False, auto_commit=False)

        assert record["executed"] is True
        assert record["committed"] is False
        # Un seul appel HTTP (delete) : pas de commit puisque auto_commit=False
        assert len(calls) == 1
        assert calls[0]["action"] == "delete"

    def test_real_execution_with_auto_commit_sends_commit_request(self, monkeypatch, tmp_path):
        monkeypatch.chdir(tmp_path)
        calls = []

        class FakeResponse:
            status_code = 200
            def raise_for_status(self):
                pass

        class FakeConnector:
            api_key = "fake-key"
            base_url = "https://fake/api/"
            verify_ssl = False

        def fake_get(url, params=None, verify=None, timeout=None):
            calls.append(params)
            return FakeResponse()

        monkeypatch.setattr(ar.requests, "get", fake_get)

        alert = {"rule_name": "backdoor", "uuid": "u1", "severity": "CRITIQUE", "type": "RULE_ADDED"}
        record = ar.remediate_alert(alert, connector=FakeConnector(), dry_run=False, auto_commit=True)

        assert record["committed"] is True
        assert len(calls) == 2
        assert calls[1]["type"] == "commit"


class TestProcessAlertsForRemediation:
    def test_global_flag_disabled_forces_dry_run_even_if_caller_asks_real(self, monkeypatch, tmp_path):
        """Garde-fou central : si AUTO_REMEDIATION_ENABLED est False,
        aucune action réelle ne doit jamais se produire, même si
        l'appelant demande dry_run=False par erreur."""
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(ar, "AUTO_REMEDIATION_ENABLED", False)

        called_real = {"value": False}

        def fake_get(*a, **k):
            called_real["value"] = True
            raise AssertionError("Ne devrait jamais être appelé quand AUTO_REMEDIATION_ENABLED=False")

        monkeypatch.setattr(ar.requests, "get", fake_get)

        alerts = [{"type": "RULE_ADDED", "rule_name": "backdoor", "uuid": "u1", "severity": "CRITIQUE"}]
        results = ar.process_alerts_for_remediation(alerts, connector=object(), dry_run=False)

        assert called_real["value"] is False
        assert results[0]["dry_run"] is True

    def test_filters_out_alerts_that_should_not_remediate(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        alerts = [
            {"type": "RULE_ADDED", "rule_name": "web_normal", "uuid": "u1", "severity": "FAIBLE"},
            {"type": "RULE_ADDED", "rule_name": "backdoor", "uuid": "u2", "severity": "CRITIQUE"},
        ]
        results = ar.process_alerts_for_remediation(alerts, connector=None, dry_run=True)
        assert len(results) == 1
        assert results[0]["rule_name"] == "backdoor"
