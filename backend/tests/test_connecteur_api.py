"""
Tests du connecteur PAN-OS (connecteur_api.py) - piste d'amélioration
§3 : "aucun test sur connecteur_api.py". Tous les appels HTTP sont
mockés avec `responses` : aucun test ici ne touche le réseau ni un
vrai firewall.
"""

import pytest
import responses

from connecteur_api import PaloAltoConnector, AuthenticationRequiredError, build_state_snapshot

BASE_URL = "https://fake-firewall.local/api/"


def _keygen_success_body(key="ABCD1234"):
    return f'<response status="success"><result><key>{key}</key></result></response>'


def _error_body(msg="Invalid credential"):
    return f'<response status="error"><msg>{msg}</msg></response>'


class TestAuthenticate:
    @responses.activate
    def test_authenticate_success_stores_key(self):
        responses.add(responses.POST, BASE_URL, body=_keygen_success_body("mykey123"), status=200)
        connector = PaloAltoConnector(host="fake-firewall.local")
        key = connector.authenticate("admin", "secret")
        assert key == "mykey123"
        assert connector.api_key == "mykey123"

    @responses.activate
    def test_authenticate_rejected_credentials_raises_connection_error(self):
        responses.add(responses.POST, BASE_URL, body=_error_body("Invalid credential"), status=200)
        connector = PaloAltoConnector(host="fake-firewall.local")
        with pytest.raises(ConnectionError):
            connector.authenticate("admin", "wrong")

    @responses.activate
    def test_authenticate_http_error_does_not_leak_url_or_password(self):
        responses.add(responses.POST, BASE_URL, status=500)
        connector = PaloAltoConnector(host="fake-firewall.local")
        with pytest.raises(ConnectionError) as exc_info:
            connector.authenticate("admin", "super-secret-password")
        assert "super-secret-password" not in str(exc_info.value)


class TestGetSecurityRules:
    @responses.activate
    def test_get_security_rules_parses_entries(self):
        connector = PaloAltoConnector(host="fake-firewall.local")
        connector.api_key = "validkey"

        rules_xml = (
            '<response status="success"><result><rules>'
            '<entry name="allow_web" uuid="uuid-1">'
            '<from><member>trust</member></from><to><member>untrust</member></to>'
            '<action>allow</action><disabled>no</disabled>'
            '</entry></rules></result></response>'
        )
        responses.add(responses.GET, BASE_URL, body=rules_xml, status=200)

        rules = connector.get_security_rules()
        assert len(rules) == 1
        assert rules[0]["name"] == "allow_web"
        assert rules[0]["from_zone"] == ["trust"]
        assert rules[0]["action"] == "allow"

    def test_get_security_rules_without_auth_raises(self):
        connector = PaloAltoConnector(host="fake-firewall.local")
        with pytest.raises(RuntimeError):
            connector.get_security_rules()


class TestAutoReauth:
    @responses.activate
    def test_expired_key_triggers_automatic_reauth_and_retries(self):
        """Piste d'amélioration §1 : renouvellement automatique de la clé
        API sur une session longue. Premier appel -> clé expirée (PAN-OS
        répond status="error" avec message d'identifiant invalide) ;
        le connecteur doit se réauthentifier tout seul et retenter."""
        connector = PaloAltoConnector(host="fake-firewall.local")
        connector.api_key = "expired-key"
        connector._username = "admin"
        connector._password = "secret"

        rules_xml_ok = (
            '<response status="success"><result><rules>'
            '<entry name="allow_web" uuid="uuid-1">'
            '<action>allow</action><disabled>no</disabled></entry>'
            '</rules></result></response>'
        )

        # 1er GET : clé expirée. POST : nouvelle clé. 2e GET : succès.
        responses.add(responses.GET, BASE_URL, body=_error_body("Invalid credential"), status=200)
        responses.add(responses.POST, BASE_URL, body=_keygen_success_body("fresh-key-456"), status=200)
        responses.add(responses.GET, BASE_URL, body=rules_xml_ok, status=200)

        rules = connector.get_security_rules()

        assert connector.api_key == "fresh-key-456"
        assert len(rules) == 1

    def test_reauth_without_stored_credentials_raises_specific_error(self):
        connector = PaloAltoConnector(host="fake-firewall.local")
        connector.api_key = "expired-key"
        # Aucun _username/_password mémorisé (ex: process redémarré)
        with pytest.raises(AuthenticationRequiredError):
            connector._reauthenticate()


class TestBuildStateSnapshot:
    def test_snapshot_has_expected_shape(self):
        rules = [{"name": "r1", "uuid": "u1"}]
        snapshot = build_state_snapshot(rules)
        assert snapshot["rule_count"] == 1
        assert snapshot["rules"] == rules
        assert "timestamp" in snapshot
