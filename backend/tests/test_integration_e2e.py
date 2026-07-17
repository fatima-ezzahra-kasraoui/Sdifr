"""
Test d'intégration bout-en-bout (piste d'amélioration §3) :
"aucun test ne couvre le flux complet F1->F4 (acquisition ->
comparaison -> scoring -> alerte) avec des données simulées de bout
en bout."

Ce test fait tourner l'API réelle (via TestClient FastAPI) en mode
démo (DemoPaloAltoConnector, aucun réseau), déclenche deux cycles
d'acquisition consécutifs (le connecteur démo introduit une dérive
après le 2e appel), et vérifie que l'anomalie CRITIQUE ressort bien
jusqu'au bout de la chaîne : /api/data expose la nouvelle règle dans
`changes` ET dans `alerts` avec la sévérité prédite par le ML.
"""

import shutil
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_PROJECT_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Le modèle ML entraîné (models/) est nécessaire pour que le test
    # vérifie une vraie prédiction F3b plutôt que le repli manuel.
    shutil.copytree(_PROJECT_ROOT / "models", tmp_path / "models")
    shutil.copytree(_PROJECT_ROOT / "threat_intel", tmp_path / "threat_intel")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SDIFR_DEMO_MODE", "false")  # connexion pilotée manuellement dans le test
    monkeypatch.delenv("SDIFR_API_KEY", raising=False)

    import importlib
    import api_server
    importlib.reload(api_server)  # état frais (connection_state) pour chaque test

    # Le thread d'acquisition d'arrière-plan tournerait en parallèle du
    # test et rendrait le nombre d'appels au connecteur démo (donc
    # l'apparition de la dérive) non déterministe. On le neutralise ici
    # pour piloter les cycles F1 explicitement et de façon reproductible ;
    # le comportement du thread lui-même est couvert séparément par les
    # tests d'API (connexion, structure de /api/data, etc.).
    monkeypatch.setattr(api_server, "acquisition_loop", lambda: None)

    with TestClient(api_server.app) as c:
        yield c, api_server


class TestEndToEndF1toF4:
    def test_demo_connect_then_full_cycle_produces_critical_alert(self, client):
        c, api_server = client

        # F1 - connexion (mode démo, aucun réseau)
        resp = c.post("/api/connect", json={"host": "", "username": "", "password": "", "demo": True})
        assert resp.status_code == 200

        # Laisse le thread d'acquisition d'arrière-plan tourner un
        # premier cycle (crée la référence) - le test reste rapide
        # car SDIFR_CHECK_INTERVAL n'est pas modifié ici : on force un
        # appel synchrone équivalent pour ne pas dépendre du sleep.
        api_server.ensure_reference_exists(api_server.connection_state["connector"])

        data_before = c.get("/api/data").json()
        assert data_before["ready"] is False or data_before.get("current_rule_count", 0) >= 5

        # Simule un 2e cycle d'acquisition (F1) : le connecteur démo
        # ajoute la règle de dérive à partir du 2e appel.
        connector = api_server.connection_state["connector"]
        rules = connector.get_security_rules()
        snapshot = api_server.build_state_snapshot(rules)
        api_server.save_snapshot(snapshot, api_server.CURRENT_FILE)

        # F3a + F3b + F4 - recalculés à la volée par /api/data
        data = c.get("/api/data").json()
        assert data["ready"] is True

        added_names = {ch["rule_name"] for ch in data["changes"]}
        assert "tmp_debug_access" in added_names, "F3a doit détecter la règle de dérive ajoutée"

        critical_alerts = [a for a in data["alerts"] if a["rule_name"] == "tmp_debug_access"]
        assert len(critical_alerts) == 1, "F4 doit faire remonter une alerte pour cette règle"
        assert critical_alerts[0]["severity_predite"] == "CRITIQUE", (
            "F3b (scoring ML) doit classer un accès RDP untrust->trust comme CRITIQUE"
        )
        assert critical_alerts[0]["confidence"] is not None

    def test_data_endpoint_reports_not_ready_before_any_connection(self, client):
        c, _ = client
        data = c.get("/api/data").json()
        assert data["ready"] is False
        assert data["connection"]["connected"] is False
