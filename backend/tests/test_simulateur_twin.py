"""
Tests de simulateur_twin.py (F2 - Digital Twin) - piste d'amélioration
§3. Le rapport souligne explicitement que la logique du twin est
"une des parties les plus critiques du système" : ces tests couvrent
le cycle de vie complet PROPOSE -> APPROUVE/REJETE, ainsi que le
garde-fou de `validate_impact_with_real_engine` (revert systématique,
même en cas d'erreur).
"""

import json
import pytest

import simulateur_twin as st


@pytest.fixture(autouse=True)
def isolated_cwd(tmp_path, monkeypatch):
    """Chaque test tourne dans un répertoire temporaire isolé : aucun
    test ne doit lire/écrire les vrais fichiers snapshots/ du projet."""
    monkeypatch.chdir(tmp_path)
    yield tmp_path


def _write_current_snapshot(tmp_path, rules):
    snap = {"timestamp": "2026-01-01T00:00:00", "rule_count": len(rules), "rules": rules}
    path = tmp_path / st.CURRENT_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snap), encoding="utf-8")


def _write_reference_snapshot(tmp_path, rules):
    snap = {"timestamp": "2026-01-01T00:00:00", "rule_count": len(rules), "rules": rules}
    path = tmp_path / st.REFERENCE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(snap), encoding="utf-8")


BASE_RULE = {
    "name": "block_all", "uuid": "uuid-block",
    "from_zone": ["untrust"], "to_zone": ["trust"],
    "source": ["any"], "destination": ["any"],
    "application": ["any"], "service": ["any"], "action": "deny", "disabled": "no",
}


class TestCreateTwin:
    def test_raises_if_no_current_state(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            st.create_twin_from_current()

    def test_twin_is_independent_copy_of_current(self, tmp_path):
        _write_current_snapshot(tmp_path, [dict(BASE_RULE)])
        twin = st.create_twin_from_current()
        twin["rules"][0]["action"] = "allow"

        # Modifier le twin en mémoire ne doit jamais toucher etat_courant.json
        current_on_disk = json.loads((tmp_path / st.CURRENT_FILE).read_text())
        assert current_on_disk["rules"][0]["action"] == "deny"


class TestSimulateAddRule:
    def test_new_rule_gets_sim_prefixed_uuid(self, tmp_path):
        _write_current_snapshot(tmp_path, [dict(BASE_RULE)])
        twin = st.create_twin_from_current()
        rule = {"name": "new_rule", "action": "allow", "from_zone": ["untrust"], "to_zone": ["trust"]}
        twin = st.simulate_add_rule(twin, rule)
        assert twin["rules"][-1]["uuid"].startswith("sim-")
        assert twin["rule_count"] == 2


class TestWhatIfAnalysis:
    def test_identical_twin_and_reference_yields_no_impact(self, tmp_path):
        _write_reference_snapshot(tmp_path, [dict(BASE_RULE)])
        _write_current_snapshot(tmp_path, [dict(BASE_RULE)])
        twin = st.create_twin_from_current()
        impacts = st.what_if_analysis(twin)
        assert impacts == []

    def test_risky_added_rule_is_flagged_critical(self, tmp_path):
        _write_reference_snapshot(tmp_path, [dict(BASE_RULE)])
        _write_current_snapshot(tmp_path, [dict(BASE_RULE)])
        twin = st.create_twin_from_current()

        risky_rule = {
            "name": "backdoor", "from_zone": ["untrust"], "to_zone": ["trust"],
            "source": ["any"], "destination": ["any"],
            "application": ["rdp"], "service": ["tcp-3389"], "action": "allow", "disabled": "no",
        }
        twin = st.simulate_add_rule(twin, risky_rule)
        impacts = st.what_if_analysis(twin)

        assert len(impacts) == 1
        assert impacts[0]["status"] == "PROPOSE"
        # Sévérité calculée via le repli manuel (compute_severity) si le
        # modèle ML n'est pas disponible dans l'environnement de test -
        # dans tous les cas, une règle allow untrust->trust doit être
        # au moins ELEVEE.
        assert impacts[0]["severity_predite"] in ("CRITIQUE", "ELEVEE")


class TestApproveRejectCycle:
    def test_approve_then_reject_raises_on_unknown_id(self, tmp_path):
        with pytest.raises(ValueError):
            st.approve_change("inconnu::xyz")
        with pytest.raises(ValueError):
            st.reject_change("inconnu::xyz")

    def test_full_lifecycle_propose_approve(self, tmp_path):
        _write_reference_snapshot(tmp_path, [dict(BASE_RULE)])
        _write_current_snapshot(tmp_path, [dict(BASE_RULE)])
        twin = st.create_twin_from_current()
        rule = {"name": "new_rule", "action": "allow", "from_zone": ["trust"], "to_zone": ["trust"],
                "source": ["any"], "destination": ["any"], "application": ["any"], "service": ["any"],
                "disabled": "no"}
        twin = st.simulate_add_rule(twin, rule)
        impacts = st.what_if_analysis(twin)
        change_id = impacts[0]["change_id"]

        st.approve_change(change_id)
        staged = st.load_staged_changes()
        assert staged[change_id]["status"] == "APPROUVE"

        # push_to_firewall en dry_run (défaut) ne doit jamais lever
        results = st.push_to_firewall(connector=None, dry_run=True)
        assert len(results) == 1
        assert results[0]["dry_run"] is True

        staged_after = st.load_staged_changes()
        assert staged_after[change_id]["status"] == "DEPLOYE"


class TestValidateImpactWithRealEngine:
    def test_always_reverts_candidate_config_even_on_error(self, tmp_path):
        """Garde-fou central du twin : `revert_candidate_config` doit
        être appelé même si une étape intermédiaire lève une exception -
        sinon une simulation pourrait fuiter vers la config candidate
        du vrai firewall sans jamais être nettoyée."""
        _write_reference_snapshot(tmp_path, [dict(BASE_RULE)])
        _write_current_snapshot(tmp_path, [dict(BASE_RULE)])
        twin = st.create_twin_from_current()
        rule = {"name": "new_rule", "action": "allow", "from_zone": ["untrust"], "to_zone": ["trust"],
                "source": ["any"], "destination": ["any"], "application": ["any"], "service": ["any"],
                "disabled": "no"}
        twin = st.simulate_add_rule(twin, rule)
        st.what_if_analysis(twin)  # peuple le registre de staging (statut PROPOSE)

        revert_calls = {"count": 0}

        class FailingConnector:
            def set_rule_candidate(self, rule):
                raise RuntimeError("Panne simulée du firewall pendant le push candidate")

            def revert_candidate_config(self):
                revert_calls["count"] += 1

        with pytest.raises(RuntimeError):
            st.validate_impact_with_real_engine(FailingConnector(), twin=twin)

        assert revert_calls["count"] == 1, "revert_candidate_config() doit être appelé même après une erreur"

    def test_no_pending_changes_returns_empty_list(self, tmp_path):
        _write_reference_snapshot(tmp_path, [dict(BASE_RULE)])
        _write_current_snapshot(tmp_path, [dict(BASE_RULE)])
        twin = st.create_twin_from_current()

        class UnusedConnector:
            def revert_candidate_config(self):
                pass

        results = st.validate_impact_with_real_engine(UnusedConnector(), twin=twin)
        assert results == []
