"""
Tests de threat_intel.py - piste d'amélioration §3.
Aucune requête réseau réelle : `download_threat_intel` est mocké.
"""

import pytest

import threat_intel as ti


class TestIsMaliciousIp:
    def test_ip_inside_cached_network_is_flagged(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        ti._malicious_networks_cache = None
        cache_file = tmp_path / ti.CACHE_FILE
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text("# test cache\n185.220.101.0/24\n", encoding="utf-8")

        assert ti.is_malicious_ip("185.220.101.5") is True

    def test_ip_outside_all_networks_is_clean(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        ti._malicious_networks_cache = None
        cache_file = tmp_path / ti.CACHE_FILE
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text("185.220.101.0/24\n", encoding="utf-8")

        assert ti.is_malicious_ip("8.8.8.8") is False

    def test_non_ip_value_returns_false_without_raising(self, tmp_path, monkeypatch):
        """'any' ou un nom d'objet Palo Alto ne doit jamais faire planter
        la vérification - juste être considéré comme non malveillant."""
        monkeypatch.chdir(tmp_path)
        ti._malicious_networks_cache = []
        assert ti.is_malicious_ip("any") is False
        assert ti.is_malicious_ip("mon-objet-adresse") is False


class TestRefreshCache:
    def test_uses_fallback_sample_when_no_source_reachable(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)

        def fake_download():
            return []  # simule : aucune source publique accessible

        monkeypatch.setattr(ti, "download_threat_intel", fake_download)
        count = ti.refresh_cache()

        assert count == len(ti.SAMPLE_FALLBACK)
        cache_file = tmp_path / ti.CACHE_FILE
        assert cache_file.exists()

    def test_uses_downloaded_entries_when_available(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)

        def fake_download():
            return ["1.2.3.0/24", "not-an-ip", "5.6.7.8"]

        monkeypatch.setattr(ti, "download_threat_intel", fake_download)
        count = ti.refresh_cache()

        # "not-an-ip" est filtrée silencieusement (entrée malformée)
        assert count == 2


class TestParseFeed:
    def test_ignores_comments_and_blank_lines(self):
        text = "# commentaire\n\n1.2.3.4\n; autre commentaire\n5.6.7.8 extra-column\n"
        entries = ti._parse_feed(text)
        assert entries == ["1.2.3.4", "5.6.7.8"]
