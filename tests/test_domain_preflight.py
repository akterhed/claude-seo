"""Tests for scripts/domain_preflight.py (offline: DNS, HTTP and Google are mocked)."""

import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import domain_preflight as dp  # noqa: E402


def _fake_dns(known):
    def lookup(host, *args, **kwargs):
        if host in known:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (known[host], 443))]
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    return lookup


def test_missing_domain_stops(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns({}))
    result = dp.preflight("https://does-not-exist.example", check_google_presence=False)
    assert result["proceed"] is False
    assert result["verdict"] == "domain_not_found"
    assert "http" not in result


def test_www_variant_is_suggested(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns({"www.example.se": "93.184.216.34"}))
    result = dp.preflight("example.se", check_google_presence=False)
    assert result["proceed"] is False
    assert "www.example.se" in result["message"]


def test_existing_reachable_domain_proceeds(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns({"example.se": "93.184.216.34"}))
    monkeypatch.setattr(dp, "probe_http", lambda url, timeout=10: {
        "url": url, "reachable": True, "status": 200, "final_url": url})
    result = dp.preflight("example.se", check_google_presence=False)
    assert result["proceed"] is True
    assert result["verdict"] == "ok"


def test_existing_but_unreachable_stops(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns({"example.se": "93.184.216.34"}))
    monkeypatch.setattr(dp, "probe_http", lambda url, timeout=10: {
        "url": url, "reachable": False, "error": "ConnectTimeout"})
    result = dp.preflight("example.se", check_google_presence=False)
    assert result["proceed"] is False
    assert result["verdict"] == "unreachable"


def test_google_not_configured_is_reported(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_dns({}))
    monkeypatch.setattr(dp, "_google_session", lambda: (None, "no credentials"))
    result = dp.preflight("example.se")
    assert result["google"]["gsc"]["status"] == "not_checked"
    assert result["google"]["ga4"]["status"] == "not_checked"


def test_gsc_matching():
    sites = [
        {"siteUrl": "sc-domain:example.se", "permissionLevel": "siteOwner"},
        {"siteUrl": "https://www.example.se/", "permissionLevel": "siteUnverifiedUser"},
        {"siteUrl": "https://notexample.se/", "permissionLevel": "siteOwner"},
    ]
    matches = dp.match_gsc_sites(sites, "shop.example.se")
    assert [m["property"] for m in matches] == ["sc-domain:example.se"]
    both = dp.match_gsc_sites(sites, "example.se")
    assert {m["property"] for m in both} == {"sc-domain:example.se", "https://www.example.se/"}
    assert [m["verified"] for m in both if m["property"].startswith("https")] == [False]


def test_ga4_matching_ignores_www():
    streams = [{"defaultUri": "https://www.example.se"}, {"defaultUri": "https://other.se"}, {"defaultUri": ""}]
    assert dp.match_ga4_streams(streams, "example.se") == [streams[0]]
