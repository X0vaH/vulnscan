import json
import re
from datetime import datetime

from vulnscan.models import Cve, Finding, Host, Port, ScanResult, Service, Severity
from vulnscan.report import render_html, to_dict, write_reports


def _result() -> ScanResult:
    evil = Service("http", None, None, "<script>alert(1)</script>")
    ssh = Service("ssh", "OpenSSH", "7.4", "SSH-2.0-OpenSSH_7.4")
    host = Host(
        "192.0.2.10",
        [Port(22, ssh), Port(80, evil)],
        {
            22: [
                Cve(
                    "CVE-0000-0002",
                    9.8,
                    "Test entry.",
                    "https://nvd.nist.gov/vuln/detail/CVE-0000-0002",
                )
            ]
        },
    )
    findings = [
        Finding("192.0.2.10", 23, Severity.HIGH, "Telnet exposé", "d", "r"),
        Finding("192.0.2.10", None, Severity.LOW, "Site web sans HTTPS", "d", "r"),
    ]
    return ScanResult(
        "192.0.2.0/24",
        "python",
        datetime(2026, 12, 18, 10, 0, 0),
        datetime(2026, 12, 18, 10, 0, 42),
        [host],
        findings,
        ["Avertissement de test"],
    )


def test_banner_is_escaped():
    html = render_html(_result())
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_unknown_version_shows_indisponible():
    assert "indisponible" in render_html(_result())


def test_summary_and_language():
    html = render_html(_result())
    assert '<html lang="fr">' in html
    assert "192.0.2.0/24" in html
    assert "CVE-0000-0002" in html
    assert "Avertissement de test" in html


def test_no_external_resources():
    html = render_html(_result())
    urls = re.findall(r"https?://[^\s\"'<>]+", html)
    assert urls and all(u.startswith("https://nvd.nist.gov/vuln/detail/") for u in urls)


def test_json_round_trip(tmp_path):
    html_path, json_path = write_reports(_result(), tmp_path / "rapport")
    assert html_path.name == "rapport.html" and html_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data == to_dict(_result())
    assert data["hosts"][0]["address"] == "192.0.2.10"
    assert data["findings"][0]["severity"] == "élevée"
    assert data["hosts"][0]["cves"]["22"][0]["id"] == "CVE-0000-0002"


def test_banner_control_chars_hidden():
    r = _result()
    r.hosts[0].ports[0].service.banner = "abc\x00\x08def\ufffd"
    html = render_html(r)
    assert "\x00" not in html and "\x08" not in html and "\ufffd" not in html
    assert "abc··def·" in html
