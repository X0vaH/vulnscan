from pathlib import Path

import pytest

from vulnscan.engines import nmap
from vulnscan.engines.nmap import NmapFailed, NmapNotFound, parse_nmap_xml, scan_nmap

SAMPLE = (Path(__file__).parent / "fixtures" / "nmap_sample.xml").read_text(encoding="utf-8")


def test_parse_sample():
    hosts = parse_nmap_xml(SAMPLE)
    assert [h.address for h in hosts] == ["192.0.2.10", "192.0.2.20"]
    ssh = hosts[0].ports
    assert [p.number for p in ssh] == [22]
    assert (ssh[0].service.name, ssh[0].service.product, ssh[0].service.version) == (
        "ssh",
        "OpenSSH",
        "7.4",
    )
    http = hosts[1].ports[0].service
    assert (http.product, http.version) == ("Apache httpd", "2.4.29")


def test_missing_nmap(monkeypatch):
    monkeypatch.setattr(nmap, "nmap_available", lambda: False)
    with pytest.raises(NmapNotFound):
        scan_nmap(["127.0.0.1"], [22], timeout=1.0)


def test_command_has_no_shell(monkeypatch):
    seen = {}

    class Done:
        returncode = 0
        stdout = SAMPLE
        stderr = ""

    def fake_run(cmd, **kwargs):
        seen["cmd"], seen["kwargs"] = cmd, kwargs
        return Done()

    monkeypatch.setattr(nmap, "nmap_available", lambda: True)
    monkeypatch.setattr(nmap.subprocess, "run", fake_run)
    scan_nmap(["192.0.2.10"], [22, 80], timeout=1.0)
    assert isinstance(seen["cmd"], list)
    assert not seen["kwargs"].get("shell")
    assert "22,80" in seen["cmd"]


def test_truncated_xml_is_nmap_failed():
    from vulnscan.engines.nmap import NmapFailed

    with pytest.raises(NmapFailed):
        parse_nmap_xml("<nmaprun><host>")


def test_output_decoded_as_utf8(monkeypatch):
    seen = {}

    class Done:
        returncode = 0
        stdout = SAMPLE
        stderr = ""

    def fake_run(cmd, **kwargs):
        seen.update(kwargs)
        return Done()

    monkeypatch.setattr(nmap, "nmap_available", lambda: True)
    monkeypatch.setattr(nmap.subprocess, "run", fake_run)
    scan_nmap(["192.0.2.10"], [22], timeout=1.0)
    assert seen.get("encoding") == "utf-8" and seen.get("errors") == "replace"


def _fake_nmap(monkeypatch, seen=None, error=None):
    class Done:
        returncode = 0
        stdout = SAMPLE
        stderr = ""

    def fake_run(cmd, **kwargs):
        if seen is not None:
            seen["cmd"], seen["kwargs"] = cmd, kwargs
        if error is not None:
            raise error
        return Done()

    monkeypatch.setattr(nmap, "nmap_available", lambda: True)
    monkeypatch.setattr(nmap.subprocess, "run", fake_run)


def test_ipv6_targets_add_flag(monkeypatch):
    seen = {}
    _fake_nmap(monkeypatch, seen)
    scan_nmap(["fd00::5"], [22], timeout=1.0)
    assert "-6" in seen["cmd"]
    scan_nmap(["192.0.2.10"], [22], timeout=1.0)
    assert "-6" not in seen["cmd"]


def test_nmap_has_global_timeout(monkeypatch):
    seen = {}
    _fake_nmap(monkeypatch, seen)
    scan_nmap(["192.0.2.10", "192.0.2.11"], [22], timeout=1.0)
    assert seen["kwargs"]["timeout"] > 0


@pytest.mark.parametrize(
    "error",
    [PermissionError("accès refusé"), nmap.subprocess.TimeoutExpired("nmap", 90)],
)
def test_nmap_launch_errors_become_nmap_failed(monkeypatch, error):
    _fake_nmap(monkeypatch, error=error)
    with pytest.raises(NmapFailed):
        scan_nmap(["192.0.2.10"], [22], timeout=1.0)


def test_ssl_tunnel_is_https():
    xml = (
        '<nmaprun><host><address addr="192.0.2.5" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="http" tunnel="ssl" product="nginx"/></port>'
        "</ports></host></nmaprun>"
    )
    (host,) = parse_nmap_xml(xml)
    assert host.ports[0].service.name == "https"
