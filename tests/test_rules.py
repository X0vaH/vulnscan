from __future__ import annotations

import pytest

from vulnscan.models import Host, Port, Service, Severity
from vulnscan.rules import evaluate


def _host(*numbers: int, name: str | None = None) -> Host:
    return Host(address="192.0.2.1", ports=[Port(n, Service(name=name)) for n in numbers])


@pytest.mark.parametrize(
    ("port", "severity"),
    [
        (23, Severity.HIGH),
        (21, Severity.MEDIUM),
        (445, Severity.HIGH),
        (3389, Severity.HIGH),
        (3306, Severity.HIGH),
        (5432, Severity.HIGH),
        (27017, Severity.HIGH),
        (6379, Severity.HIGH),
    ],
)
def test_risky_ports(port, severity):
    (finding,) = evaluate([_host(port, 443)])
    assert finding.severity is severity
    assert finding.port == port
    assert finding.host == "192.0.2.1"
    assert finding.recommendation  # toujours un conseil, en français


def test_service_name_on_unusual_port():
    host = Host("192.0.2.1", [Port(2323, Service(name="telnet")), Port(443)])
    (finding,) = evaluate([host])
    assert finding.severity is Severity.HIGH


def test_http_without_https():
    (finding,) = evaluate([_host(80)])
    assert finding.severity is Severity.LOW
    assert "HTTPS" in finding.title


def test_https_only_is_clean():
    assert evaluate([_host(443)]) == []


def test_identified_service_beats_port_number():
    # SSH sur le port 21 : pas d'alerte FTP. Service inconnu sur 80 : pas « web sans HTTPS ».
    host = Host("192.0.2.1", [Port(21, Service(name="ssh")), Port(80, Service(name="ssh"))])
    assert evaluate([host]) == []


def test_unknown_service_falls_back_to_port():
    (finding,) = evaluate([_host(21, 443)])
    assert finding.title == "FTP sans chiffrement"
