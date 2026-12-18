import pytest

from vulnscan.targets import DEFAULT_PORTS, TargetError, parse_ports, parse_targets


def test_private_cidr():
    assert parse_targets("192.168.1.0/30", authorized=False) == ["192.168.1.1", "192.168.1.2"]


def test_single_host():
    assert parse_targets("127.0.0.1", authorized=False) == ["127.0.0.1"]
    assert parse_targets("192.168.1.10", authorized=False) == ["192.168.1.10"]


def test_public_refused():
    with pytest.raises(TargetError, match="--autorise"):
        parse_targets("8.8.8.8", authorized=False)


def test_public_authorized():
    assert parse_targets("8.8.8.8", authorized=True) == ["8.8.8.8"]


def test_too_large():
    with pytest.raises(TargetError):
        parse_targets("10.0.0.0/15", authorized=True)


@pytest.mark.parametrize("spec", ["192.168.1.0/33", "abc", ""])
def test_invalid(spec, monkeypatch):
    def no_dns(name):  # aucun vrai appel DNS pendant les tests
        raise OSError("résolution désactivée")

    monkeypatch.setattr("vulnscan.targets.socket.gethostbyname", no_dns)
    with pytest.raises(TargetError):
        parse_targets(spec, authorized=False)


def test_ports():
    assert parse_ports("22,80,1-3") == [1, 2, 3, 22, 80]
    assert parse_ports(None) == list(DEFAULT_PORTS)
    for bad in ["0", "70000", "5-2", "x"]:
        with pytest.raises(TargetError):
            parse_ports(bad)


@pytest.mark.parametrize(
    "spec",
    [
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo : relais vers une IP publique
        "64:ff9b:1::1",  # NAT64
        "::ffff:8.8.8.8",  # IPv4 publique déguisée en IPv6
        "240.0.0.1",
        "198.18.0.1",
        "0.0.0.0/16",
        "100.64.0.1",
        "10.0.0.0/7",  # déborde de 10/8
    ],
)
def test_reserved_or_public_need_authorization(spec):
    with pytest.raises(TargetError):
        parse_targets(spec, authorized=False)


@pytest.mark.parametrize(
    "spec", ["10.1.2.3", "172.16.5.4", "169.254.1.1", "::1", "fe80::1", "fd00::1"]
)
def test_allowed_private(spec):
    assert parse_targets(spec, authorized=False)


def test_ipv4_mapped_private_is_converted():
    assert parse_targets("::ffff:192.168.1.5", authorized=False) == ["192.168.1.5"]
