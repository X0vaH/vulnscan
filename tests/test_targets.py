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
def test_invalid(spec):
    with pytest.raises(TargetError):
        parse_targets(spec, authorized=False)


def test_ports():
    assert parse_ports("22,80,1-3") == [1, 2, 3, 22, 80]
    assert parse_ports(None) == list(DEFAULT_PORTS)
    for bad in ["0", "70000", "5-2", "x"]:
        with pytest.raises(TargetError):
            parse_ports(bad)
