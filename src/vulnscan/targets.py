"""Analyse des cibles et des ports, avec les garde-fous légaux."""

from __future__ import annotations

import ipaddress
import socket

MAX_ADDRESSES = 65_536  # une plage /16

# Une centaine de ports TCP courants.
DEFAULT_PORTS: tuple[int, ...] = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554,
    587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1080, 1110, 1433, 1521,
    1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899,
    5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 5985, 6000, 6001,
    6379, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000,
    27017, 32768, 49152, 49153, 49154,
)  # fmt: skip


class TargetError(ValueError):
    """Cible ou liste de ports invalide ou interdite."""


# Liste blanche explicite : ipaddress.is_private accepte aussi des plages réservées ou
# relayées vers Internet (Teredo, NAT64, 198.18/15…), trop larges pour un garde-fou.
PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
        "::1/128", "fe80::/10", "fc00::/7",
    )
)  # fmt: skip


def _is_private(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Vrai si toute la plage est dans un réseau local de la liste blanche."""
    return any(
        net.version == allowed.version and net.subnet_of(allowed)  # type: ignore[arg-type]
        for allowed in PRIVATE_NETWORKS
    )


def _unmap(net: ipaddress.IPv4Network | ipaddress.IPv6Network):
    """« ::ffff:192.168.1.5 » → 192.168.1.5 : une IPv4 déguisée est jugée comme IPv4."""
    if isinstance(net, ipaddress.IPv6Network) and net.prefixlen == 128:
        mapped = net.network_address.ipv4_mapped
        if mapped is not None:
            return ipaddress.ip_network(mapped)
    return net


def _network(spec: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(spec, strict=False)
    except ValueError:
        pass
    if "/" in spec:
        raise TargetError(f"Plage invalide : {spec!r}")
    # Nom d'hôte : on le résout, puis on le vérifie comme une adresse.
    try:
        address = socket.gethostbyname(spec)
    except (OSError, UnicodeError) as exc:
        raise TargetError(f"Cible invalide ou introuvable : {spec!r}") from exc
    return ipaddress.ip_network(address)


def parse_targets(spec: str, authorized: bool) -> list[str]:
    """Transforme « 192.168.1.0/24 », une adresse ou un nom d'hôte en liste d'adresses."""
    spec = spec.strip()
    if not spec:
        raise TargetError("Aucune cible donnée.")
    net = _unmap(_network(spec))
    if net.num_addresses > MAX_ADDRESSES:
        raise TargetError(
            f"Plage trop grande ({net.num_addresses} adresses) : "
            f"la limite est /16 ({MAX_ADDRESSES})."
        )
    if not authorized and not _is_private(net):
        raise TargetError(
            f"{spec} n'est pas un réseau privé. Ne scannez que des réseaux que vous avez le droit "
            "de scanner ; ajoutez --autorise si c'est le cas."
        )
    hosts = list(net.hosts()) if net.num_addresses > 1 else [net.network_address]
    return [str(h) for h in hosts]


def parse_ports(spec: str | None) -> list[int]:
    """« 22,80,1-1024 » → liste triée et sans doublon ; None → ports par défaut."""
    if spec is None:
        return list(DEFAULT_PORTS)
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        try:
            if "-" in part:
                low, high = (int(x) for x in part.split("-", 1))
            else:
                low = high = int(part)
        except ValueError as exc:
            raise TargetError(f"Port invalide : {part!r}") from exc
        if not (1 <= low <= high <= 65535):
            raise TargetError(f"Ports hors limites (1 à 65535) : {part!r}")
        ports.update(range(low, high + 1))
    return sorted(ports)
