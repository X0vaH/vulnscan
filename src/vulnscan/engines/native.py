"""Moteur Python : scan TCP connect avec asyncio, sans droits administrateur."""

from __future__ import annotations

import asyncio
import contextlib

from vulnscan.fingerprint import identify
from vulnscan.models import Host, Port

# Ports où le service attend qu'on parle en premier : on envoie une requête HTTP minimale.
HTTP_PORTS = frozenset({80, 81, 591, 8000, 8008, 8080, 8081, 8888})
MAX_BANNER = 1024


async def _probe(address: str, port: int, timeout: float) -> Port | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None  # fermé, filtré ou injoignable
    banner: str | None = None
    try:
        if port in HTTP_PORTS:
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
        data = await asyncio.wait_for(reader.read(MAX_BANNER), timeout)
        banner = data.decode("utf-8", errors="replace").strip() or None
    except (OSError, asyncio.TimeoutError):
        pass  # port ouvert mais muet : pas de bannière
    finally:
        writer.close()
        with contextlib.suppress(OSError, asyncio.TimeoutError):
            await asyncio.wait_for(writer.wait_closed(), timeout)
    return Port(number=port, service=identify(port, banner))


async def scan_native(
    hosts: list[str], ports: list[int], timeout: float = 1.0, concurrency: int = 200
) -> list[Host]:
    """Teste chaque couple (hôte, port) ; rend seulement les hôtes avec un port ouvert.

    Un nombre fixe de travailleurs puise dans un itérateur partagé : la mémoire reste
    constante même pour une plage /16 et des milliers de ports.
    """
    jobs = ((h, p) for h in hosts for p in ports)
    found: dict[str, Host] = {}

    async def worker() -> None:
        for address, number in jobs:
            port = await _probe(address, number, timeout)
            if port is not None:
                found.setdefault(address, Host(address=address)).ports.append(port)

    await asyncio.gather(*(worker() for _ in range(max(1, concurrency))))
    for host in found.values():
        host.ports.sort(key=lambda p: p.number)
    return [found[h] for h in hosts if h in found]
