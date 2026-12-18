from __future__ import annotations

import asyncio
import socket
import time

import pytest

from vulnscan.engines.native import scan_native


@pytest.fixture
async def server():
    """Démarre des serveurs factices sur 127.0.0.1 ; rend une fonction qui en crée un."""
    servers = []

    async def start(greeting: bytes | None):
        async def handle(reader, writer):
            if greeting is not None:
                writer.write(greeting)
                await writer.drain()
            await asyncio.sleep(5)  # garde la connexion ouverte sans rien envoyer de plus
            writer.close()

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        servers.append(srv)
        return srv.sockets[0].getsockname()[1]

    yield start
    for srv in servers:
        srv.close()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def test_open_port_with_banner(server):
    port = await server(b"SSH-2.0-OpenSSH_8.9\r\n")
    hosts = await scan_native(["127.0.0.1"], [port], timeout=1.0)
    assert len(hosts) == 1
    (found,) = hosts[0].ports
    assert found.number == port
    assert (found.service.product, found.service.version) == ("OpenSSH", "8.9")


async def test_closed_port_ignored():
    hosts = await scan_native(["127.0.0.1"], [_free_port()], timeout=0.5)
    assert hosts == []


async def test_silent_server(server):
    port = await server(None)
    start = time.monotonic()
    hosts = await scan_native(["127.0.0.1"], [port], timeout=0.5)
    assert time.monotonic() - start < 2
    assert hosts[0].ports[0].service.banner is None


async def test_binary_banner_does_not_crash(server):
    port = await server(b"\xff\xfe\x00<script>")
    hosts = await scan_native(["127.0.0.1"], [port], timeout=0.5)
    assert "<script>" in hosts[0].ports[0].service.banner


async def test_concurrency_bound(server):
    ports = [await server(b"x") for _ in range(5)]
    hosts = await scan_native(["127.0.0.1"], ports, timeout=0.5, concurrency=2)
    assert sorted(p.number for p in hosts[0].ports) == sorted(ports)
