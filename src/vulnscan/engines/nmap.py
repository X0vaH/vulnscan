"""Moteur Nmap : lance nmap s'il est installé et lit sa sortie XML."""

from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET  # noqa: S405 — XML produit localement par nmap

from vulnscan.models import Host, Port, Service


class NmapNotFound(RuntimeError):
    """Nmap n'est pas installé ou pas dans le PATH."""


class NmapFailed(RuntimeError):
    """Nmap a terminé en erreur."""


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def parse_nmap_xml(xml: str) -> list[Host]:
    """Lit la sortie « -oX » de nmap ; ne garde que les ports ouverts."""
    try:
        root = ET.fromstring(xml)  # noqa: S314 — sortie de nmap, pas du réseau
    except ET.ParseError as exc:
        raise NmapFailed(f"Sortie de Nmap illisible ou incomplète : {exc}") from exc
    hosts: list[Host] = []
    for node in root.iter("host"):
        # Pas de « or » : un élément sans enfant est faux en booléen.
        addr = node.find("address[@addrtype='ipv4']")
        if addr is None:
            addr = node.find("address")
        if addr is None:
            continue
        ports: list[Port] = []
        for p in node.iter("port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = p.find("service")
            service = Service()
            if svc is not None:
                name = svc.get("name")
                if name == "http" and svc.get("tunnel") == "ssl":
                    name = "https"  # nmap note le HTTPS « http » dans un tunnel SSL
                service = Service(
                    name=name,
                    product=svc.get("product"),
                    version=svc.get("version"),
                    banner=svc.get("extrainfo"),
                )
            ports.append(Port(number=int(p.get("portid", "0")), service=service))
        if ports:
            hosts.append(
                Host(address=addr.get("addr", ""), ports=sorted(ports, key=lambda x: x.number))
            )
    return hosts


def scan_nmap(hosts: list[str], ports: list[int], timeout: float) -> list[Host]:
    """Scan TCP connect + détection de version ; les cibles passent par l'entrée standard."""
    if not nmap_available():
        raise NmapNotFound(
            "Nmap est introuvable. Installez-le (https://nmap.org/download) "
            "ou utilisez --moteur python."
        )
    host_timeout = max(30, int(timeout * len(ports) * 2))
    cmd = [
        "nmap", "-sT", "-sV", "-Pn", "-n",
        "--host-timeout", f"{host_timeout}s",
        "-p", ",".join(str(p) for p in ports),
        "-oX", "-", "-iL", "-",
    ]  # fmt: skip
    if any(":" in h for h in hosts):
        cmd.insert(1, "-6")  # sans « -6 », nmap ignore les adresses IPv6
    try:
        done = subprocess.run(  # noqa: S603 — liste d'arguments fixe, sans shell
            cmd,
            input="\n".join(hosts),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            # Garde-fou si nmap se fige : chaque machine a déjà sa limite --host-timeout.
            timeout=host_timeout * len(hosts) + 60,
        )
    except subprocess.TimeoutExpired as exc:
        raise NmapFailed(f"Nmap ne répond plus après {int(exc.timeout)} s.") from exc
    except OSError as exc:
        raise NmapFailed(f"Impossible de lancer Nmap : {exc}") from exc
    if done.returncode != 0:
        raise NmapFailed(f"Nmap a échoué : {done.stderr.strip() or done.returncode}")
    return parse_nmap_xml(done.stdout)
