"""Règles de configuration à risque : chaque service exposé dangereux donne une alerte."""

from __future__ import annotations

from dataclasses import dataclass

from vulnscan.models import Finding, Host, Port, Severity


@dataclass(frozen=True)
class Rule:
    ports: frozenset[int]
    names: frozenset[str]
    severity: Severity
    title: str
    detail: str
    recommendation: str


RULES: tuple[Rule, ...] = (
    Rule(
        frozenset({23}), frozenset({"telnet"}), Severity.HIGH,
        "Telnet exposé",
        "Telnet transmet les identifiants et les commandes en clair sur le réseau.",
        "Désactivez Telnet et utilisez SSH.",
    ),
    Rule(
        frozenset({21}), frozenset({"ftp"}), Severity.MEDIUM,
        "FTP sans chiffrement",
        "FTP envoie les mots de passe et les fichiers en clair.",
        "Utilisez SFTP ou FTPS, ou limitez l'accès au réseau local.",
    ),
    Rule(
        frozenset({139, 445}), frozenset({"microsoft-ds", "netbios-ssn"}), Severity.HIGH,
        "Partage de fichiers Windows (SMB) exposé",
        "SMB est une cible fréquente des vers et des rançongiciels.",
        "Bloquez SMB hors du réseau local, désactivez SMBv1 et appliquez les mises à jour.",
    ),
    Rule(
        frozenset({3389}), frozenset({"ms-wbt-server"}), Severity.HIGH,
        "Bureau à distance (RDP) exposé",
        "RDP exposé attire les attaques par force brute et les failles d'exécution à distance.",
        "Placez RDP derrière un VPN, activez l'authentification au niveau du réseau (NLA).",
    ),
    Rule(
        frozenset({5900}), frozenset({"vnc"}), Severity.HIGH,
        "VNC exposé",
        "VNC est souvent mal protégé (mot de passe faible ou absent, trafic non chiffré).",
        "Passez par un tunnel SSH ou un VPN et exigez un mot de passe fort.",
    ),
    Rule(
        frozenset({1433, 1521, 3306, 5432, 6379, 9200, 27017}),
        frozenset(
            {"ms-sql-s", "oracle", "mysql", "postgresql", "redis", "elasticsearch", "mongodb"}
        ),
        Severity.HIGH,
        "Base de données accessible sur le réseau",
        "Une base de données joignable directement peut fuir ou être effacée si elle est mal "
        "protégée.",
        "Écoutez seulement sur 127.0.0.1 ou derrière un pare-feu, et exigez une authentification.",
    ),
    Rule(
        frozenset({111}), frozenset({"rpcbind"}), Severity.MEDIUM,
        "rpcbind exposé",
        "rpcbind révèle les services RPC de la machine (NFS, etc.).",
        "Bloquez le port 111 hors du réseau local.",
    ),
)  # fmt: skip

HTTP_NAMES = frozenset({"http", "http-proxy", "http-alt"})
HTTPS_NAMES = frozenset({"https", "ssl/http"})
HTTP_PORTS = frozenset({80})
HTTPS_PORTS = frozenset({443, 8443})


def _is(port: Port, names: frozenset[str], numbers: frozenset[int]) -> bool:
    """Le service identifié prime ; le numéro de port ne sert que si le service est inconnu."""
    if port.service.name:
        return port.service.name in names
    return port.number in numbers


def evaluate(hosts: list[Host]) -> list[Finding]:
    """Rend les alertes de toutes les machines, de la plus grave à la moins grave."""
    findings: list[Finding] = []
    for host in hosts:
        for port in host.ports:
            for rule in RULES:
                if _is(port, rule.names, rule.ports):
                    findings.append(
                        Finding(host.address, port.number, rule.severity, rule.title,
                                rule.detail, rule.recommendation)
                    )  # fmt: skip
                    break
        has_http = any(_is(p, HTTP_NAMES, HTTP_PORTS) for p in host.ports)
        has_https = any(_is(p, HTTPS_NAMES, HTTPS_PORTS) for p in host.ports)
        if has_http and not has_https:
            findings.append(
                Finding(
                    host.address, None, Severity.LOW,
                    "Site web sans HTTPS",
                    "Le serveur web répond seulement en HTTP : le trafic n'est pas chiffré.",
                    "Activez HTTPS (par exemple avec un certificat Let's Encrypt).",
                )
            )  # fmt: skip
    order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
    return sorted(findings, key=lambda f: order[f.severity])
