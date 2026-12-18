"""Reconnaissance du service et de sa version à partir de la bannière."""

from __future__ import annotations

import re

from vulnscan.models import Service

# Nom de service attendu sur les ports bien connus (noms de l'IANA, comme Nmap).
WELL_KNOWN: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 587: "submission", 993: "imaps", 995: "pop3s",
    1433: "ms-sql-s", 1521: "oracle", 2049: "nfs", 3306: "mysql", 3389: "ms-wbt-server",
    5432: "postgresql", 5900: "vnc", 5985: "wsman", 6379: "redis", 8000: "http",
    8080: "http", 8443: "https", 9200: "elasticsearch", 27017: "mongodb",
}  # fmt: skip

# (service, produit, expression) : le groupe « v » est la version, s'il est là.
# Version avec suffixe éventuel (« 1.3.5e », « 1.3.6rc2 ») : le couper ferait croire à une
# version plus ancienne et afficher des CVE déjà corrigées.
_V = r"(?P<v>\d+(?:\.\d+)*[a-z]*\d*)"

_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("ssh", "OpenSSH", re.compile(r"^SSH-[\d.]+-OpenSSH_(?:for_Windows_)?(?P<v>\d[\w.]*)")),
    ("ssh", "Dropbear sshd", re.compile(r"^SSH-[\d.]+-dropbear_(?P<v>[\w.]+)")),
    ("http", "Apache httpd", re.compile(r"^Server: Apache(?:/(?P<v>[\d.]+))?", re.M | re.I)),
    ("http", "nginx", re.compile(r"^Server: nginx(?:/(?P<v>[\d.]+))?", re.M | re.I)),
    (
        "http",
        "Microsoft IIS httpd",
        re.compile(r"^Server: Microsoft-IIS/(?P<v>[\d.]+)", re.M | re.I),
    ),
    ("http", "lighttpd", re.compile(r"^Server: lighttpd(?:/(?P<v>[\d.]+))?", re.M | re.I)),
    ("ftp", "vsftpd", re.compile(r"^220.*vsFTPd (?P<v>[\d.]+)", re.I)),
    ("ftp", "ProFTPD", re.compile(rf"^220.*ProFTPD {_V}", re.I)),
    (
        "ftp",
        "FileZilla ftpd",
        re.compile(rf"^220.*FileZilla Server(?: version)? {_V}", re.I),
    ),
    ("smtp", "Postfix smtpd", re.compile(r"^220.*ESMTP Postfix", re.I)),
    ("smtp", "Exim smtpd", re.compile(r"^220.*Exim (?P<v>[\d.]+)", re.I)),
    # Poignée de main MySQL : octet 0x0a puis la version. MariaDB s'annonce aussi
    # « 5.5.5-10.6.12-MariaDB » : on teste MariaDB d'abord pour ne pas les confondre.
    ("mysql", "MariaDB", re.compile(r"\n(?:5\.5\.5-)?(?P<v>\d+\.\d+\.\d+)-MariaDB")),
    (
        "mysql",
        "MySQL",
        re.compile(
            r"\n(?P<v>\d+\.\d+\.\d+)[\w.-]*\x00.*(?:mysql_native_password|caching_sha2_password)",
            re.S,
        ),
    ),
    ("redis", "Redis", re.compile(r"^-NOAUTH|^\$\d+\r\n# Server", re.M)),
]


def identify(port: int, banner: str | None) -> Service:
    """Devine le service : d'abord par la bannière, sinon par le numéro de port."""
    if banner:
        for name, product, pattern in _PATTERNS:
            match = pattern.search(banner)
            if match:
                version = match.groupdict().get("v")
                return Service(name=name, product=product, version=version, banner=banner)
        # Une réponse HTTP sans en-tête Server reconnu reste du HTTP.
        if banner.startswith("HTTP/"):
            return Service(name="http", banner=banner)
    return Service(name=WELL_KNOWN.get(port), banner=banner)
