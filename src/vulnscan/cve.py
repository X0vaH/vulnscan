"""Failles connues : interrogation de l'API publique NVD 2.0 (seulement avec --cve)."""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path

from vulnscan.models import Cve, Host, Service

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DETAIL_URL = "https://nvd.nist.gov/vuln/detail/"
# Limites publiques de NVD : 5 requêtes / 30 s sans clé, 50 / 30 s avec une clé.
DELAY_WITHOUT_KEY = 6.0
DELAY_WITH_KEY = 0.6


# Produit détecté → (mots-clés pour NVD, nom du produit dans les CPE de NVD).
PRODUCTS: dict[str, tuple[str, str]] = {
    "openssh": ("OpenSSH", "openssh"),
    "dropbear sshd": ("Dropbear SSH", "dropbear_ssh_server"),
    "apache httpd": ("Apache HTTP Server", "http_server"),
    "nginx": ("nginx", "nginx"),
    "microsoft iis httpd": ("Microsoft IIS", "internet_information_services"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "vsftpd": ("vsftpd", "vsftpd"),
    "proftpd": ("ProFTPD", "proftpd"),
    "filezilla ftpd": ("FileZilla Server", "filezilla_server"),
    "exim smtpd": ("Exim", "exim"),
    "postfix smtpd": ("Postfix", "postfix"),
    "mysql": ("MySQL", "mysql"),
    "mariadb": ("MariaDB", "mariadb"),
    "redis": ("Redis", "redis"),
}


def _product_names(product: str) -> tuple[str, str]:
    key = product.lower()
    return PRODUCTS.get(key, (product, key.replace(" ", "_")))


class NvdError(RuntimeError):
    """NVD injoignable, refus ou réponse illisible."""


def _version_tuple(version: str) -> tuple[int, ...]:
    """« 8.9p1 » → (8, 9, 1) : assez pour comparer des bornes de versions."""
    return tuple(int(n) for n in re.findall(r"\d+", version))


def _cpe_product(criteria: str) -> str:
    parts = criteria.split(":")
    return parts[4] if len(parts) > 5 else ""


def _cpe_version(criteria: str) -> str:
    parts = criteria.split(":")
    return parts[5] if len(parts) > 5 else ""


def _affects(match: dict, product: str, version: str) -> bool:
    """Vrai si une entrée cpeMatch de NVD couvre ce produit et cette version."""
    if not match.get("vulnerable", False):
        return False
    criteria = match.get("criteria", "")
    if _cpe_product(criteria) != _product_names(product)[1]:
        return False
    exact = _cpe_version(criteria)
    v = _version_tuple(version)
    if exact not in ("*", "-", ""):
        return _version_tuple(exact) == v
    bounds = {
        "versionStartIncluding": lambda b: v >= b,
        "versionStartExcluding": lambda b: v > b,
        "versionEndIncluding": lambda b: v <= b,
        "versionEndExcluding": lambda b: v < b,
    }
    present = [(k, check) for k, check in bounds.items() if k in match]
    if not present:
        return False  # « toutes les versions » sans borne : trop vague pour l'affirmer
    return all(check(_version_tuple(match[k])) for k, check in present)


def _score(metrics: dict) -> float | None:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key, []):
            score = entry.get("cvssData", {}).get("baseScore")
            if isinstance(score, int | float):
                return float(score)
    return None


def _summary(descriptions: list[dict]) -> str:
    for lang in ("fr", "en"):
        for d in descriptions:
            if d.get("lang") == lang:
                return str(d.get("value", ""))
    return ""


class NvdClient:
    def __init__(
        self,
        api_key: str | None,
        cache_dir: Path,
        opener: Callable = urllib.request.urlopen,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.api_key = api_key
        self.cache_dir = Path(cache_dir)
        self.opener = opener
        self.sleep = sleep
        self.delay = DELAY_WITH_KEY if api_key else DELAY_WITHOUT_KEY
        self._last_call: float | None = None

    def _fetch(self, keyword: str) -> dict:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        cache = self.cache_dir / (hashlib.sha256(keyword.encode()).hexdigest()[:24] + ".json")
        if cache.exists():
            return json.loads(cache.read_text(encoding="utf-8"))
        if self._last_call is not None:
            wait = self.delay - (time.monotonic() - self._last_call)
            if wait > 0:
                self.sleep(wait)
        query = urllib.parse.urlencode({"keywordSearch": keyword})
        request = urllib.request.Request(f"{NVD_URL}?{query}")  # noqa: S310 — URL https fixe
        request.add_header("User-Agent", "vulnscan")
        if self.api_key:
            request.add_header("apiKey", self.api_key)
        try:
            with self.opener(request, timeout=30) as response:
                raw = response.read()
        except (urllib.error.URLError, OSError) as exc:
            raise NvdError(f"NVD injoignable ou refus : {exc}") from exc
        finally:
            self._last_call = time.monotonic()
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise NvdError("Réponse NVD illisible.") from exc
        cache.write_text(json.dumps(data), encoding="utf-8")
        return data

    def lookup(self, service: Service) -> list[Cve]:
        """CVE dont la configuration NVD couvre ce produit et cette version, triées par score."""
        if not service.product or not service.version:
            return []
        keyword = _product_names(service.product)[0]
        data = self._fetch(f"{keyword} {service.version}")
        found: list[Cve] = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            matches = [
                m
                for conf in cve.get("configurations", [])
                for node in conf.get("nodes", [])
                for m in node.get("cpeMatch", [])
            ]
            if any(_affects(m, service.product, service.version) for m in matches):
                found.append(
                    Cve(
                        id=cve["id"],
                        score=_score(cve.get("metrics", {})),
                        summary=_summary(cve.get("descriptions", [])),
                        url=DETAIL_URL + cve["id"],
                    )
                )
        return sorted(found, key=lambda c: c.score if c.score is not None else -1, reverse=True)


def enrich(hosts: list[Host], client: NvdClient) -> list[str]:
    """Remplit host.cves ; rend les avertissements. Une erreur NVD arrête les requêtes."""
    for host in hosts:
        for port in host.ports:
            try:
                cves = client.lookup(port.service)
            except NvdError as exc:
                return [f"Recherche de CVE interrompue (NVD) : {exc}"]
            if cves:
                host.cves[port.number] = cves
    return []
