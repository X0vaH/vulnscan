"""Failles connues : interrogation de l'API publique NVD 2.0 (seulement avec --cve).

On demande à NVD toutes les CVE d'un produit (vendeur + produit CPE), puis on garde
localement celles dont une configuration couvre la version détectée. Rien n'est affirmé
pour un produit absent de la table ou une version qu'on ne sait pas comparer.
"""

from __future__ import annotations

import hashlib
import http.client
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
CACHE_TTL = 24 * 3600
PAGE_SIZE = 2000
MAX_PAGES = 10

# Produit détecté (en minuscules) → couples (vendeur, produit) des CPE de NVD.
PRODUCTS: dict[str, list[tuple[str, str]]] = {
    "openssh": [("openbsd", "openssh")],
    "apache httpd": [("apache", "http_server")],
    "nginx": [("f5", "nginx"), ("nginx", "nginx")],
    "microsoft iis httpd": [("microsoft", "internet_information_services")],
    "lighttpd": [("lighttpd", "lighttpd")],
    "vsftpd": [("beasts", "vsftpd")],
    "proftpd": [("proftpd", "proftpd")],
    "exim smtpd": [("exim", "exim")],
    "postfix smtpd": [("postfix", "postfix")],
    "mysql": [("oracle", "mysql"), ("mysql", "mysql")],
    "mariadb": [("mariadb", "mariadb")],
    "redis": [("redis", "redis"), ("redislabs", "redis")],
}

_DISTRO = r"(?:ubuntu|debian|raspbian|freebsd|fedora|red hat|centos|alpine)"
_VERSION_RE = re.compile(
    rf"^(?P<v>\d+(?:\.\d+)*(?:[a-z]\d*)?)(?:[-+~]\S*)?(?:\s+{_DISTRO}\b.*)?$", re.I
)
_KEY_RE = re.compile(r"^(\d+(?:\.\d+)*)([a-z]?)(\d*)$")
# MariaDB s'annonce « 5.5.5-10.6.12-MariaDB » : le « 5.5.5- » de compatibilité n'est pas la version.
_MARIADB_PREFIX = re.compile(r"^5\.5\.5-(?=\d+\.\d+)")
# Préversion (« -rc1 », « ~beta2 ») : pas la version finale, donc non comparable.
_PRERELEASE = re.compile(r"^[-+~.]?(?:rc|alpha|beta|pre|dev)", re.I)


class NvdError(RuntimeError):
    """NVD injoignable, refus ou réponse illisible."""


def normalize_version(raw: str | None) -> str | None:
    """« 8.9p1 Ubuntu 3ubuntu0.10 » → « 8.9p1 » ; None si la version n'est pas comparable."""
    if not raw:
        return None
    text = _MARIADB_PREFIX.sub("", raw.strip())
    match = _VERSION_RE.match(text)
    if not match or _PRERELEASE.match(text[match.end("v") :]):
        return None
    return match.group("v").lower()


def _key(version: str) -> tuple[int, ...] | None:
    """Clé de comparaison : chiffres complétés par des zéros, puis lettre et numéro (« p1 »)."""
    match = _KEY_RE.match(version.strip().lower())
    if not match:
        return None
    nums = [int(n) for n in match.group(1).split(".")]
    nums += [0] * (6 - len(nums))
    letter = ord(match.group(2)) if match.group(2) else 0
    return (*nums[:6], letter, int(match.group(3) or 0))


def _affects(match: dict, pairs: list[tuple[str, str]], version: str) -> bool:
    """Vrai si une entrée cpeMatch de NVD couvre ce vendeur/produit et cette version."""
    if not isinstance(match, dict) or match.get("vulnerable") is not True:
        return False
    parts = str(match.get("criteria", "")).split(":")
    if len(parts) < 7 or (parts[3], parts[4]) not in pairs:
        return False
    v = _key(version)
    if v is None:
        return False
    # CPE : « * » = n'importe quelle valeur, « - » = aucune valeur (pas de mise à jour).
    exact, update = parts[5], parts[6]
    if exact == "-":
        return False
    if exact not in ("*", ""):
        target = _key(exact)
        if update in ("*", "") and target is not None and target[6:] == (0, 0):
            # « 7.4:* » = toutes les mises à jour de 7.4 (« 7.4p1 » compris).
            return target[:6] == v[:6]
        if update in ("*", ""):  # la version porte déjà sa lettre (« 1.3.5e ») : égalité stricte
            return target == v
        return _key(exact if update == "-" else exact + update) == v
    checks = {
        "versionStartIncluding": lambda b: v >= b,
        "versionStartExcluding": lambda b: v > b,
        "versionEndIncluding": lambda b: v <= b,
        "versionEndExcluding": lambda b: v < b,
    }
    present = [(k, c) for k, c in checks.items() if k in match]
    if not present:
        return False  # « toutes les versions » sans borne : trop vague pour l'affirmer
    for name, check in present:
        bound = _key(str(match[name]))
        if bound is None or not check(bound):
            return False
    return True


def _list(value) -> list:
    return value if isinstance(value, list) else []


def _score(metrics) -> float | None:
    if not isinstance(metrics, dict):
        return None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in _list(metrics.get(key)):
            data = entry.get("cvssData", {}) if isinstance(entry, dict) else {}
            score = data.get("baseScore") if isinstance(data, dict) else None
            if isinstance(score, (int, float)):
                return float(score)
    return None


def _summary(descriptions) -> str:
    for lang in ("fr", "en"):
        for d in _list(descriptions):
            if isinstance(d, dict) and d.get("lang") == lang:
                return str(d.get("value", ""))
    return ""


def _http_message(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in (403, 429):
            return f"NVD a refusé la requête (HTTP {exc.code}, trop de requêtes ou clé invalide)."
        return f"NVD a répondu par une erreur HTTP {exc.code}."
    return "NVD est injoignable (réseau, délai dépassé ou réponse coupée)."


class NvdClient:
    def __init__(
        self,
        api_key: str | None,
        cache_dir: Path,
        opener: Callable = urllib.request.urlopen,
        sleep: Callable[[float], None] = time.sleep,
        products: dict[str, list[tuple[str, str]]] | None = None,
    ) -> None:
        self.api_key = api_key
        self.cache_dir = Path(cache_dir)
        self.opener = opener
        self.sleep = sleep
        self.products = PRODUCTS if products is None else products
        self.delay = DELAY_WITH_KEY if api_key else DELAY_WITHOUT_KEY
        self._last_call: float | None = None

    def pairs_for(self, product: str | None) -> list[tuple[str, str]]:
        return self.products.get((product or "").lower(), [])

    def _request(self, params: dict) -> dict:
        if self._last_call is not None:
            wait = self.delay - (time.monotonic() - self._last_call)
            if wait > 0:
                self.sleep(wait)
        url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
        request = urllib.request.Request(url)  # noqa: S310 — URL https fixe
        request.add_header("User-Agent", "vulnscan")
        if self.api_key:
            request.add_header("apiKey", self.api_key)
        try:
            with self.opener(request, timeout=30) as response:
                raw = response.read()
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            raise NvdError(_http_message(exc)) from exc
        finally:
            self._last_call = time.monotonic()
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise NvdError("Réponse de NVD illisible.") from exc
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            raise NvdError("Réponse de NVD au format inattendu.")
        return data

    def _fetch_product(self, vendor: str, product: str) -> list:
        """Toutes les CVE d'un produit, avec pagination et cache de 24 h."""
        match_string = f"cpe:2.3:a:{vendor}:{product}"
        name = hashlib.sha256(match_string.encode()).hexdigest()[:24] + ".json"
        cache = self.cache_dir / name
        if cache.exists() and time.time() - cache.stat().st_mtime < CACHE_TTL:
            try:
                cached = json.loads(cache.read_text(encoding="utf-8"))
                if isinstance(cached, list):
                    return cached
            except (ValueError, OSError):
                pass
            cache.unlink(missing_ok=True)  # illisible : on redemande
        items: list = []
        start = 0
        for _ in range(MAX_PAGES):
            page = self._request(
                {
                    "virtualMatchString": match_string,
                    "resultsPerPage": PAGE_SIZE,
                    "startIndex": start,
                }
            )
            batch = page["vulnerabilities"]
            items.extend(batch)
            total = page.get("totalResults")
            start += len(batch)
            if not batch or not isinstance(total, int) or start >= total:
                break
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(items), encoding="utf-8")
        return items

    def lookup(self, service: Service) -> list[Cve]:
        """CVE dont une configuration NVD couvre ce produit et cette version, triées par score."""
        pairs = self.pairs_for(service.product)
        version = normalize_version(service.version)
        if not pairs or version is None:
            return []
        found: dict[str, Cve] = {}
        for vendor, product in pairs:
            for item in self._fetch_product(vendor, product):
                cve = item.get("cve") if isinstance(item, dict) else None
                if not isinstance(cve, dict) or not isinstance(cve.get("id"), str):
                    continue
                matches = [
                    m
                    for conf in _list(cve.get("configurations"))
                    if isinstance(conf, dict)
                    for node in _list(conf.get("nodes"))
                    if isinstance(node, dict)
                    for m in _list(node.get("cpeMatch"))
                ]
                if any(_affects(m, pairs, version) for m in matches):
                    found[cve["id"]] = Cve(
                        id=cve["id"],
                        score=_score(cve.get("metrics")),
                        summary=_summary(cve.get("descriptions")),
                        url=DETAIL_URL + urllib.parse.quote(cve["id"]),
                    )
        return sorted(
            found.values(), key=lambda c: c.score if c.score is not None else -1, reverse=True
        )


def enrich(hosts: list[Host], client: NvdClient) -> list[str]:
    """Remplit host.cves ; rend les avertissements. Une erreur NVD arrête les requêtes."""
    warnings: list[str] = []
    unmapped: set[str] = set()
    for host in hosts:
        for port in host.ports:
            service = port.service
            if not service.product or not service.version:
                continue
            if not client.pairs_for(service.product):
                unmapped.add(service.product)
                continue
            if normalize_version(service.version) is None:
                warnings.append(
                    f"{host.address}:{port.number} : version « {service.version} » de "
                    f"{service.product} non comparable, CVE non recherchées."
                )
                continue
            try:
                cves = client.lookup(service)
            except NvdError as exc:
                warnings.append(f"Recherche de CVE interrompue (NVD) : {exc}")
                return warnings
            if cves:
                host.cves[port.number] = cves
    if unmapped:
        names = ", ".join(sorted(unmapped))
        warnings.append(f"Produits sans correspondance NVD connue, CVE non recherchées : {names}.")
    return warnings
