"""Rapport HTML autonome : un seul fichier, CSS intégré, aucun appel externe."""

from __future__ import annotations

from collections import Counter

from jinja2 import Environment, PackageLoader, select_autoescape

from vulnscan.models import ScanResult, Severity

# Échappement automatique : bannières et en-têtes viennent du réseau, donc non fiables.
_env = Environment(
    loader=PackageLoader("vulnscan", "report"),
    autoescape=select_autoescape(["html", "j2"], default=True),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _or_unknown(value: object) -> object:
    return "indisponible" if value is None or value == "" else value


_env.filters["ou_indispo"] = _or_unknown


def _readable(text: str | None) -> str:
    """Remplace les caractères de contrôle et illisibles d'une bannière par « · »."""
    if not text:
        return ""
    return "".join(c if c.isprintable() or c in "\n\t" else "·" for c in text).replace(
        "\ufffd", "·"
    )


_env.filters["lisible"] = _readable
# Classe CSS de chaque gravité (sans accent).
_env.filters["classe"] = {
    Severity.HIGH: "eleve",
    Severity.MEDIUM: "moyenne",
    Severity.LOW: "faible",
}.get


def render_html(result: ScanResult) -> str:
    counts = Counter(f.severity for f in result.findings)
    findings_by_host: dict[str, list] = {}
    for f in result.findings:
        findings_by_host.setdefault(f.host, []).append(f)
    template = _env.get_template("template.html.j2")
    return template.render(
        r=result,
        duration=int((result.finished - result.started).total_seconds()),
        open_ports=sum(len(h.ports) for h in result.hosts),
        cve_total=sum(len(c) for h in result.hosts for c in h.cves.values()),
        counts={s: counts.get(s, 0) for s in Severity},
        findings_by_host=findings_by_host,
        Severity=Severity,
    )
