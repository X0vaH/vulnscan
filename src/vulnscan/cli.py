"""Ligne de commande : vulnscan <cible> [options]."""

from __future__ import annotations

import argparse
import asyncio
import math
import os
import re
import sys
from datetime import datetime
from pathlib import Path

from vulnscan import __version__
from vulnscan.cve import NvdClient, enrich
from vulnscan.engines.native import TooManyOpenFiles, scan_native
from vulnscan.engines.nmap import NmapFailed, NmapNotFound, scan_nmap
from vulnscan.models import ScanResult
from vulnscan.report import write_reports
from vulnscan.rules import evaluate
from vulnscan.targets import TargetError, parse_ports, parse_targets

# Messages d'erreur d'argparse (en anglais dans Python) et leur traduction.
_ARGPARSE_FR = (
    (r"the following arguments are required: (.+)", r"argument obligatoire manquant : \1"),
    (r"argument (\S+): invalid choice: (\S+) \(choose from (.+)\)",
     r"option \1 : choix invalide \2 (choix possibles : \3)"),
    (r"argument (\S+): invalid \w+ value: (.+)", r"option \1 : valeur invalide \2"),
    (r"argument (\S+): expected one argument", r"l'option \1 attend une valeur"),
    (r"unrecognized arguments: (.+)", r"arguments non reconnus : \1"),
)  # fmt: skip


def _translate(message: str) -> str:
    for pattern, french in _ARGPARSE_FR:
        if re.fullmatch(pattern, message):
            return re.sub(pattern, french, message)
    return "arguments invalides (voir vulnscan --aide)"


class _Parser(argparse.ArgumentParser):
    """argparse avec les messages d'erreur en français."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(2, f"vulnscan : erreur : {_translate(message)}\n")


class _Formatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions, groups, prefix or "utilisation : ")


def _build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="vulnscan",
        description="Analyse un réseau : ports ouverts, services, alertes et rapport HTML. "
        "À utiliser seulement sur des réseaux que vous avez le droit d'analyser.",
        add_help=False,
        formatter_class=_Formatter,
    )
    p._positionals.title = "argument"
    p._optionals.title = "options"
    p.add_argument("cible", help="adresse, plage CIDR (192.168.1.0/24) ou nom d'hôte")
    p.add_argument(
        "-p", "--ports", help="ports à tester, ex. 22,80,1-1024 (défaut : ~100 courants)"
    )
    p.add_argument(
        "--moteur", choices=["python", "nmap"], default="python",
        help="moteur de scan (défaut : python ; nmap doit être installé)",
    )  # fmt: skip
    p.add_argument(
        "--cve", action="store_true", help="chercher les failles connues dans NVD (internet)"
    )
    p.add_argument(
        "-o",
        "--sortie",
        default=None,
        help="nom des rapports sans extension (défaut : rapports/rapport-<date>_<heure>)",
    )
    p.add_argument(
        "--delai", type=float, default=1.0, help="délai par connexion en secondes (défaut : 1)"
    )
    p.add_argument(
        "--simultanes", type=int, default=200, help="connexions simultanées (défaut : 200)"
    )
    p.add_argument(
        "--autorise", action="store_true", help="je suis autorisé à scanner une cible publique"
    )
    p.add_argument("-h", "--aide", action="help", help="afficher cette aide et quitter")
    p.add_argument(
        "--version",
        action="version",
        version=f"vulnscan {__version__}",
        help="afficher la version et quitter",
    )
    return p


def _cache_dir() -> Path:
    root = os.environ.get("LOCALAPPDATA") or Path.home() / ".cache"
    return Path(root) / "vulnscan" / "nvd"


REPORT_DIR = Path("rapports")


def _default_base(when: datetime) -> Path:
    """rapports/rapport-2026-12-18_14-51-30, avec -2, -3… si le nom est déjà pris."""
    stem = f"rapport-{when:%Y-%m-%d_%H-%M-%S}"
    base, n = REPORT_DIR / stem, 2
    while (
        base.with_name(base.name + ".html").exists() or base.with_name(base.name + ".json").exists()
    ):
        base, n = REPORT_DIR / f"{stem}-{n}", n + 1
    return base


def _say(message: str) -> None:
    print(message, file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if not (math.isfinite(args.delai) and 0 < args.delai <= 60):
        _say("vulnscan : --delai doit être un nombre entre 0 et 60 secondes.")
        return 2
    if not 1 <= args.simultanes <= 5000:
        _say("vulnscan : --simultanes doit être entre 1 et 5000.")
        return 2
    try:
        hosts = parse_targets(args.cible, authorized=args.autorise)
        ports = parse_ports(args.ports)
    except TargetError as exc:
        _say(f"vulnscan : {exc}")
        return 2

    started = datetime.now()
    _say(f"Scan de {len(hosts)} adresse(s) sur {len(ports)} port(s), moteur {args.moteur}…")
    try:
        if args.moteur == "nmap":
            found = scan_nmap(hosts, ports, timeout=args.delai)
        else:
            found = asyncio.run(scan_native(hosts, ports, args.delai, args.simultanes))
    except (NmapNotFound, NmapFailed, TooManyOpenFiles) as exc:
        _say(f"vulnscan : {exc}")
        return 2
    except KeyboardInterrupt:
        _say("Scan interrompu.")
        return 130

    result = ScanResult(args.cible, args.moteur, started, started, found)
    result.findings = evaluate(found)
    if args.cve:
        _say("Recherche des failles connues dans NVD…")
        client = NvdClient(api_key=os.environ.get("NVD_API_KEY"), cache_dir=_cache_dir())
        try:
            result.warnings.extend(enrich(found, client))
        except KeyboardInterrupt:
            result.warnings.append("Recherche de CVE interrompue par l'utilisateur.")
        except Exception as exc:  # noqa: BLE001 — l'enrichissement ne doit jamais perdre le scan
            result.warnings.append(
                f"Recherche de CVE interrompue par une erreur inattendue : {exc!r}"
            )
    result.finished = datetime.now()

    base = Path(args.sortie) if args.sortie else _default_base(started)
    try:
        html_path, json_path = write_reports(result, base)
    except OSError as exc:
        _say(f"vulnscan : impossible d'écrire le rapport ({base}) : {exc.strerror or exc}")
        return 2
    for w in result.warnings:
        _say(f"Avertissement : {w}")
    _say(
        f"{len(found)} machine(s), {sum(len(h.ports) for h in found)} port(s) ouvert(s), "
        f"{len(result.findings)} alerte(s).\nRapport : {html_path.resolve()} (et {json_path.name})"
    )
    return 0
