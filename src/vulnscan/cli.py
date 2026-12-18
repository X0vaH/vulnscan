"""Ligne de commande : vulnscan <cible> [options]."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from datetime import datetime
from pathlib import Path

from vulnscan import __version__
from vulnscan.cve import NvdClient, enrich
from vulnscan.engines.native import scan_native
from vulnscan.engines.nmap import NmapFailed, NmapNotFound, scan_nmap
from vulnscan.models import ScanResult
from vulnscan.report import write_reports
from vulnscan.rules import evaluate
from vulnscan.targets import TargetError, parse_ports, parse_targets


class _Parser(argparse.ArgumentParser):
    """argparse avec les messages d'erreur en français."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(2, f"vulnscan : erreur : {message}\n")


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
        default="rapport",
        help="nom des rapports sans extension (défaut : rapport)",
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
    p.add_argument("--version", action="version", version=f"vulnscan {__version__}")
    return p


def _cache_dir() -> Path:
    root = os.environ.get("LOCALAPPDATA") or Path.home() / ".cache"
    return Path(root) / "vulnscan" / "nvd"


def _say(message: str) -> None:
    print(message, file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.delai <= 0 or args.simultanes < 1:
        _say("vulnscan : --delai doit être positif et --simultanes au moins 1.")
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
    except (NmapNotFound, NmapFailed) as exc:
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
        result.warnings.extend(enrich(found, client))
    result.finished = datetime.now()

    html_path, json_path = write_reports(result, Path(args.sortie))
    for w in result.warnings:
        _say(f"Avertissement : {w}")
    _say(
        f"{len(found)} machine(s), {sum(len(h.ports) for h in found)} port(s) ouvert(s), "
        f"{len(result.findings)} alerte(s). Rapport : {html_path} (et {json_path.name})"
    )
    return 0
