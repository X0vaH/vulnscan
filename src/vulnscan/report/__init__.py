"""Rapports : HTML pour les humains, JSON pour les outils."""

from __future__ import annotations

import json
from pathlib import Path

from vulnscan.models import ScanResult
from vulnscan.report.html import render_html
from vulnscan.report.json_report import to_dict

__all__ = ["render_html", "to_dict", "write_reports"]


def write_reports(result: ScanResult, base: Path) -> tuple[Path, Path]:
    """Écrit <base>.html et <base>.json ; rend leurs chemins."""
    base = Path(base)
    base.parent.mkdir(parents=True, exist_ok=True)
    html_path = base.with_name(base.name + ".html")
    json_path = base.with_name(base.name + ".json")
    html_path.write_text(render_html(result), encoding="utf-8")
    json_path.write_text(
        json.dumps(to_dict(result), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return html_path, json_path
