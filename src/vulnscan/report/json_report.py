"""Export JSON des résultats, pour d'autres outils."""

from __future__ import annotations

from dataclasses import asdict
from enum import Enum

from vulnscan.models import ScanResult


def _plain(value):
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def to_dict(result: ScanResult) -> dict:
    data = _plain(asdict(result))
    data["started"] = result.started.isoformat(timespec="seconds")
    data["finished"] = result.finished.isoformat(timespec="seconds")
    return data
