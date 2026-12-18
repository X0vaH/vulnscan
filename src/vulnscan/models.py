"""Modèle de résultats commun aux deux moteurs de scan."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class Severity(Enum):
    LOW = "faible"
    MEDIUM = "moyenne"
    HIGH = "élevée"


@dataclass
class Service:
    name: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None


@dataclass
class Port:
    number: int
    service: Service = field(default_factory=Service)
    protocol: str = "tcp"


@dataclass
class Cve:
    id: str
    score: float | None
    summary: str
    url: str


@dataclass
class Host:
    address: str
    ports: list[Port] = field(default_factory=list)
    # CVE par numéro de port
    cves: dict[int, list[Cve]] = field(default_factory=dict)


@dataclass
class Finding:
    host: str
    port: int | None
    severity: Severity
    title: str
    detail: str
    recommendation: str


@dataclass
class ScanResult:
    target: str
    engine: str
    started: datetime
    finished: datetime
    hosts: list[Host] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
