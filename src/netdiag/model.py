from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Layer(StrEnum):
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    L4 = "L4"
    L6 = "L6"
    L7 = "L7"


class Status(StrEnum):
    OK = "ok"
    WARN = "warn"
    ERROR = "error"
    SKIPPED = "skipped"


class Mode(StrEnum):
    PRIVILEGED = "privileged"
    FALLBACK = "fallback"
    NA = "na"


@dataclass
class ProbeResult:
    layer: Layer
    name: str
    status: Status
    metrics: dict[str, Any] = field(default_factory=dict)
    mode: Mode = Mode.NA
    error: str | None = None
    target: str | None = None  # URL string, or None for host-level probes


@dataclass
class Verdict:
    bottleneck_layer: Layer | None
    bottleneck_phase: str | None
    location: str | None  # "local" | "isp" | "remote" | None
    summary: str
    evidence: list[str] = field(default_factory=list)


@dataclass
class TargetDiagnosis:
    target: str
    results: list[ProbeResult]
    verdict: Verdict


@dataclass
class Pass:
    hostname: str
    mode: Mode
    duration_ms: float
    host_results: list[ProbeResult]
    targets: list[TargetDiagnosis]
