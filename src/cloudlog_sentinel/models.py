"""Core data models shared across CloudLog Sentinel."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any, Dict, List, Optional, Sequence


def iso_utc(value: datetime) -> str:
    """Format a datetime as an ISO-8601 UTC string, e.g. ``2026-12-10T09:14:00Z``."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Level(IntEnum):
    """Normalised level of a single log event."""

    INFO = 10
    WARNING = 20
    ERROR = 30
    CRITICAL = 40

    @classmethod
    def parse(cls, value: object) -> Optional["Level"]:
        """Map a raw level (``warn``, ``FATAL``, ...) to a Level, or None if unknown."""
        return _LEVEL_ALIASES.get(str(value).strip().upper())


_LEVEL_ALIASES: Dict[str, Level] = {
    "DEBUG": Level.INFO,
    "TRACE": Level.INFO,
    "INFO": Level.INFO,
    "NOTICE": Level.INFO,
    "WARN": Level.WARNING,
    "WARNING": Level.WARNING,
    "ERR": Level.ERROR,
    "ERROR": Level.ERROR,
    "SEVERE": Level.ERROR,
    "CRIT": Level.CRITICAL,
    "CRITICAL": Level.CRITICAL,
    "FATAL": Level.CRITICAL,
    "ALERT": Level.CRITICAL,
    "EMERG": Level.CRITICAL,
    "EMERGENCY": Level.CRITICAL,
}


class Severity(IntEnum):
    """Severity of a detected incident."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def escalate(self) -> "Severity":
        """Return the next severity, capped at CRITICAL."""
        return Severity(min(int(self) + 1, int(Severity.CRITICAL)))

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity '{value}' (expected one of: {valid})") from exc


@dataclass
class LogEvent:
    """One parsed log record."""

    timestamp: datetime
    level: Level
    source: str
    message: str
    line_no: int
    file: str = ""
    host: Optional[str] = None
    ip: Optional[str] = None
    fmt: str = "text"  # "json" | "text" | "syslog"
    level_inferred: bool = False
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line_no}" if self.file else f"line {self.line_no}"


@dataclass
class Incident:
    """A detected incident: a group of related events plus a severity and advice."""

    rule: str
    title: str
    severity: Severity
    description: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    sources: List[str]
    evidence: List[Dict[str, Any]]
    recommendation: str
    id: str = ""

    @classmethod
    def from_events(
        cls,
        *,
        rule: str,
        title: str,
        severity: Severity,
        description: str,
        events: Sequence[LogEvent],
        recommendation: str,
        max_evidence: int = 5,
    ) -> "Incident":
        """Build an incident from its events; evidence keeps the first events and the last one."""
        ordered = sorted(events, key=lambda e: e.timestamp)
        picked = ordered if len(ordered) <= max_evidence else ordered[: max_evidence - 1] + ordered[-1:]
        evidence = [
            {
                "location": e.location,
                "timestamp": iso_utc(e.timestamp),
                "level": e.level.name,
                "message": " ".join(e.message.split())[:300],
            }
            for e in picked
        ]
        return cls(
            rule=rule,
            title=title,
            severity=severity,
            description=description,
            first_seen=ordered[0].timestamp,
            last_seen=ordered[-1].timestamp,
            event_count=len(ordered),
            sources=sorted({e.source for e in ordered}),
            evidence=evidence,
            recommendation=recommendation,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity.name,
            "description": self.description,
            "first_seen": iso_utc(self.first_seen),
            "last_seen": iso_utc(self.last_seen),
            "duration_seconds": int((self.last_seen - self.first_seen).total_seconds()),
            "event_count": self.event_count,
            "sources": self.sources,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
        }
