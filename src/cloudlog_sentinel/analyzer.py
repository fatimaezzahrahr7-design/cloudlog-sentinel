"""Orchestration: parse files -> run detectors -> rank incidents."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Union

from .config import DetectionConfig
from .detectors import Detector, default_detectors
from .models import Incident, LogEvent
from .parser import LogParser

logger = logging.getLogger(__name__)


@dataclass
class AnalysisResult:
    events: List[LogEvent] = field(default_factory=list)
    incidents: List[Incident] = field(default_factory=list)
    files: List[str] = field(default_factory=list)
    skipped_lines: Dict[str, List[int]] = field(default_factory=dict)
    detector_errors: List[str] = field(default_factory=list)


class Analyzer:
    """Runs the whole pipeline. Parser, config and detectors are injectable for testing."""

    def __init__(
        self,
        config: Optional[DetectionConfig] = None,
        parser: Optional[LogParser] = None,
        detectors: Optional[Sequence[Detector]] = None,
    ) -> None:
        self.config = config or DetectionConfig()
        self.parser = parser or LogParser()
        self.detectors: List[Detector] = (
            list(detectors) if detectors is not None else default_detectors(self.config)
        )

    def analyze_files(self, paths: Iterable[Union[str, Path]]) -> AnalysisResult:
        events: List[LogEvent] = []
        files: List[str] = []
        skipped: Dict[str, List[int]] = {}
        for path in paths:
            parsed = self.parser.parse_file(path)
            files.append(str(path))
            events.extend(parsed.events)
            if parsed.skipped_lines:
                skipped[str(path)] = parsed.skipped_lines
        return self.analyze_events(events, files=files, skipped_lines=skipped)

    def analyze_events(
        self,
        events: Iterable[LogEvent],
        *,
        files: Sequence[str] = (),
        skipped_lines: Optional[Dict[str, List[int]]] = None,
    ) -> AnalysisResult:
        ordered = sorted(events, key=lambda e: e.timestamp)
        incidents: List[Incident] = []
        errors: List[str] = []
        for detector in self.detectors:
            try:
                incidents.extend(detector.detect(ordered))
            except Exception as exc:  # one faulty rule must not hide the others' findings
                logger.exception("detector %s failed", detector.name)
                errors.append(f"{detector.name}: {exc}")

        incidents.sort(
            key=lambda i: (
                -int(i.severity),
                i.first_seen,
                i.rule,
                i.title,
                tuple(i.sources),
                tuple(e.get("location", "") for e in i.evidence),
            )
        )
        for number, incident in enumerate(incidents, start=1):
            incident.id = f"INC-{number:03d}"
        return AnalysisResult(
            events=ordered,
            incidents=incidents,
            files=list(files),
            skipped_lines=dict(skipped_lines or {}),
            detector_errors=errors,
        )
