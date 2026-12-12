"""JSON and Markdown incident reports. Both are rendered from the same report dictionary."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .analyzer import AnalysisResult
from .errors import ReportError
from .models import Level, Severity, iso_utc


def build_report(
    result: AnalysisResult,
    *,
    generated_at: Optional[datetime] = None,
    min_severity: Severity = Severity.LOW,
) -> Dict[str, Any]:
    """Build the report dictionary (JSON-serialisable)."""
    generated = generated_at or datetime.now(timezone.utc)
    incidents = [i for i in result.incidents if i.severity >= min_severity]
    per_file = Counter(e.file for e in result.events)
    per_level = Counter(e.level for e in result.events)
    per_severity = Counter(i.severity for i in incidents)
    time_range = (
        {"start": iso_utc(result.events[0].timestamp), "end": iso_utc(result.events[-1].timestamp)}
        if result.events
        else None
    )
    return {
        "tool": {"name": "CloudLog Sentinel", "version": __version__},
        "generated_at": iso_utc(generated),
        "inputs": [
            {
                "file": name,
                "events": per_file.get(name, 0),
                "skipped_lines": len(result.skipped_lines.get(name, [])),
            }
            for name in result.files
        ],
        "summary": {
            "total_events": len(result.events),
            "events_by_level": {lvl.name: per_level.get(lvl, 0) for lvl in Level},
            "skipped_lines": sum(len(v) for v in result.skipped_lines.values()),
            "time_range": time_range,
            "min_severity": min_severity.name,
            "incident_count": len(incidents),
            "incidents_by_severity": {
                sev.name: per_severity.get(sev, 0) for sev in sorted(Severity, reverse=True)
            },
            "detector_errors": list(result.detector_errors),
        },
        "incidents": [i.to_dict() for i in incidents],
    }


def _fmt_duration(seconds: int) -> str:
    minutes, secs = divmod(int(seconds), 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}m {secs}s"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _cell(value: object) -> str:
    """Make a value safe inside a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("`", "'").replace("\n", " ")


def _pretty(ts: str) -> str:
    return ts.replace("T", " ").replace("Z", " UTC")


def render_markdown(report: Dict[str, Any]) -> str:
    """Render the report dictionary as a Markdown document."""
    summary = report["summary"]
    tool = report["tool"]
    out: List[str] = [
        "# CloudLog Sentinel - Incident Report",
        "",
        f"_Generated {_pretty(report['generated_at'])} by {tool['name']} v{tool['version']}_",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Files analysed | {len(report['inputs'])} |",
        f"| Events parsed | {summary['total_events']} |",
        f"| Lines skipped (unparseable) | {summary['skipped_lines']} |",
    ]
    if summary["time_range"]:
        window = f"{_pretty(summary['time_range']['start'])} to {_pretty(summary['time_range']['end'])}"
        out.append(f"| Time range | {window} |")
    out += [f"| Incidents detected | {summary['incident_count']} |", ""]

    out += ["**Incidents by severity**", "", "| Severity | Count |", "| --- | ---: |"]
    out += [f"| {sev} | {n} |" for sev, n in summary["incidents_by_severity"].items()]
    out += ["", "**Events by level**", "", "| Level | Count |", "| --- | ---: |"]
    out += [f"| {lvl} | {n} |" for lvl, n in summary["events_by_level"].items()]
    out += ["", "**Inputs**", "", "| File | Events | Skipped lines |", "| --- | ---: | ---: |"]
    out += [f"| `{_cell(i['file'])}` | {i['events']} | {i['skipped_lines']} |" for i in report["inputs"]]

    out += ["", "## Incidents", ""]
    if not report["incidents"]:
        out += ["No incidents detected.", ""]
    for inc in report["incidents"]:
        out += [
            f"### {inc['id']} - [{inc['severity']}] {_cell(inc['title'])}",
            "",
            f"- **Rule:** `{inc['rule']}`",
            f"- **Window:** {_pretty(inc['first_seen'])} to {_pretty(inc['last_seen'])} "
            f"({_fmt_duration(inc['duration_seconds'])})",
            f"- **Events:** {inc['event_count']}",
            f"- **Sources:** {_cell(', '.join(inc['sources']))}",
            "",
            inc["description"],
            "",
            "**Evidence**",
            "",
            "| Location | Time | Level | Message |",
            "| --- | --- | --- | --- |",
        ]
        out += [
            f"| `{_cell(ev['location'])}` | {_pretty(ev['timestamp'])} | {ev['level']} | {_cell(ev['message'])} |"
            for ev in inc["evidence"]
        ]
        if inc["event_count"] > len(inc["evidence"]):
            out += ["", f"_Showing {len(inc['evidence'])} of {inc['event_count']} events._"]
        out += ["", f"**Recommended action:** {inc['recommendation']}", ""]

    if summary["detector_errors"]:
        out += ["## Detector errors", ""] + [f"- {_cell(e)}" for e in summary["detector_errors"]] + [""]
    return "\n".join(out).rstrip() + "\n"


def write_json(report: Dict[str, Any], path: Path) -> Path:
    return _write(path, json.dumps(report, indent=2, ensure_ascii=False) + "\n")


def write_markdown(report: Dict[str, Any], path: Path) -> Path:
    return _write(path, render_markdown(report))


def _write(path: Path, content: str) -> Path:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ReportError(f"cannot write report '{path}': {exc.strerror or exc}") from exc
    return path


def write_reports(report: Dict[str, Any], output_dir: Path, fmt: str = "both") -> List[Path]:
    """Write the requested report formats into ``output_dir`` and return the paths."""
    written: List[Path] = []
    if fmt in ("json", "both"):
        written.append(write_json(report, output_dir / "incident_report.json"))
    if fmt in ("markdown", "both"):
        written.append(write_markdown(report, output_dir / "incident_report.md"))
    return written
