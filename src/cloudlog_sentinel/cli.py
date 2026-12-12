"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .analyzer import Analyzer
from .errors import CloudLogError, LogFileError
from .models import Severity
from .parser import LogParser
from .reports import build_report, write_reports

EXIT_OK = 0
EXIT_FINDINGS = 1  # --fail-on threshold reached
EXIT_ERROR = 3     # unreadable input, unwritable output, ... (argparse itself uses 2)

LOG_SUFFIXES = {".log", ".jsonl", ".json", ".txt"}
SEVERITY_CHOICES = [s.name.lower() for s in Severity]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloudlog-sentinel",
        description="Analyse infrastructure logs, detect incidents and write JSON/Markdown reports.",
    )
    parser.add_argument("paths", nargs="+", help="log files and/or directories (.log, .jsonl, .json, .txt)")
    parser.add_argument("-o", "--output-dir", default="reports", help="where to write reports (default: reports)")
    parser.add_argument("-f", "--format", choices=["json", "markdown", "both"], default="both")
    parser.add_argument("--min-severity", choices=SEVERITY_CHOICES, default="low",
                        help="only report incidents at or above this severity")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITY_CHOICES, default="none",
                        help="exit with code 1 if an incident at or above this severity exists")
    parser.add_argument("--year", type=int, default=None,
                        help="year assumed for syslog timestamps, which carry none (default: current year)")
    parser.add_argument("-q", "--quiet", action="store_true", help="suppress console output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def collect_inputs(paths: Sequence[str]) -> List[Path]:
    """Expand directories, drop duplicates and fail early on missing paths."""
    files: List[Path] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            raise LogFileError(f"path does not exist: {raw}")
        if path.is_dir():
            found = sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() in LOG_SUFFIXES)
            if not found:
                raise LogFileError(f"no log files (*.log, *.jsonl, *.json, *.txt) in directory: {raw}")
            files.extend(found)
        else:
            files.append(path)
    return list(dict.fromkeys(files))


def _print_summary(report: Dict[str, Any], written: Sequence[Path]) -> None:
    s = report["summary"]
    skipped = f" ({s['skipped_lines']} unparseable line(s) skipped)" if s["skipped_lines"] else ""
    print(f"Parsed {s['total_events']} events from {len(report['inputs'])} file(s){skipped}")
    levels = ", ".join(f"{k}: {v}" for k, v in s["events_by_level"].items())
    print(f"Events by level -> {levels}")
    sev = ", ".join(f"{k}: {v}" for k, v in s["incidents_by_severity"].items() if v)
    print(f"Incidents: {s['incident_count']}" + (f" ({sev})" if sev else ""))
    for inc in report["incidents"]:
        print(f"  {inc['id']} [{inc['severity']}] {inc['title']}")
    for path in written:
        print(f"Report written: {path}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        inputs = collect_inputs(args.paths)
        analyzer = Analyzer(parser=LogParser(default_year=args.year or datetime.now(timezone.utc).year))
        result = analyzer.analyze_files(inputs)
        report = build_report(result, min_severity=Severity.parse(args.min_severity))
        written = write_reports(report, Path(args.output_dir), args.format)
    except CloudLogError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if not args.quiet:
        _print_summary(report, written)

    if args.fail_on != "none":
        threshold = Severity.parse(args.fail_on)
        if any(Severity[i["severity"]] >= threshold for i in report["incidents"]):
            return EXIT_FINDINGS
    return EXIT_OK
