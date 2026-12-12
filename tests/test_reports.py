import json
from datetime import datetime, timezone

from cloudlog_sentinel.analyzer import Analyzer
from cloudlog_sentinel.models import Level, Severity
from cloudlog_sentinel.reports import build_report, render_markdown, write_reports

NOW = datetime(2026, 12, 12, 8, 0, tzinfo=timezone.utc)


def make_result(event_factory, message="Connection to db:5432 refused (attempt 1/10) | retry"):
    events = [event_factory(i * 10, message=message) for i in range(6)]
    events.append(event_factory(100, level=Level.INFO, message="all good"))
    return Analyzer().analyze_events(events, files=["t.log"])


def test_report_structure_and_json_serialisable(event_factory):
    report = build_report(make_result(event_factory), generated_at=NOW)
    json.dumps(report)  # must not raise
    assert report["generated_at"] == "2026-12-12T08:00:00Z"
    assert report["summary"]["total_events"] == 7
    assert report["summary"]["events_by_level"]["ERROR"] == 6
    assert report["summary"]["incidents_by_severity"]["MEDIUM"] == 1
    assert report["inputs"] == [{"file": "t.log", "events": 7, "skipped_lines": 0}]
    assert report["incidents"][0]["id"] == "INC-001"


def test_min_severity_filters_incidents(event_factory):
    report = build_report(make_result(event_factory), generated_at=NOW, min_severity=Severity.HIGH)
    assert report["summary"]["incident_count"] == 0 and report["incidents"] == []


def test_markdown_contains_key_sections_and_escapes_pipes(event_factory):
    md = render_markdown(build_report(make_result(event_factory), generated_at=NOW))
    assert md.startswith("# CloudLog Sentinel - Incident Report")
    assert "### INC-001 - [MEDIUM]" in md
    assert "\\| retry" in md
    assert "**Recommended action:**" in md


def test_markdown_for_clean_logs(event_factory):
    result = Analyzer().analyze_events([event_factory(0, level=Level.INFO, message="fine")], files=["t.log"])
    assert "No incidents detected." in render_markdown(build_report(result, generated_at=NOW))


def test_write_reports_creates_both_files(event_factory, tmp_path):
    report = build_report(make_result(event_factory), generated_at=NOW)
    paths = write_reports(report, tmp_path / "out", "both")
    assert {p.name for p in paths} == {"incident_report.json", "incident_report.md"}
    assert json.loads((tmp_path / "out" / "incident_report.json").read_text())["tool"]["name"] == "CloudLog Sentinel"


def test_faulty_detector_is_reported_not_fatal(event_factory):
    class Broken:
        name = "broken"

        def detect(self, events):
            raise RuntimeError("kaboom")

    result = Analyzer(detectors=[Broken()]).analyze_events([event_factory(0)])
    assert result.detector_errors == ["broken: kaboom"]
