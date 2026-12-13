import json

from cloudlog_sentinel.analyzer import Analyzer
from cloudlog_sentinel.cli import main
from cloudlog_sentinel.models import Severity
from cloudlog_sentinel.parser import LogParser


def analyse(samples_dir):
    files = sorted(
        path
        for path in samples_dir.iterdir()
        if path.is_file() and path.suffix.lower() in {".log", ".jsonl", ".json", ".txt"}
    )
    return Analyzer(parser=LogParser(default_year=2026)).analyze_files(files)


def test_samples_produce_expected_incidents(samples_dir):
    result = analyse(samples_dir)
    by_rule = {i.rule: i for i in result.incidents}
    assert {"critical_event", "repeated_failure", "auth_compromise", "restart_loop"} <= set(by_rule)
    assert by_rule["auth_compromise"].severity is Severity.HIGH
    assert by_rule["resource_pressure"].severity is Severity.LOW
    assert by_rule["restart_loop"].severity is Severity.HIGH
    assert result.incidents[0].severity is Severity.CRITICAL          # sorted worst-first
    assert [i.id for i in result.incidents] == [f"INC-{n:03d}" for n in range(1, len(result.incidents) + 1)]
    assert sum(len(v) for v in result.skipped_lines.values()) == 3    # malformed JSON, logrotate, bad timestamp
    assert not result.detector_errors


def test_samples_have_no_false_positives_from_noise(samples_dir):
    titles = " ".join(i.title for i in analyse(samples_dir).incidents)
    assert "198.51.100" not in titles  # legitimate logins / 2 failed attempts stay below thresholds


def test_cli_end_to_end(samples_dir, tmp_path, capsys):
    code = main([str(samples_dir), "-o", str(tmp_path), "--year", "2026"])
    out = capsys.readouterr().out
    assert code == 0
    assert "INC-001" in out and "Report written" in out
    data = json.loads((tmp_path / "incident_report.json").read_text())
    assert data["summary"]["total_events"] > 50
    assert (tmp_path / "incident_report.md").read_text().startswith("# CloudLog Sentinel")


def test_cli_fail_on_threshold(samples_dir, tmp_path):
    base = [str(samples_dir), "-o", str(tmp_path), "--year", "2026", "-q"]
    assert main(base + ["--fail-on", "critical"]) == 1
    assert main(base + ["--fail-on", "none"]) == 0


def test_cli_missing_path_returns_error_code(tmp_path, capsys):
    assert main([str(tmp_path / "missing.log"), "-o", str(tmp_path)]) == 3
    assert "does not exist" in capsys.readouterr().err


def test_cli_empty_directory_returns_error_code(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main([str(empty), "-o", str(tmp_path)]) == 3


def test_cli_single_format_and_min_severity(samples_dir, tmp_path):
    out = tmp_path / "r"
    assert main([str(samples_dir / "app_events.jsonl"), "-o", str(out), "-f", "json", "--min-severity", "critical", "-q"]) == 0
    assert [p.name for p in out.iterdir()] == ["incident_report.json"]
    assert all(i["severity"] == "CRITICAL" for i in json.loads((out / "incident_report.json").read_text())["incidents"])
