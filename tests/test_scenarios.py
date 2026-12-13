from pathlib import Path

from cloudlog_sentinel.analyzer import Analyzer
from cloudlog_sentinel.models import Severity
from cloudlog_sentinel.parser import LogParser

SCENARIOS = Path(__file__).resolve().parents[1] / "samples" / "scenarios"


def analyze_scenario(name):
    analyzer = Analyzer(parser=LogParser(default_year=2026))
    return analyzer.analyze_files([SCENARIOS / name])


def test_normal_activity_fixture_has_no_findings():
    result = analyze_scenario("normal_activity.log")
    assert result.events
    assert not result.incidents
    assert not result.detector_errors


def test_authentication_fixture_correlates_supported_formats():
    result = analyze_scenario("authentication_formats.log")
    assert {event.fmt for event in result.events} == {"json", "text", "syslog"}
    assert [(incident.rule, incident.event_count) for incident in result.incidents] == [
        ("auth_brute_force", 5)
    ]


def test_resource_pressure_fixture_reports_the_source_warning():
    result = analyze_scenario("resource_pressure.log")
    assert [(incident.rule, incident.severity) for incident in result.incidents] == [
        ("resource_pressure", Severity.LOW)
    ]
    assert result.incidents[0].event_count == 3


def test_independent_workloads_do_not_form_a_restart_loop():
    result = analyze_scenario("independent_workloads.log")
    assert not any(incident.rule == "restart_loop" for incident in result.incidents)


def test_mixed_fixture_reports_each_distinct_pattern_once():
    result = analyze_scenario("mixed_incidents.jsonl")
    rules = [incident.rule for incident in result.incidents]
    assert set(rules) == {
        "repeated_failure",
        "auth_brute_force",
        "restart_loop",
        "resource_pressure",
    }
    assert len(rules) == len(set(rules))
    assert not result.detector_errors
