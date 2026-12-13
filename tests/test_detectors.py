import pytest

from cloudlog_sentinel.config import DetectionConfig
from cloudlog_sentinel.detectors import (
    AuthBruteForceDetector,
    CriticalEventDetector,
    RepeatedFailureDetector,
    ResourcePressureDetector,
    RestartLoopDetector,
    find_bursts,
)
from cloudlog_sentinel.errors import ConfigError
from cloudlog_sentinel.models import Level, Severity
from cloudlog_sentinel.severity import severity_for_count

CFG = DetectionConfig()


def db_errors(factory, n, step=10):
    return [factory(i * step, message=f"Connection to db:5432 refused (attempt {i + 1}/10)") for i in range(n)]


# ---- find_bursts -------------------------------------------------------------------------------
def test_find_bursts_requires_threshold_inside_window(event_factory):
    spread = [event_factory(i * 400) for i in range(5)]
    assert find_bursts(spread, window_s=300, threshold=3) == []
    tight = [event_factory(i * 10) for i in range(5)]
    assert len(find_bursts(tight, window_s=300, threshold=3)) == 1


def test_find_bursts_splits_separate_bursts(event_factory):
    events = [event_factory(i) for i in range(3)] + [event_factory(5000 + i) for i in range(3)]
    assert [len(b) for b in find_bursts(events, window_s=10, threshold=3)] == [3, 3]


def test_find_bursts_splits_disjoint_qualifying_windows_with_a_short_gap(event_factory):
    events = [event_factory(i) for i in (0, 0, 20, 22, 42, 42)]
    assert [len(burst) for burst in find_bursts(events, window_s=20, threshold=3)] == [3, 3]


def test_find_bursts_sorts_unsorted_input_and_keeps_overlapping_windows_together(event_factory):
    events = [event_factory(i) for i in (11, 1, 10, 0, 12, 2)]
    bursts = find_bursts(events, window_s=10, threshold=3)
    assert [len(burst) for burst in bursts] == [6]
    assert bursts[0][0].timestamp < bursts[0][-1].timestamp


# ---- repeated failures -------------------------------------------------------------------------
def test_repeated_failure_detected_at_threshold(event_factory):
    incidents = RepeatedFailureDetector(CFG).detect(db_errors(event_factory, 5))
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.rule == "repeated_failure" and inc.event_count == 5 and inc.severity is Severity.MEDIUM
    assert "5 events in a rolling 300s window" in inc.description
    assert inc.evidence[0]["location"] == "t.log:1"
    assert inc.evidence[-1]["timestamp"].endswith("Z")


def test_repeated_failure_not_detected_below_threshold(event_factory):
    assert RepeatedFailureDetector(CFG).detect(db_errors(event_factory, 4)) == []


def test_repeated_failure_ignores_warnings(event_factory):
    events = [event_factory(i, level=Level.WARNING) for i in range(10)]
    assert RepeatedFailureDetector(CFG).detect(events) == []


def test_repeated_failure_escalates_with_volume(event_factory):
    incidents = RepeatedFailureDetector(CFG).detect(db_errors(event_factory, 15, step=5))
    assert incidents[0].severity is Severity.HIGH


def test_repeated_failure_includes_exact_window_boundary_but_not_one_tick_outside(event_factory):
    exact = [event_factory(i, message="dependency unavailable") for i in (0, 75, 150, 225, 300)]
    outside = [event_factory(i, message="dependency unavailable") for i in (0, 75, 150, 225, 301)]
    assert len(RepeatedFailureDetector(CFG).detect(exact)) == 1
    assert RepeatedFailureDetector(CFG).detect(outside) == []


def test_auth_failure_burst_includes_exact_window_boundary_but_not_one_tick_outside(event_factory):
    exact = [
        event_factory(i, message="Failed password for root", ip="203.0.113.9")
        for i in (0, 30, 60, 90, 120)
    ]
    outside = [
        event_factory(i, message="Failed password for root", ip="203.0.113.9")
        for i in (0, 30, 60, 90, 121)
    ]
    assert len(AuthBruteForceDetector(CFG).detect(exact)) == 1
    assert AuthBruteForceDetector(CFG).detect(outside) == []


def test_repeated_failure_leaves_auth_failures_to_brute_force_detector(event_factory):
    events = [event_factory(i, message="Failed password for root from 203.0.113.9 port 22", ip="203.0.113.9") for i in range(8)]
    assert RepeatedFailureDetector(CFG).detect(events) == []


# ---- brute force -------------------------------------------------------------------------------
def failed_logins(factory, n, ip="203.0.113.9"):
    return [factory(i * 5, message=f"Failed password for invalid user u{i} from {ip} port 22 ssh2", ip=ip) for i in range(n)]


def test_brute_force_detected(event_factory):
    incidents = AuthBruteForceDetector(CFG).detect(failed_logins(event_factory, 6))
    assert len(incidents) == 1
    assert incidents[0].rule == "auth_brute_force" and incidents[0].severity is Severity.MEDIUM
    assert "203.0.113.9" in incidents[0].title


def test_brute_force_not_detected_below_threshold_or_across_ips(event_factory):
    assert AuthBruteForceDetector(CFG).detect(failed_logins(event_factory, 4)) == []
    mixed = failed_logins(event_factory, 3, "203.0.113.1") + failed_logins(event_factory, 3, "203.0.113.2")
    assert AuthBruteForceDetector(CFG).detect(mixed) == []


def test_success_after_brute_force_is_suspicious_not_confirmed_compromise(event_factory):
    events = failed_logins(event_factory, 6) + [
        event_factory(60, level=Level.INFO, message="Accepted password for deploy from 203.0.113.9 port 22 ssh2", ip="203.0.113.9")
    ]
    incidents = AuthBruteForceDetector(CFG).detect(events)
    assert len(incidents) == 1
    assert incidents[0].rule == "auth_compromise" and incidents[0].severity is Severity.HIGH
    assert incidents[0].event_count == 7
    assert "does not establish unauthorized access" in incidents[0].description
    assert "if the login is confirmed" in incidents[0].recommendation
    assert incidents[0].evidence[-1]["message"].startswith("Accepted password")


def test_auth_success_before_final_failure_is_not_correlated(event_factory):
    events = failed_logins(event_factory, 6) + [
        event_factory(24, level=Level.INFO, message="Accepted password for deploy", ip="203.0.113.9")
    ]
    incidents = AuthBruteForceDetector(CFG).detect(events)
    assert len(incidents) == 1
    assert incidents[0].rule == "auth_brute_force"


def test_auth_failures_without_a_known_origin_are_not_pooled(event_factory):
    events = [
        event_factory(i * 5, message="Failed password for root", ip=None)
        for i in range(5)
    ]
    assert AuthBruteForceDetector(CFG).detect(events) == []


def test_auth_success_is_correlated_only_to_nearest_prior_burst(event_factory):
    events = failed_logins(event_factory, 5, ip="203.0.113.9") + [
        event_factory(i, message="Failed password for root from 203.0.113.9 port 22", ip="203.0.113.9")
        for i in (200, 205, 210, 215, 220)
    ]
    events.append(
        event_factory(230, level=Level.INFO, message="Accepted password for ops", ip="203.0.113.9")
    )
    incidents = AuthBruteForceDetector(CFG).detect(events)
    correlated = [incident for incident in incidents if incident.rule == "auth_compromise"]
    ordinary = [incident for incident in incidents if incident.rule == "auth_brute_force"]
    assert len(correlated) == len(ordinary) == 1
    assert correlated[0].event_count == 6
    assert ordinary[0].event_count == 5


@pytest.mark.parametrize(
    "message",
    [
        "Failed publickey for root from 203.0.113.9",
        "pam_unix(sshd:auth): authentication failure; user=root",
        "Login failed for user root from 203.0.113.9",
    ],
)
def test_common_auth_failure_variants_are_recognized(event_factory, message):
    events = [event_factory(i * 5, message=message, ip="203.0.113.9") for i in range(5)]
    assert AuthBruteForceDetector(CFG).detect(events)[0].rule == "auth_brute_force"


def test_success_from_unrelated_ip_does_not_escalate(event_factory):
    events = failed_logins(event_factory, 6) + [
        event_factory(60, level=Level.INFO, message="Accepted publickey for ops from 198.51.100.7", ip="198.51.100.7")
    ]
    assert AuthBruteForceDetector(CFG).detect(events)[0].rule == "auth_brute_force"


# ---- critical events / restart loops -----------------------------------------------------------
def test_critical_events_grouped_by_signature(event_factory):
    events = [
        event_factory(0, level=Level.CRITICAL, source="postgres", message='PANIC: no space left on "xlog.9"'),
        event_factory(30, level=Level.CRITICAL, source="postgres", message='PANIC: no space left on "xlog.12"'),
        event_factory(40, level=Level.ERROR, source="postgres", message="ordinary error"),
    ]
    incidents = CriticalEventDetector(CFG).detect(events)
    assert len(incidents) == 1
    assert incidents[0].event_count == 2 and incidents[0].severity is Severity.CRITICAL


def test_critical_events_from_different_hosts_stay_separate(event_factory):
    events = [
        event_factory(0, level=Level.CRITICAL, source="db", host="db-a", message="PANIC: disk full"),
        event_factory(1, level=Level.CRITICAL, source="db", host="db-b", message="PANIC: disk full"),
    ]
    incidents = CriticalEventDetector(CFG).detect(events)
    assert len(incidents) == 2
    assert {incident.event_count for incident in incidents} == {1}


def test_restart_loop_detected(event_factory):
    events = [event_factory(i * 40, level=Level.WARNING, source="kubelet", message="Back-off restarting failed container worker") for i in range(3)]
    incidents = RestartLoopDetector(CFG).detect(events)
    assert len(incidents) == 1
    assert incidents[0].rule == "restart_loop" and incidents[0].severity is Severity.HIGH


def test_restart_loop_not_detected_when_slow(event_factory):
    events = [event_factory(i * 1000, level=Level.WARNING, source="kubelet", message="Back-off restarting failed container worker") for i in range(3)]
    assert RestartLoopDetector(CFG).detect(events) == []


def test_restart_events_from_independent_pods_do_not_combine(event_factory):
    events = [
        event_factory(
            offset,
            source="kubelet",
            host="node-1",
            message=f"Back-off restarting failed container worker in pod {pod}",
        )
        for pod, offsets in (("worker-a", (0, 10, 20)), ("worker-b", (1, 11)))
        for offset in offsets
    ]
    incidents = RestartLoopDetector(CFG).detect(events)
    assert len(incidents) == 1
    assert incidents[0].event_count == 3
    assert "worker-a" in incidents[0].title


def test_analyzer_does_not_duplicate_restart_pattern_as_repeated_failure(event_factory):
    from cloudlog_sentinel.analyzer import Analyzer

    events = [
        event_factory(
            i * 10,
            source="kubelet",
            message="Back-off restarting failed container worker in pod worker-a",
        )
        for i in range(3)
    ]
    result = Analyzer().analyze_events(events)
    assert [incident.rule for incident in result.incidents] == ["restart_loop"]


def test_equal_time_incident_order_is_stable_when_input_order_changes(event_factory):
    from cloudlog_sentinel.analyzer import Analyzer

    events = [
        event_factory(0, level=Level.CRITICAL, source="zeta", message="fatal z"),
        event_factory(0, level=Level.CRITICAL, source="alpha", message="fatal a"),
    ]
    first = Analyzer().analyze_events(events)
    second = Analyzer().analyze_events(reversed(events))
    assert [incident.title for incident in first.incidents] == [
        incident.title for incident in second.incidents
    ]
    assert [incident.id for incident in first.incidents] == ["INC-001", "INC-002"]


def test_resource_pressure_warning_is_reported_with_qualified_explanation(event_factory):
    events = [
        event_factory(i * 60, level=Level.WARNING, source="node-exporter", message="disk usage 82% on /var/lib")
        for i in range(2)
    ]
    incidents = ResourcePressureDetector(CFG).detect(events)
    assert len(incidents) == 1
    assert incidents[0].rule == "resource_pressure"
    assert incidents[0].severity is Severity.LOW
    assert incidents[0].event_count == 2
    assert "does not independently confirm resource exhaustion" in incidents[0].description


def test_resource_detector_ignores_unflagged_or_unrelated_events(event_factory):
    events = [
        event_factory(0, level=Level.INFO, message="disk usage 82% on /var/lib"),
        event_factory(1, level=Level.WARNING, message="scheduled maintenance starts soon"),
        event_factory(2, level=Level.WARNING, message="disk usage returned to normal at 38%"),
    ]
    assert ResourcePressureDetector(CFG).detect(events) == []


def test_resource_detector_does_not_treat_inferred_level_as_source_warning(event_factory):
    event = event_factory(0, level=Level.WARNING, message="High disk usage 82%")
    event.level_inferred = True
    assert ResourcePressureDetector(CFG).detect([event]) == []


# ---- severity & config -------------------------------------------------------------------------
def test_severity_for_count_escalates_per_tripling_and_caps():
    assert severity_for_count(Severity.MEDIUM, 5, 5) is Severity.MEDIUM
    assert severity_for_count(Severity.MEDIUM, 15, 5) is Severity.HIGH
    assert severity_for_count(Severity.MEDIUM, 45, 5) is Severity.CRITICAL
    assert severity_for_count(Severity.MEDIUM, 10_000, 5) is Severity.CRITICAL


def test_severity_parse_and_escalate():
    assert Severity.parse(" High ") is Severity.HIGH
    assert Severity.CRITICAL.escalate() is Severity.CRITICAL
    with pytest.raises(ValueError):
        Severity.parse("urgent")


@pytest.mark.parametrize("bad", [0, -1])
def test_config_rejects_non_positive_values(bad):
    with pytest.raises(ConfigError):
        DetectionConfig(repeated_failure_threshold=bad)
