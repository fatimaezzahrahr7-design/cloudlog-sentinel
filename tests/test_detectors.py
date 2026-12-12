import pytest

from cloudlog_sentinel.config import DetectionConfig
from cloudlog_sentinel.detectors import (
    AuthBruteForceDetector,
    CriticalEventDetector,
    RepeatedFailureDetector,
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


# ---- repeated failures -------------------------------------------------------------------------
def test_repeated_failure_detected_at_threshold(event_factory):
    incidents = RepeatedFailureDetector(CFG).detect(db_errors(event_factory, 5))
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.rule == "repeated_failure" and inc.event_count == 5 and inc.severity is Severity.MEDIUM


def test_repeated_failure_not_detected_below_threshold(event_factory):
    assert RepeatedFailureDetector(CFG).detect(db_errors(event_factory, 4)) == []


def test_repeated_failure_ignores_warnings(event_factory):
    events = [event_factory(i, level=Level.WARNING) for i in range(10)]
    assert RepeatedFailureDetector(CFG).detect(events) == []


def test_repeated_failure_escalates_with_volume(event_factory):
    incidents = RepeatedFailureDetector(CFG).detect(db_errors(event_factory, 15, step=5))
    assert incidents[0].severity is Severity.HIGH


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


def test_success_after_brute_force_is_critical_compromise(event_factory):
    events = failed_logins(event_factory, 6) + [
        event_factory(60, level=Level.INFO, message="Accepted password for deploy from 203.0.113.9 port 22 ssh2", ip="203.0.113.9")
    ]
    incidents = AuthBruteForceDetector(CFG).detect(events)
    assert len(incidents) == 1
    assert incidents[0].rule == "auth_compromise" and incidents[0].severity is Severity.CRITICAL
    assert incidents[0].event_count == 7
    assert incidents[0].evidence[-1]["message"].startswith("Accepted password")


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


def test_restart_loop_detected(event_factory):
    events = [event_factory(i * 40, level=Level.WARNING, source="kubelet", message="Back-off restarting failed container worker") for i in range(3)]
    incidents = RestartLoopDetector(CFG).detect(events)
    assert len(incidents) == 1
    assert incidents[0].rule == "restart_loop" and incidents[0].severity is Severity.HIGH


def test_restart_loop_not_detected_when_slow(event_factory):
    events = [event_factory(i * 1000, level=Level.WARNING, source="kubelet", message="Back-off restarting failed container worker") for i in range(3)]
    assert RestartLoopDetector(CFG).detect(events) == []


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
