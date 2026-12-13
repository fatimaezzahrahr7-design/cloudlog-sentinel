"""Rule-based incident detectors.

Every detector is deterministic: explicit thresholds from DetectionConfig are applied to parsed
events. There is no machine learning and no statistical model anywhere in this module.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from bisect import bisect_right
from collections import defaultdict
from datetime import timedelta
from typing import Any, Callable, Dict, Hashable, List, Sequence

from .config import DetectionConfig
from .models import Incident, Level, LogEvent, Severity, iso_utc
from .patterns import (
    AUTH_FAILURE_RE,
    AUTH_SUCCESS_RE,
    RESOURCE_PRESSURE_RE,
    RESOURCE_RECOVERY_RE,
    RESTART_RE,
    extract_restart_target,
    extract_username,
    normalize_message,
)
from .severity import severity_for_count

RECOMMENDATIONS = {
    "critical_event": "Inspect the event and affected host or service, verify the underlying cause, "
    "and follow the appropriate recovery procedure.",
    "repeated_failure": "Check the failing dependency named in the message (connectivity, credentials, "
    "capacity) and look for a change or deploy shortly before the first occurrence.",
    "auth_brute_force": "Review the source address and targeted accounts. If the activity is "
    "unauthorized, consider rate-limiting or blocking it and verify that strong authentication is enabled.",
    "auth_compromise": "Review the successful session and its subsequent activity with the account "
    "owner. Revoke sessions or rotate credentials if the login is confirmed to be unauthorized.",
    "restart_loop": "Inspect the crashing workload (exit codes, OOM kills, recent config changes) and "
    "check its resource limits before it exhausts the node.",
    "resource_pressure": "Verify current utilization and the emitting check's configured threshold. "
    "Confirm that pressure persists and review capacity trends before changing limits or capacity.",
}


def _by_time(event: LogEvent) -> Any:
    return event.timestamp


def _group(events: Sequence[LogEvent], key: Callable[[LogEvent], Hashable]) -> Dict[Hashable, List[LogEvent]]:
    groups: Dict[Hashable, List[LogEvent]] = defaultdict(list)
    for event in events:
        groups[key(event)].append(event)
    for group in groups.values():
        group.sort(key=_by_time)
    return groups


def _preview(message: str, limit: int = 70) -> str:
    first = message.splitlines()[0] if message else ""
    return first if len(first) <= limit else first[: limit - 3] + "..."


def find_bursts(events: Sequence[LogEvent], window_s: int, threshold: int) -> List[List[LogEvent]]:
    """Return connected groups of qualifying windows, keeping only their contributing events.

    A qualifying window contains at least ``threshold`` events whose endpoints are no more than
    ``window_s`` apart. Overlapping windows merge; separated windows remain separate bursts even
    when the gap between their last and first events is shorter than a full window.
    """
    if window_s < 0 or threshold < 1:
        raise ValueError("window_s must be non-negative and threshold must be positive")
    if len(events) < threshold:
        return []
    ordered = sorted(events, key=_by_time)
    times = [e.timestamp.timestamp() for e in ordered]
    bursts: List[List[LogEvent]] = []
    current: List[LogEvent] = []
    current_end = 0.0
    last_right = -1
    left = 0
    for right in range(len(events)):
        while times[right] - times[left] > window_s:
            left += 1
        if right - left + 1 < threshold:
            continue

        start_time, end_time = times[left], times[right]
        if current and start_time > current_end:
            bursts.append(current)
            current = []
        if not current:
            current = ordered[left : right + 1]
        elif right > last_right:
            current.extend(ordered[max(left, last_right + 1) : right + 1])
        current_end = end_time
        last_right = right
    if current:
        bursts.append(current)
    return bursts


class Detector(ABC):
    """A detector turns a time-sorted list of events into incidents."""

    name: str = "detector"

    def __init__(self, config: DetectionConfig) -> None:
        self.config = config

    @abstractmethod
    def detect(self, events: Sequence[LogEvent]) -> List[Incident]:
        ...


class CriticalEventDetector(Detector):
    """Every CRITICAL event is an incident; identical ones are grouped per source."""

    name = "critical_event"

    def detect(self, events: Sequence[LogEvent]) -> List[Incident]:
        critical = [e for e in events if e.level is Level.CRITICAL]
        groups = _group(critical, lambda e: (e.source, e.host or "", normalize_message(e.message)))
        incidents = []
        for (source, host, _sig), group in groups.items():
            location = f"{source} ({host})" if host else source
            incidents.append(
                Incident.from_events(
                    rule=self.name,
                    title=f"Critical event on {location}: {_preview(group[0].message)}",
                    severity=Severity.CRITICAL,
                    description=(
                        f"The rule triggers on CRITICAL-level events. {len(group)} event(s) with the "
                        f"same normalized message from '{location}' were logged between "
                        f"{iso_utc(group[0].timestamp)} and {iso_utc(group[-1].timestamp)}."
                    ),
                    events=group,
                    recommendation=RECOMMENDATIONS[self.name],
                )
            )
        return incidents


class RepeatedFailureDetector(Detector):
    """The same ERROR signature from one source, repeated within a time window.

    Auth failures and restart events are left to their dedicated detectors, and CRITICAL events
    to CriticalEventDetector, so that one root cause is not reported three times.
    """

    name = "repeated_failure"

    def detect(self, events: Sequence[LogEvent]) -> List[Incident]:
        cfg = self.config
        candidates = [
            e
            for e in events
            if e.level is Level.ERROR
            and not AUTH_FAILURE_RE.search(e.message)
            and not RESTART_RE.search(e.message)
        ]
        groups = _group(candidates, lambda e: (e.source, e.host or "", normalize_message(e.message)))
        incidents = []
        for (source, host, _signature), group in groups.items():
            location = f"{source} ({host})" if host else source
            for burst in find_bursts(group, cfg.repeated_failure_window_s, cfg.repeated_failure_threshold):
                span = int((burst[-1].timestamp - burst[0].timestamp).total_seconds())
                incidents.append(
                    Incident.from_events(
                        rule=self.name,
                        title=f"Repeated failure on {location}: {_preview(burst[0].message)}",
                        severity=severity_for_count(
                            Severity.MEDIUM, len(burst), cfg.repeated_failure_threshold
                        ),
                        description=(
                            f"The same error signature met the threshold of "
                            f"{cfg.repeated_failure_threshold} events in a rolling "
                            f"{cfg.repeated_failure_window_s}s window on '{location}'. Overlapping "
                            f"qualifying windows were grouped into {len(burst)} events spanning {span}s."
                        ),
                        events=burst,
                        recommendation=RECOMMENDATIONS[self.name],
                    )
                )
        return incidents


class AuthBruteForceDetector(Detector):
    """Detect a failure burst from a known origin and correlate a later success from that origin."""

    name = "auth_brute_force"

    def detect(self, events: Sequence[LogEvent]) -> List[Incident]:
        cfg = self.config
        failures: List[LogEvent] = []
        successes: Dict[str, List[LogEvent]] = defaultdict(list)
        for event in events:
            if AUTH_FAILURE_RE.search(event.message) and event.ip:
                failures.append(event)
            elif AUTH_SUCCESS_RE.search(event.message) and event.ip:
                successes[event.ip].append(event)

        groups = _group(failures, lambda e: e.ip or "")
        incidents = []
        for origin, group in groups.items():
            bursts = find_bursts(group, cfg.brute_force_window_s, cfg.brute_force_threshold)
            burst_ends = [burst[-1].timestamp for burst in bursts]
            successes_by_burst: Dict[int, List[LogEvent]] = defaultdict(list)
            for success in successes.get(str(origin), []):
                index = bisect_right(burst_ends, success.timestamp) - 1
                if index >= 0:
                    end = burst_ends[index]
                    if end < success.timestamp <= end + timedelta(seconds=cfg.brute_force_window_s):
                        successes_by_burst[index].append(success)

            for burst_index, burst in enumerate(bursts):
                start, end = burst[0].timestamp, burst[-1].timestamp
                wins = successes_by_burst.get(burst_index, [])
                users = sorted({u for u in (extract_username(e.message) for e in burst) if u})
                span = int((end - start).total_seconds())
                detail = f" targeting {len(users)} account(s) ({', '.join(users[:5])})" if users else ""
                description = (
                    f"At least {cfg.brute_force_threshold} failed authentication attempts from "
                    f"{origin} occurred within a {cfg.brute_force_window_s}s window{detail}. "
                    f"Overlapping qualifying windows were grouped into {len(burst)} failures "
                    f"spanning {span}s."
                )
                if wins:
                    incidents.append(
                        Incident.from_events(
                            rule="auth_compromise",
                            title=f"Successful login after authentication failures from {origin}",
                            severity=Severity.HIGH,
                            description=description + f" A successful login from the same origin "
                            f"was logged at {iso_utc(wins[0].timestamp)}, within "
                            f"{cfg.brute_force_window_s}s after the final failure. This correlation "
                            "is suspicious but does not establish unauthorized access.",
                            events=burst + wins,
                            recommendation=RECOMMENDATIONS["auth_compromise"],
                        )
                    )
                else:
                    incidents.append(
                        Incident.from_events(
                            rule=self.name,
                    title=f"Repeated authentication failures from {origin}",
                            severity=severity_for_count(
                                Severity.MEDIUM, len(burst), cfg.brute_force_threshold
                            ),
                            description=description,
                            events=burst,
                            recommendation=RECOMMENDATIONS[self.name],
                        )
                    )
        return incidents


class RestartLoopDetector(Detector):
    """A workload or repeated restart signature on a source and host."""

    name = "restart_loop"

    def detect(self, events: Sequence[LogEvent]) -> List[Incident]:
        cfg = self.config
        matching = [e for e in events if RESTART_RE.search(e.message)]
        groups = _group(
            matching,
            lambda e: (
                e.source,
                e.host or "",
                extract_restart_target(e.message) or normalize_message(e.message),
            ),
        )
        incidents = []
        for (source, host, _target), group in groups.items():
            location = f"{source} ({host})" if host else source
            named_target = extract_restart_target(group[0].message)
            workload = f" / {named_target}" if named_target else ""
            target_description = (
                f"target '{named_target}'" if named_target else "matching restart signature"
            )
            for burst in find_bursts(group, cfg.restart_window_s, cfg.restart_threshold):
                span = int((burst[-1].timestamp - burst[0].timestamp).total_seconds())
                incidents.append(
                    Incident.from_events(
                        rule=self.name,
                        title=f"Restart loop detected on {location}{workload}",
                        severity=severity_for_count(Severity.HIGH, len(burst), cfg.restart_threshold),
                        description=(
                            f"The {target_description} from '{location}' met the threshold of "
                            f"{cfg.restart_threshold} restart/crash events in a rolling "
                            f"{cfg.restart_window_s}s window. Overlapping qualifying windows were "
                            f"grouped into {len(burst)} events spanning {span}s."
                        ),
                        events=burst,
                        recommendation=RECOMMENDATIONS[self.name],
                    )
                )
        return incidents


class ResourcePressureDetector(Detector):
    """Surface explicit warning-level resource pressure already flagged by the log source."""

    name = "resource_pressure"

    def detect(self, events: Sequence[LogEvent]) -> List[Incident]:
        warnings = [
            event
            for event in events
            if event.level is Level.WARNING and RESOURCE_PRESSURE_RE.search(event.message)
            and not event.level_inferred
            and not RESOURCE_RECOVERY_RE.search(event.message)
        ]
        groups = _group(
            warnings,
            lambda e: (e.source, e.host or "", normalize_message(e.message)),
        )
        incidents = []
        for (source, host, _signature), group in groups.items():
            origin = f"{source} ({host})" if host else source
            span = int((group[-1].timestamp - group[0].timestamp).total_seconds())
            incidents.append(
                Incident.from_events(
                    rule=self.name,
                    title=f"Resource pressure warning on {origin}: {_preview(group[0].message)}",
                    severity=Severity.LOW,
                    description=(
                        f"The log source '{origin}' emitted {len(group)} WARNING event(s) matching a "
                        f"resource-pressure pattern over {span}s. This records the source's warning; "
                        "it does not independently confirm resource exhaustion."
                    ),
                    events=group,
                    recommendation=RECOMMENDATIONS[self.name],
                )
            )
        return incidents


def default_detectors(config: DetectionConfig) -> List[Detector]:
    """The detector set used by default."""
    return [
        CriticalEventDetector(config),
        RepeatedFailureDetector(config),
        AuthBruteForceDetector(config),
        RestartLoopDetector(config),
        ResourcePressureDetector(config),
    ]
