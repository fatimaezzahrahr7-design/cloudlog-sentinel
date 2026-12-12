"""Rule-based incident detectors.

Every detector is deterministic: explicit thresholds from DetectionConfig are applied to parsed
events. There is no machine learning and no statistical model anywhere in this module.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict
from datetime import timedelta
from typing import Any, Callable, Dict, Hashable, List, Sequence

from .config import DetectionConfig
from .models import Incident, Level, LogEvent, Severity, iso_utc
from .patterns import (
    AUTH_FAILURE_RE,
    AUTH_SUCCESS_RE,
    RESTART_RE,
    extract_username,
    normalize_message,
)
from .severity import severity_for_count

RECOMMENDATIONS = {
    "critical_event": "Investigate immediately: check the affected host or service, free or add the "
    "exhausted resource, and confirm that dependent services recovered.",
    "repeated_failure": "Check the failing dependency named in the message (connectivity, credentials, "
    "capacity) and look for a change or deploy shortly before the first occurrence.",
    "auth_brute_force": "Block or rate-limit the source address, enforce key-based auth or MFA, and "
    "review authentication logs for the targeted accounts.",
    "auth_compromise": "Treat the account as compromised: revoke sessions and credentials, isolate the "
    "host, and audit what the session did after the successful login.",
    "restart_loop": "Inspect the crashing workload (exit codes, OOM kills, recent config changes) and "
    "check its resource limits before it exhausts the node.",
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
    """Return runs of time-sorted events in which at least ``threshold`` fall inside ``window_s``.

    Every event that belongs to some qualifying window is kept; neighbouring qualifying windows
    merge into one burst, and events outside any qualifying window are dropped.
    """
    if len(events) < threshold:
        return []
    times = [e.timestamp.timestamp() for e in events]
    marked = [False] * len(events)
    left = 0
    for right in range(len(events)):
        while times[right] - times[left] > window_s:
            left += 1
        if right - left + 1 >= threshold:
            for k in range(left, right + 1):
                marked[k] = True

    bursts: List[List[LogEvent]] = []
    current: List[LogEvent] = []
    previous_time = 0.0
    for event, flag, moment in zip(events, marked, times):
        if flag and current and moment - previous_time > window_s:
            bursts.append(current)  # two qualifying windows that do not overlap: separate bursts
            current = []
        if flag:
            current.append(event)
            previous_time = moment
        elif current:
            bursts.append(current)
            current = []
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
        groups = _group(critical, lambda e: (e.source, normalize_message(e.message)))
        incidents = []
        for (source, _sig), group in groups.items():
            incidents.append(
                Incident.from_events(
                    rule=self.name,
                    title=f"Critical event on {source}: {_preview(group[0].message)}",
                    severity=Severity.CRITICAL,
                    description=(
                        f"{len(group)} CRITICAL event(s) from '{source}' between "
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
        groups = _group(candidates, lambda e: (e.source, normalize_message(e.message)))
        incidents = []
        for (source, signature), group in groups.items():
            for burst in find_bursts(group, cfg.repeated_failure_window_s, cfg.repeated_failure_threshold):
                span = int((burst[-1].timestamp - burst[0].timestamp).total_seconds())
                incidents.append(
                    Incident.from_events(
                        rule=self.name,
                        title=f"Repeated failure on {source}: {_preview(burst[0].message)}",
                        severity=severity_for_count(
                            Severity.MEDIUM, len(burst), cfg.repeated_failure_threshold
                        ),
                        description=(
                            f"The same error occurred {len(burst)} times in {span}s on '{source}' "
                            f"(threshold: {cfg.repeated_failure_threshold} within "
                            f"{cfg.repeated_failure_window_s}s)."
                        ),
                        events=burst,
                        recommendation=RECOMMENDATIONS[self.name],
                    )
                )
        return incidents


class AuthBruteForceDetector(Detector):
    """Many failed authentications from one origin; CRITICAL if a success follows them."""

    name = "auth_brute_force"

    def detect(self, events: Sequence[LogEvent]) -> List[Incident]:
        cfg = self.config
        failures: List[LogEvent] = []
        successes: Dict[str, List[LogEvent]] = defaultdict(list)
        for event in events:
            if AUTH_FAILURE_RE.search(event.message):
                failures.append(event)
            elif AUTH_SUCCESS_RE.search(event.message) and event.ip:
                successes[event.ip].append(event)

        groups = _group(failures, lambda e: e.ip or f"unknown@{e.host or e.source}")
        incidents = []
        for origin, group in groups.items():
            for burst in find_bursts(group, cfg.brute_force_window_s, cfg.brute_force_threshold):
                start, end = burst[0].timestamp, burst[-1].timestamp
                grace = end + timedelta(seconds=cfg.brute_force_window_s)
                wins = [s for s in successes.get(str(origin), []) if start <= s.timestamp <= grace]
                users = sorted({u for u in (extract_username(e.message) for e in burst) if u})
                span = int((end - start).total_seconds())
                detail = f" targeting {len(users)} account(s) ({', '.join(users[:5])})" if users else ""
                description = (
                    f"{len(burst)} failed authentication attempts from {origin} in {span}s{detail}."
                )
                if wins:
                    incidents.append(
                        Incident.from_events(
                            rule="auth_compromise",
                            title=f"Possible account compromise: successful login from {origin} "
                            f"after {len(burst)} failures",
                            severity=Severity.CRITICAL,
                            description=description + f" A successful login from the same origin "
                            f"followed at {iso_utc(wins[0].timestamp)}.",
                            events=burst + wins,
                            recommendation=RECOMMENDATIONS["auth_compromise"],
                        )
                    )
                else:
                    incidents.append(
                        Incident.from_events(
                            rule=self.name,
                            title=f"Brute-force attempt from {origin}",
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
    """A service or container restarting/crashing repeatedly."""

    name = "restart_loop"

    def detect(self, events: Sequence[LogEvent]) -> List[Incident]:
        cfg = self.config
        matching = [e for e in events if RESTART_RE.search(e.message)]
        groups = _group(matching, lambda e: (e.source, e.host or ""))
        incidents = []
        for (source, _host), group in groups.items():
            for burst in find_bursts(group, cfg.restart_window_s, cfg.restart_threshold):
                span = int((burst[-1].timestamp - burst[0].timestamp).total_seconds())
                incidents.append(
                    Incident.from_events(
                        rule=self.name,
                        title=f"Restart loop detected on {source}",
                        severity=severity_for_count(Severity.HIGH, len(burst), cfg.restart_threshold),
                        description=(
                            f"{len(burst)} restart/crash events from '{source}' in {span}s "
                            f"(threshold: {cfg.restart_threshold} within {cfg.restart_window_s}s)."
                        ),
                        events=burst,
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
    ]
