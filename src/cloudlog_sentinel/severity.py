"""Severity scoring. Pure functions, no hidden state."""

from __future__ import annotations

from .models import Severity


def severity_for_count(base: Severity, count: int, threshold: int) -> Severity:
    """Start at ``base`` and escalate one level each time the count triples the threshold.

    With threshold=5: 5-14 events keep ``base``, 15-44 escalate once, 45-134 twice, ...
    The result is capped at CRITICAL.
    """
    severity = base
    limit = threshold * 3
    while count >= limit and severity < Severity.CRITICAL:
        severity = severity.escalate()
        limit *= 3
    return severity
