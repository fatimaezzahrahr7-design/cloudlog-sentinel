"""Shared regular expressions and small text helpers."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .models import Level

IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)

AUTH_FAILURE_RE = re.compile(
    r"\b(?:failed|invalid)\s+(?:password|publickey|keyboard-interactive|login|logon)\b"
    r"|\bauthentication\s+(?:fail(?:ed|ure)?|denied|error)\b"
    r"|\b(?:failed|unsuccessful)\s+(?:login|logon|authentication)\b"
    r"|\b(?:login|logon)\s+(?:fail(?:ed|ure)?|denied)\b"
    r"|\b(?:invalid|bad)\s+credentials\b|\blogin failure\b"
    r"|\binvalid user\s+[\w.\-@]+\s+from\b",
    re.IGNORECASE,
)
AUTH_SUCCESS_RE = re.compile(
    r"\baccepted\s+(?:password|publickey|keyboard-interactive)\b"
    r"|\blogin\s+succeeded\b|\bsuccessful\s+(?:login|logon|authentication)\b"
    r"|\bauthentication\s+succeeded\b",
    re.IGNORECASE,
)
RESTART_RE = re.compile(
    r"back-?off restarting|crashloopbackoff|oomkilled|restarting (?:failed )?(?:container|service)"
    r"|(?:container|service|process|worker)\b.{0,60}\b(?:exited|crashed|died)",
    re.IGNORECASE,
)

RESOURCE_PRESSURE_RE = re.compile(
    r"\b(?:disk|filesystem|storage|memory|mem|ram|cpu|processor)\b.{0,48}"
    r"\b(?:usage|utili[sz]ation|pressure|throttl\w*|near capacity|saturat\w*|exhaust\w*)\b"
    r"|\b(?:usage|utili[sz]ation)\b.{0,32}\b(?:above|over|exceed\w*|high|critical)\b",
    re.IGNORECASE,
)
RESOURCE_RECOVERY_RE = re.compile(
    r"\b(?:normal|recovered|resolved|cleared|below(?:\s+threshold)?|within limits|back to normal)\b",
    re.IGNORECASE,
)

_RESTART_TARGET_PATTERNS = (
    re.compile(r"\bpod(?:\s*[:=]\s*|\s+)(?P<target>[\w./-]+)", re.IGNORECASE),
    re.compile(r"\bcontainer\s+(?P<target>[\w.-]+)", re.IGNORECASE),
    re.compile(r"\bservice\s+(?P<target>[\w.-]+)", re.IGNORECASE),
    re.compile(r"\bprocess\s+(?P<target>[\w.-]+)", re.IGNORECASE),
    re.compile(r"\bworker\s+(?P<target>[\w.-]+)", re.IGNORECASE),
)

_USER_FOR_RE = re.compile(r"\bfor (?:invalid user )?(?P<user>[\w.\-@]+) from\b", re.IGNORECASE)
_USER_INVALID_RE = re.compile(r"\binvalid user (?P<user>[\w.\-@]+)", re.IGNORECASE)
_USER_ASSIGNMENT_RE = re.compile(r"(?:^|\s)user\s*[=:]\s*(?P<user>[\w.\-@]+)", re.IGNORECASE)

# Keyword hints used ONLY when a log line carries no explicit level (e.g. plain syslog).
_CRITICAL_HINTS = re.compile(
    r"\b(?:panic|fatal|emergency|out of memory|oom[- ]?kill\w*|no space left|disk full"
    r"|data corruption|segfault)\b",
    re.IGNORECASE,
)
_ERROR_HINTS = re.compile(
    r"\b(?:error|failed|failure|refused|denied|timed? ?out|unreachable|exception|invalid"
    r"|cannot|can't|unable)\b",
    re.IGNORECASE,
)
_WARNING_HINTS = re.compile(
    r"\b(?:warn(?:ing)?|retry(?:ing)?|slow|degraded|deprecated|high|throttl\w*|back-?off)\b",
    re.IGNORECASE,
)

_NORMALISERS: List[Tuple["re.Pattern[str]", str]] = [
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (IPV4_RE, "<ip>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<hex>"),
    (re.compile(r"\b[0-9a-f]{12,}\b", re.I), "<hex>"),
    (re.compile(r"\b\d+(?:\.\d+)?\b"), "<n>"),
]


def extract_ip(text: str) -> Optional[str]:
    """Return the first IPv4 address found in ``text``."""
    match = IPV4_RE.search(text)
    return match.group(0) if match else None


def extract_username(message: str) -> Optional[str]:
    """Best-effort extraction of the targeted account from an auth failure message."""
    for pattern in (_USER_FOR_RE, _USER_INVALID_RE, _USER_ASSIGNMENT_RE):
        match = pattern.search(message)
        if match:
            return match.group("user")
    return None


def extract_restart_target(message: str) -> Optional[str]:
    """Return a workload identity when a restart message names one explicitly."""
    for pattern in _RESTART_TARGET_PATTERNS:
        match = pattern.search(message)
        if match:
            return match.group("target").rstrip(".,:;)")
    return None


def infer_level(message: str) -> Level:
    """Infer a level from keywords. Deterministic keyword matching, nothing more."""
    if _CRITICAL_HINTS.search(message):
        return Level.CRITICAL
    if _ERROR_HINTS.search(message):
        return Level.ERROR
    if _WARNING_HINTS.search(message):
        return Level.WARNING
    return Level.INFO


def normalize_message(message: str) -> str:
    """Reduce a message to a signature so that 'attempt 3/10' and 'attempt 4/10' group together."""
    text = message.splitlines()[0] if message else ""
    for pattern, token in _NORMALISERS:
        text = pattern.sub(token, text)
    return " ".join(text.split())
