"""Log parsing: structured JSON lines, ISO-timestamped text and classic syslog."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Union

from .errors import LogFileError
from .models import Level, LogEvent
from .patterns import IPV4_RE, extract_ip, infer_level

_MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1
    )
}

_TS = r"\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
_LEVELS = r"DEBUG|TRACE|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|FATAL|SEVERE|ALERT|EMERG(?:ENCY)?"

# "2026-12-10 11:30:02 WARNING kubelet: Back-off restarting ..."  (level and source optional)
_TEXT_LINE = re.compile(
    rf"^\[?(?P<ts>{_TS})\]?\s+"
    rf"(?:\[?(?P<level>{_LEVELS})\]?:?\s+)?"
    r"(?:(?P<source>[A-Za-z][\w.\-/]*)(?:\[\d+\])?:\s+)?"
    r"(?P<msg>\S.*)$",
    re.IGNORECASE,
)

# "Dec 10 10:02:01 web-01 sshd[2211]: Failed password for root from 1.2.3.4 ..."
_SYSLOG_LINE = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<day>\d{1,2})\s+"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w.\-/@]+)(?:\[\d+\])?:\s+(?P<msg>\S.*)$"
)

_TS_PARTS = re.compile(
    r"^(\d{4})[-/](\d{2})[-/](\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?(Z|[+-]\d{2}:?\d{2})?$",
    re.IGNORECASE,
)

_TS_KEYS = ("timestamp", "@timestamp", "ts", "time", "datetime", "date")
_LEVEL_KEYS = ("level", "severity", "lvl", "loglevel", "log_level")
_MSG_KEYS = ("message", "msg", "log", "text")
_SOURCE_KEYS = ("service", "source", "app", "logger", "component", "program")
_HOST_KEYS = ("host", "hostname", "instance", "node")
_IP_KEYS = ("ip", "client_ip", "remote_addr", "src_ip", "source_ip")

_MAX_MESSAGE_CHARS = 2000


def parse_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601-like string or an epoch number into an aware UTC datetime.

    Naive timestamps are assumed to be UTC. Raises ValueError when unparseable.
    """
    if isinstance(value, bool):
        raise ValueError("boolean is not a timestamp")
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 1e11 else value  # tolerate epoch milliseconds
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError) as exc:
            raise ValueError(f"epoch out of range: {value!r}") from exc

    match = _TS_PARTS.match(str(value).strip())
    if not match:
        raise ValueError(f"unrecognised timestamp: {value!r}")
    year, month, day, hour, minute, second, frac, tz = match.groups()
    micro = int((frac or "0").ljust(6, "0")[:6])
    tzinfo = timezone.utc
    if tz and tz.upper() != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        tzinfo = timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:])))
    parsed = datetime(
        int(year), int(month), int(day), int(hour), int(minute), int(second), micro, tzinfo=tzinfo
    )
    return parsed.astimezone(timezone.utc)


@dataclass
class ParseResult:
    events: List[LogEvent] = field(default_factory=list)
    skipped_lines: List[int] = field(default_factory=list)
    total_lines: int = 0


def _first(obj: Dict[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        value = obj.get(key)
        if value not in (None, ""):
            return value
    return None


class LogParser:
    """Turns raw log lines into :class:`LogEvent` objects.

    Lines that cannot be parsed are never fatal: they are recorded in ``skipped_lines``.
    Indented lines that follow an event (stack traces) are appended to that event.
    """

    def __init__(self, default_year: Optional[int] = None) -> None:
        # Classic syslog has no year, so one must be assumed.
        self.default_year = default_year or datetime.now(timezone.utc).year

    # -- single line ---------------------------------------------------------------------------
    def parse_line(
        self, line: str, line_no: int = 0, *, file: str = "", default_source: str = "unknown"
    ) -> Optional[LogEvent]:
        """Parse one line. Returns None when the line is blank or not recognised."""
        text = line.strip()
        if not text:
            return None
        try:
            if text.startswith("{"):
                return self._parse_json(text, line_no, file, default_source)
            return self._parse_text(text, line_no, file, default_source) or self._parse_syslog(
                text, line_no, file
            )
        except (ValueError, OverflowError):
            return None  # e.g. month 13, hour 25, out-of-range epoch

    def _parse_json(self, text: str, line_no: int, file: str, default_source: str) -> Optional[LogEvent]:
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        raw_ts, raw_msg = _first(obj, _TS_KEYS), _first(obj, _MSG_KEYS)
        if raw_ts is None or raw_msg is None:
            return None
        message = str(raw_msg)
        level = Level.parse(_first(obj, _LEVEL_KEYS) or "")
        inferred = level is None
        known = set(_TS_KEYS + _LEVEL_KEYS + _MSG_KEYS + _SOURCE_KEYS + _HOST_KEYS + _IP_KEYS)
        raw_ip = _first(obj, _IP_KEYS)
        ip_text = str(raw_ip).strip() if raw_ip is not None else ""
        ip = ip_text if IPV4_RE.fullmatch(ip_text) else extract_ip(message)
        host = _first(obj, _HOST_KEYS)
        return LogEvent(
            timestamp=parse_timestamp(raw_ts),
            level=level if level is not None else infer_level(message),
            source=str(_first(obj, _SOURCE_KEYS) or default_source),
            message=message,
            line_no=line_no,
            file=file,
            host=str(host) if host is not None else None,
            ip=ip,
            fmt="json",
            level_inferred=inferred,
            extra={k: v for k, v in obj.items() if k not in known},
        )

    def _parse_text(self, text: str, line_no: int, file: str, default_source: str) -> Optional[LogEvent]:
        match = _TEXT_LINE.match(text)
        if not match:
            return None
        message = match.group("msg")
        level = Level.parse(match.group("level") or "")
        return LogEvent(
            timestamp=parse_timestamp(match.group("ts")),
            level=level if level is not None else infer_level(message),
            source=match.group("source") or default_source,
            message=message,
            line_no=line_no,
            file=file,
            ip=extract_ip(message),
            fmt="text",
            level_inferred=level is None,
        )

    def _parse_syslog(self, text: str, line_no: int, file: str) -> Optional[LogEvent]:
        match = _SYSLOG_LINE.match(text)
        if not match:
            return None
        message = match.group("msg")
        timestamp = datetime(
            self.default_year,
            _MONTHS[match.group("mon")],
            int(match.group("day")),
            int(match.group("h")),
            int(match.group("m")),
            int(match.group("s")),
            tzinfo=timezone.utc,
        )
        return LogEvent(
            timestamp=timestamp,
            level=infer_level(message),
            source=match.group("proc"),
            message=message,
            line_no=line_no,
            file=file,
            host=match.group("host"),
            ip=extract_ip(message),
            fmt="syslog",
            level_inferred=True,
        )

    # -- many lines / files ---------------------------------------------------------------------
    def parse_lines(
        self, lines: Iterable[str], *, file: str = "", default_source: str = "unknown"
    ) -> ParseResult:
        result = ParseResult()
        for line_no, raw in enumerate(lines, start=1):
            result.total_lines = line_no
            text = raw.rstrip("\r\n")
            if not text.strip():
                continue
            event = self.parse_line(text, line_no, file=file, default_source=default_source)
            if event is not None:
                result.events.append(event)
            elif result.events and text[0] in " \t":
                last = result.events[-1]  # continuation line (stack trace etc.)
                if len(last.message) < _MAX_MESSAGE_CHARS:
                    last.message += "\n" + text.strip()
            else:
                result.skipped_lines.append(line_no)
        return result

    def parse_file(self, path: Union[str, Path]) -> ParseResult:
        """Parse a log file. Raises LogFileError if it cannot be read."""
        p = Path(path)
        try:
            with p.open("r", encoding="utf-8-sig", errors="replace") as handle:
                return self.parse_lines(handle, file=str(p), default_source=p.stem)
        except OSError as exc:
            raise LogFileError(f"cannot read log file '{p}': {exc.strerror or exc}") from exc
