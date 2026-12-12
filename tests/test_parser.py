from datetime import datetime, timezone

import pytest

from cloudlog_sentinel.errors import LogFileError
from cloudlog_sentinel.models import Level
from cloudlog_sentinel.parser import LogParser, parse_timestamp

P = LogParser(default_year=2026)


def test_json_line_with_aliased_fields():
    ev = P.parse_line('{"ts": "2026-12-10T09:14:00Z", "severity": "warn", "app": "api", "msg": "slow upstream 10.0.0.5"}', 1)
    assert ev.level is Level.WARNING
    assert ev.source == "api"
    assert ev.ip == "10.0.0.5"
    assert ev.timestamp == datetime(2026, 12, 10, 9, 14, tzinfo=timezone.utc)
    assert ev.fmt == "json" and not ev.level_inferred


def test_json_epoch_timestamp_and_fatal_maps_to_critical():
    expected = datetime(2026, 12, 10, 9, 30, tzinfo=timezone.utc)
    ev = P.parse_line('{"time": %d, "level": "FATAL", "message": "x"}' % expected.timestamp(), 1)
    assert ev.timestamp == expected
    assert ev.level is Level.CRITICAL


def test_json_without_level_infers_from_message():
    ev = P.parse_line('{"timestamp": "2026-12-10T09:00:00Z", "message": "Connection refused"}', 1)
    assert ev.level is Level.ERROR and ev.level_inferred


def test_text_line_with_level_and_source():
    ev = P.parse_line("2026-12-10 11:30:02 WARNING kubelet: Back-off restarting failed container", 4, file="k.log")
    assert (ev.level, ev.source, ev.message) == (Level.WARNING, "kubelet", "Back-off restarting failed container")
    assert ev.location == "k.log:4"


def test_text_line_bracketed_level_and_slash_date_uses_default_source():
    ev = P.parse_line("2026/12/10 09:20:11 [error] upstream timed out", 1, default_source="nginx_error")
    assert ev.level is Level.ERROR and ev.source == "nginx_error"


def test_text_line_without_level_is_inferred():
    ev = P.parse_line("2026-12-10 10:00:00 kernel: Out of memory: Killed process 1", 1)
    assert ev.level is Level.CRITICAL and ev.level_inferred and ev.source == "kernel"


def test_syslog_line_uses_default_year_and_extracts_fields():
    ev = P.parse_line("Dec  9 07:50:01 web-01 sshd[2211]: Failed password for root from 198.51.100.23 port 40122 ssh2", 1)
    assert ev.timestamp == datetime(2026, 12, 9, 7, 50, 1, tzinfo=timezone.utc)
    assert (ev.host, ev.source, ev.ip, ev.fmt) == ("web-01", "sshd", "198.51.100.23", "syslog")
    assert ev.level is Level.ERROR


@pytest.mark.parametrize(
    "line",
    ["just some garbage", "2026-13-45 25:61:00 ERROR x: impossible", '{"timestamp": "2026-12-10T09:00:00Z", "mess', "", "   "],
)
def test_unparseable_lines_return_none(line):
    assert P.parse_line(line, 1) is None


def test_timezone_offset_is_converted_to_utc():
    assert parse_timestamp("2026-12-10T10:00:00+02:00") == datetime(2026, 12, 10, 8, 0, tzinfo=timezone.utc)


def test_parse_timestamp_rejects_garbage():
    with pytest.raises(ValueError):
        parse_timestamp("yesterday")


def test_parse_lines_attaches_continuations_and_records_skipped():
    lines = [
        "2026-12-10 13:05:44 ERROR worker: Unhandled exception",
        "    Traceback (most recent call last):",
        "    KeyError: 'customer_id'",
        "garbage line",
        "",
        "2026-12-10 13:10:00 INFO worker: ok",
    ]
    result = P.parse_lines(lines, file="w.log")
    assert len(result.events) == 2
    assert "KeyError: 'customer_id'" in result.events[0].message
    assert result.skipped_lines == [4]
    assert result.total_lines == 6


def test_parse_file_reads_and_uses_stem_as_default_source(tmp_path):
    f = tmp_path / "billing.log"
    f.write_text("2026-12-10 09:00:00 something odd happened\n", encoding="utf-8")
    result = P.parse_file(f)
    assert result.events[0].source == "billing"


def test_parse_file_missing_raises_log_file_error(tmp_path):
    with pytest.raises(LogFileError):
        P.parse_file(tmp_path / "nope.log")
