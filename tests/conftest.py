from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cloudlog_sentinel.models import Level, LogEvent

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
BASE = datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc)


@pytest.fixture
def samples_dir() -> Path:
    return SAMPLES


@pytest.fixture
def event_factory():
    def make(offset_s=0, level=Level.ERROR, source="svc", message="boom", ip=None, host=None):
        return LogEvent(
            timestamp=BASE + timedelta(seconds=offset_s),
            level=level,
            source=source,
            message=message,
            line_no=1,
            file="t.log",
            host=host,
            ip=ip,
        )

    return make
