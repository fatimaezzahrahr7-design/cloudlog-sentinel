"""Detection thresholds."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from .errors import ConfigError


@dataclass(frozen=True)
class DetectionConfig:
    """Thresholds for the rule-based detectors. All values must be positive integers."""

    repeated_failure_threshold: int = 5   # same ERROR signature N times...
    repeated_failure_window_s: int = 300  # ...within this many seconds
    brute_force_threshold: int = 5        # failed logins from one origin...
    brute_force_window_s: int = 120       # ...within this many seconds
    restart_threshold: int = 3            # restart/crash events from one source...
    restart_window_s: int = 600           # ...within this many seconds

    def __post_init__(self) -> None:
        for name, value in asdict(self).items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ConfigError(f"{name} must be a positive integer, got {value!r}")
