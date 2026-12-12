"""Exception hierarchy. Everything the tool raises on purpose derives from CloudLogError."""

from __future__ import annotations


class CloudLogError(Exception):
    """Base class for all expected CloudLog Sentinel errors."""


class LogFileError(CloudLogError):
    """An input path is missing, unreadable or otherwise unusable."""


class ConfigError(CloudLogError):
    """Detection thresholds or CLI options are invalid."""


class ReportError(CloudLogError):
    """A report could not be written."""
