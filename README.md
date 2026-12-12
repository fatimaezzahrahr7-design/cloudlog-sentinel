# CloudLog Sentinel

Lightweight, **rule-based** log analysis and incident detection for cloud infrastructure. Feed it application, system and orchestrator logs; get back ranked incidents with evidence, severity and a recommended action, as JSON and Markdown reports.

> **No machine learning.** Every detection is an explicit, documented rule with configurable thresholds. Results are deterministic and explainable: the same logs always produce the same incidents.

- Python 3.9+, **zero runtime dependencies**, no network access, no paid services
- Parses JSON lines, ISO-timestamped text logs and classic syslog
- 4 detectors, 4 severity levels, JSON + Markdown reports, CI-friendly exit codes

## Features

| Capability | Details |
| --- | --- |
| Structured + unstructured parsing | JSON lines (field aliases such as `ts`/`timestamp`/`@timestamp`, `msg`/`message`, `severity`/`level`), ISO text logs (`2026-12-10 09:20:11 [ERROR] nginx: ...`), syslog (`Dec 10 10:02:01 web-01 sshd[2211]: ...`) |
| Level normalisation | `DEBUG/NOTICE` to INFO, `WARN` to WARNING, `SEVERE` to ERROR, `FATAL/ALERT/EMERG` to CRITICAL. When a line has no level (plain syslog), it is inferred from keywords and flagged `level_inferred` |
| Multi-line events | Indented stack-trace lines are attached to the preceding event |
| Fault tolerance | Unparseable lines are counted and reported, never fatal. A crashing detector is reported without hiding other findings |
| Incident detection | Critical events, repeated failures, brute-force logins, account compromise, restart loops |
| Reports | `incident_report.json` (machine-readable) and `incident_report.md` (human-readable), built from the same data |

## Architecture

```mermaid
flowchart LR
    A[Log files<br/>.jsonl / .log / syslog] --> B[LogParser]
    B -->|LogEvent list| C[Analyzer]
    C --> D1[CriticalEventDetector]
    C --> D2[RepeatedFailureDetector]
    C --> D3[AuthBruteForceDetector]
    C --> D4[RestartLoopDetector]
    D1 & D2 & D3 & D4 -->|Incident list| E[Ranking + IDs]
    E --> F[Report builder]
    F --> G[incident_report.json]
    F --> H[incident_report.md]
```

| Module | Responsibility |
| --- | --- |
| `models.py` | `LogEvent`, `Incident`, `Level`, `Severity` data classes |
| `parser.py` | Format detection, timestamp and level normalisation, continuation lines |
| `patterns.py` | Shared regexes, message signature normalisation, keyword level inference |
| `detectors.py` | One class per rule plus the sliding-window helper `find_bursts` |
| `severity.py` | Pure severity-scoring function |
| `config.py` | Validated detection thresholds |
| `analyzer.py` | Pipeline orchestration, ranking, incident IDs, detector isolation |
| `reports.py` | JSON and Markdown rendering |
| `cli.py` | Argument parsing, input expansion, exit codes |

## Detection rules

| Rule | Triggers when | Default threshold | Severity |
| --- | --- | --- | --- |
| `critical_event` | Any CRITICAL event (identical ones grouped per source) | 1 event | CRITICAL |
| `repeated_failure` | Same ERROR signature from one source repeats. Numbers, IPs and UUIDs are normalised, so `attempt 3/10` and `attempt 4/10` match | 5 within 300 s | MEDIUM, +1 level each time the count triples the threshold |
| `auth_brute_force` | Failed authentications from one origin | 5 within 120 s | MEDIUM, +1 level per tripling |
| `auth_compromise` | A successful login from the same origin follows a brute-force burst | n/a | CRITICAL |
| `restart_loop` | Back-off, crash-loop, OOMKilled or "exited" events from one source | 3 within 600 s | HIGH, +1 level per tripling |

Each reported root cause appears once: auth failures and restart events are excluded from `repeated_failure`, and CRITICAL events belong to `critical_event`. Thresholds live in `DetectionConfig` (`config.py`).

## Installation

```bash
git clone https://github.com/fatimaezzahrahr7-design/cloudlog-sentinel.git
cd cloudlog-sentinel
python -m venv .venv && source .venv/bin/activate   # optional
pip install -e ".[dev]"                             # dev extra = pytest
```

## Usage

```bash
# Analyse the bundled samples (syslog has no year, so pass one)
cloudlog-sentinel samples --year 2026 -o reports

# Single file, JSON only, high severity and above
cloudlog-sentinel samples/app_events.jsonl -f json --min-severity high

# Use as a CI/CD gate: exit code 1 if any incident is HIGH or worse
cloudlog-sentinel /var/log/myapp/ --fail-on high -q
```

| Option | Description |
| --- | --- |
| `paths` | Files and/or directories (`*.log`, `*.jsonl`, `*.json`, `*.txt`) |
| `-o, --output-dir` | Report directory (default `reports`) |
| `-f, --format` | `json`, `markdown` or `both` (default) |
| `--min-severity` | Hide incidents below `low`, `medium`, `high` or `critical` |
| `--fail-on` | Exit 1 if an incident at or above this severity exists |
| `--year` | Year assumed for syslog timestamps (default: current year) |
| `-q, --quiet` | No console output |

**Exit codes:** `0` success, `1` `--fail-on` threshold reached, `2` invalid arguments, `3` unreadable input or unwritable output.

`python -m cloudlog_sentinel ...` works too. As a library:

```python
from cloudlog_sentinel.analyzer import Analyzer
from cloudlog_sentinel.reports import build_report, render_markdown

result = Analyzer().analyze_files(["samples/app_events.jsonl"])
print(render_markdown(build_report(result)))
```

## Sample output

Console (`cloudlog-sentinel samples --year 2026`):

```text
Parsed 70 events from 3 file(s) (3 unparseable line(s) skipped)
Events by level -> INFO: 25, WARNING: 8, ERROR: 33, CRITICAL: 4
Incidents: 7 (CRITICAL: 4, HIGH: 1, MEDIUM: 2)
  INC-001 [CRITICAL] Critical event on payment-service: Database unavailable: circuit breaker open, rejecting all payment r...
  INC-002 [CRITICAL] Possible account compromise: successful login from 203.0.113.45 after 14 failures
  INC-003 [CRITICAL] Critical event on kernel: Out of memory: Killed process 4121 (postgres) total-vm:8123456kB, a...
  INC-004 [CRITICAL] Critical event on postgres: PANIC: could not write to file "pg_wal/xlogtemp.9": No space left o...
  INC-005 [HIGH] Restart loop detected on kubelet
  INC-006 [MEDIUM] Repeated failure on payment-service: Connection to postgres-primary:5432 refused (attempt 1/10)
  INC-007 [MEDIUM] Repeated failure on nginx: upstream timed out (110: Connection timed out) while reading respon...
Report written: examples/incident_report.json
Report written: examples/incident_report.md
```

Markdown report excerpt (full files in [`examples/`](examples/)):

### INC-002 - [CRITICAL] Possible account compromise: successful login from 203.0.113.45 after 14 failures

- **Rule:** `auth_compromise`
- **Window:** 2026-12-10 10:02:00 UTC to 2026-12-10 10:03:52 UTC (1m 52s)
- **Events:** 15
- **Sources:** sshd

14 failed authentication attempts from 203.0.113.45 in 79s targeting 6 account(s) (admin, deploy, oracle, root, test). A successful login from the same origin followed at 2026-12-10T10:03:52Z.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples/syslog_auth_kernel.log:7` | 2026-12-10 10:02:00 UTC | ERROR | Failed password for invalid user admin from 203.0.113.45 port 51200 ssh2 |
| `samples/syslog_auth_kernel.log:8` | 2026-12-10 10:02:07 UTC | ERROR | Failed password for root from 203.0.113.45 port 51207 ssh2 |
| `samples/syslog_auth_kernel.log:9` | 2026-12-10 10:02:13 UTC | ERROR | Failed password for ubuntu from 203.0.113.45 port 51214 ssh2 |
| `samples/syslog_auth_kernel.log:10` | 2026-12-10 10:02:18 UTC | ERROR | Failed password for invalid user test from 203.0.113.45 port 51221 ssh2 |
| `samples/syslog_auth_kernel.log:21` | 2026-12-10 10:03:52 UTC | INFO | Accepted password for deploy from 203.0.113.45 port 51302 ssh2 |

_Showing 5 of 15 events._

**Recommended action:** Treat the account as compromised: revoke sessions and credentials, isolate the host, and audit what the session did after the successful login.

JSON report excerpt:

```json
{
  "summary": {
    "total_events": 70,
    "skipped_lines": 3,
    "incident_count": 7
  },
  "incidents": [
    {
      "id": "INC-002",
      "rule": "auth_compromise",
      "title": "Possible account compromise: successful login from 203.0.113.45 after 14 failures",
      "severity": "CRITICAL",
      "description": "14 failed authentication attempts from 203.0.113.45 in 79s targeting 6 account(s) (admin, deploy, oracle, root, test). A successful login from the same origin followed at 2026-12-10T10:03:52Z.",
      "first_seen": "2026-12-10T10:02:00Z",
      "last_seen": "2026-12-10T10:03:52Z",
      "duration_seconds": 112,
      "event_count": 15,
      "sources": [
        "sshd"
      ],
      "evidence": [
        {
          "location": "samples/syslog_auth_kernel.log:7",
          "timestamp": "2026-12-10T10:02:00Z",
          "level": "ERROR",
          "message": "Failed password for invalid user admin from 203.0.113.45 port 51200 ssh2"
        },
        {
          "location": "samples/syslog_auth_kernel.log:8",
          "timestamp": "2026-12-10T10:02:07Z",
          "level": "ERROR",
          "message": "Failed password for root from 203.0.113.45 port 51207 ssh2"
        }
      ],
      "recommendation": "Treat the account as compromised: revoke sessions and credentials, isolate the host, and audit what the session did after the successful login."
    }
  ]
}
```

## Sample data

`samples/` contains three small log files with realistic scenarios hidden among normal traffic:

| File | Format | Scenarios |
| --- | --- | --- |
| `app_events.jsonl` | JSON lines, mixed field names, one epoch timestamp, one truncated line | Database outage with 8 refused connections, circuit breaker, disk-full PANIC |
| `syslog_auth_kernel.log` | Syslog (no year, no level) | SSH brute force followed by a successful login, kernel OOM kill, benign logins and 2 failed attempts below threshold |
| `platform_text.log` | ISO text, bracketed levels | nginx upstream timeouts, Kubernetes crash loop with OOMKilled, stack trace, garbage and invalid-timestamp lines |

## Testing

```bash
pytest -q        # 48 tests
```

Covers parsing of every format, edge cases (bad timestamps, truncated JSON, continuation lines), each detector at, below and above its threshold, severity scoring, config validation, report content, the CLI (exit codes, filters) and an end-to-end check of the sample data.

## Project structure

```text
cloudlog-sentinel/
├── src/cloudlog_sentinel/   # package (see Architecture)
├── tests/                   # pytest suite
├── samples/                 # realistic input logs
├── examples/                # reports generated from samples/
├── pyproject.toml
└── README.md
```

## Limitations and roadmap

- Rules are keyword and threshold based. They will miss novel failure modes and can be tuned, but not "learned".
- Level inference for unlabelled lines is a keyword heuristic and can be wrong; such events carry `level_inferred`.
- IPv4 only; `key=value` (logfmt) and multi-line JSON are not parsed yet.
- Whole files are loaded in memory, which is fine for MVP-sized logs.

Ideas for next steps: logfmt parser, YAML config for thresholds, IPv6, streaming mode, HTML report, new rules (port scans, privilege escalation, error-rate spikes).

## License

MIT, see [LICENSE](LICENSE).
