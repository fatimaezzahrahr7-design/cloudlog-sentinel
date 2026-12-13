# CloudLog Sentinel

Lightweight, **rule-based** log analysis and incident detection for cloud infrastructure. Feed it application, system and orchestrator logs; get back ranked incidents with evidence, severity and a recommended action, as JSON and Markdown reports.

> **No machine learning.** Every detection is an explicit, documented rule with configurable thresholds. Results are deterministic and explainable: the same logs always produce the same incidents.

- Python 3.9+; the core package and CLI have no mandatory third-party runtime dependencies. The web interface uses the optional `web` dependencies; no external services or paid services are required.
- Parses JSON lines, ISO-timestamped text logs and classic syslog
- 5 detectors, 4 severity levels, JSON + Markdown reports, CI-friendly exit codes

## Features

| Capability | Details |
| --- | --- |
| Structured + unstructured parsing | JSON lines (field aliases such as `ts`/`timestamp`/`@timestamp`, `msg`/`message`, `severity`/`level`), ISO text logs (`2026-12-10 09:20:11 [ERROR] nginx: ...`), syslog (`Dec 10 10:02:01 web-01 sshd[2211]: ...`) |
| Level normalisation | `DEBUG/NOTICE` to INFO, `WARN` to WARNING, `SEVERE` to ERROR, `FATAL/ALERT/EMERG` to CRITICAL. When a line has no level (plain syslog), it is inferred from keywords and flagged `level_inferred` |
| Multi-line events | Indented stack-trace lines are attached to the preceding event |
| Fault tolerance | Unparseable lines are counted and reported, never fatal. A crashing detector is reported without hiding other findings |
| Incident detection | Critical events, repeated failures, authentication bursts, restart loops, resource-pressure warnings |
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
    C --> D5[ResourcePressureDetector]
    D1 & D2 & D3 & D4 & D5 -->|Incident list| E[Ranking + IDs]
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
| `api.py` | Optional FastAPI service and same-origin workspace |

## Detection rules

| Rule | Trigger and grouping | Default condition | Base severity |
| --- | --- | --- | --- |
| `critical_event` | A CRITICAL event. Matching normalized messages group by source and host. | One event | CRITICAL |
| `repeated_failure` | The same ERROR signature from the same source and host. Numbers, IPv4 addresses and UUIDs are normalized. | 5 events in 300 s | MEDIUM; escalates at each 3× threshold |
| `auth_brute_force` | Recognized authentication failures from one valid IPv4 origin. Missing origins are not pooled. Common SSH, PAM, login and credentials wording is supported across JSON, text and syslog. | 5 failures in 120 s | MEDIUM; escalates at each 3× threshold |
| `auth_compromise` | A successful login from the same origin, strictly after the final failure and within the next 120 s. This legacy rule ID is retained for compatibility. | Correlation with a qualifying burst | HIGH |
| `restart_loop` | Repeated restart/crash messages grouped by named pod, container, service, process or worker, plus source and host. If no identity is present, identical normalized messages are grouped. | 3 events in 600 s | HIGH; escalates at each 3× threshold |
| `resource_pressure` | An explicitly WARNING-level message names disk, filesystem, storage, memory or CPU usage, utilization, pressure, throttling, saturation or exhaustion. Inferred warnings and messages marked normal, resolved, cleared or below threshold are excluded. Identical normalized messages group by source and host. | One qualifying warning; no utilization percentage is assumed | LOW |

The default burst thresholds live in `DetectionConfig` (`config.py`). `find_bursts` uses inclusive window boundaries. Overlapping qualifying windows form one incident; separate qualifying windows remain separate even if their event gap is shorter than the configured window. Auth successes are assigned to the nearest preceding qualifying burst so one success cannot create duplicate correlations.

## Incident interpretation and severity

Each incident includes its rule ID, an explanation, first and last timestamps, count, sources, sampled evidence and a recommended investigation step. Evidence shows up to five events (first four and last); Markdown marks when that list is a sample, while JSON retains the full `event_count` alongside the evidence array. Recommendations are actions to investigate or verify, not additional findings.

Severity is rule-based: a CRITICAL event is CRITICAL; a repeated service error starts MEDIUM; a restart loop and a success correlated with an authentication burst are HIGH; a source-emitted resource warning is LOW. Repeated failures, authentication bursts and restart loops escalate one level when their count reaches three times the rule threshold, then at each further tripling, capped at CRITICAL. The successful-login correlation is HIGH rather than proof of account compromise; its explanation explicitly says origin-level correlation does not establish unauthorized access.

The analyzer excludes authentication and restart signatures from `repeated_failure`, separates hosts for critical and repeated-failure groups, and groups restarts by workload identity where available. These choices reduce duplicate and cross-host aggregation. When logs omit an origin or workload identity, the engine avoids inferring one for authentication and falls back to a message signature for restarts.

## Installation

```bash
git clone https://github.com/fatimaezzahrahr7-design/cloudlog-sentinel.git
cd cloudlog-sentinel
python -m venv .venv && source .venv/bin/activate   # optional
python -m pip install -e .                           # core package and CLI
python -m pip install -e ".[dev]"                   # development and testing dependencies
python -m pip install -e ".[web]"                   # optional FastAPI web interface
```

## Web workspace

Install the optional web dependencies and start the FastAPI application:

```bash
python -m pip install -e ".[web]"
python -m uvicorn cloudlog_sentinel.api:app --reload
```

Open `http://127.0.0.1:8000/`. The workspace accepts pasted log text or `.log` and `.txt` files, then submits them to `POST /api/analyze`. Request bodies are limited to 1 MiB. Submitted logs are analyzed in memory and are not written to disk. The interface exports the returned report as JSON.

The API also exposes `GET /api/health`; interactive documentation is available at `/docs`.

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
Incidents: 8 (CRITICAL: 3, HIGH: 2, MEDIUM: 2, LOW: 1)
  INC-001 [CRITICAL] Critical event on payment-service (pay-02): Database unavailable: circuit breaker open, rejecting all payment r...
  INC-002 [CRITICAL] Critical event on kernel (db-01): Out of memory: Killed process 4121 (postgres) total-vm:8123456kB, a...
  INC-003 [CRITICAL] Critical event on postgres (db-01): PANIC: could not write to file "pg_wal/xlogtemp.9": No space left o...
  INC-004 [HIGH] Successful login after authentication failures from 203.0.113.45
  INC-005 [HIGH] Restart loop detected on kubelet / billing-worker-7d9f8b6c5-x2k4p_prod
  INC-006 [MEDIUM] Repeated failure on payment-service (pay-02): Connection to postgres-primary:5432 refused (attempt 1/10)
  INC-007 [MEDIUM] Repeated failure on nginx: upstream timed out (110: Connection timed out) while reading respon...
  INC-008 [LOW] Resource pressure warning on node-exporter: disk usage 82% on /var/lib/docker
Report written: reports/incident_report.json
Report written: reports/incident_report.md
```

Markdown report excerpt (full files in [`examples/`](examples/)):

### INC-004 - [HIGH] Successful login after authentication failures from 203.0.113.45

- **Rule:** `auth_compromise`
- **Window:** 2026-12-10 10:02:00 UTC to 2026-12-10 10:03:52 UTC (1m 52s)
- **Events:** 15
- **Sources:** sshd

14 failed authentication attempts from 203.0.113.45 in 79s targeting 6 account(s) (admin, deploy, oracle, root, test). A successful login from the same origin was logged at 2026-12-10T10:03:52Z, within 120s after the final failure. This correlation is suspicious but does not establish unauthorized access.

**Evidence**

| Location | Time | Level | Message |
| --- | --- | --- | --- |
| `samples/syslog_auth_kernel.log:7` | 2026-12-10 10:02:00 UTC | ERROR | Failed password for invalid user admin from 203.0.113.45 port 51200 ssh2 |
| `samples/syslog_auth_kernel.log:8` | 2026-12-10 10:02:07 UTC | ERROR | Failed password for root from 203.0.113.45 port 51207 ssh2 |
| `samples/syslog_auth_kernel.log:9` | 2026-12-10 10:02:13 UTC | ERROR | Failed password for ubuntu from 203.0.113.45 port 51214 ssh2 |
| `samples/syslog_auth_kernel.log:10` | 2026-12-10 10:02:18 UTC | ERROR | Failed password for invalid user test from 203.0.113.45 port 51221 ssh2 |
| `samples/syslog_auth_kernel.log:21` | 2026-12-10 10:03:52 UTC | INFO | Accepted password for deploy from 203.0.113.45 port 51302 ssh2 |

_Showing 5 of 15 events._

**Recommended action:** Review the successful session and its subsequent activity with the account owner. Revoke sessions or rotate credentials if the login is confirmed to be unauthorized.

JSON report excerpt:

```json
{
  "summary": {
    "total_events": 70,
    "skipped_lines": 3,
    "incident_count": 8,
    "incidents_by_severity": {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 2, "LOW": 1}
  },
  "incidents": [
    {
      "id": "INC-004",
      "rule": "auth_compromise",
      "title": "Successful login after authentication failures from 203.0.113.45",
      "severity": "HIGH",
      "description": "14 failed authentication attempts from 203.0.113.45 in 79s. A later same-origin success is suspicious but does not establish unauthorized access.",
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
      "recommendation": "Review the successful session with the account owner. Revoke sessions or rotate credentials if the login is confirmed to be unauthorized."
    }
  ]
}
```

## Sample data

`samples/` contains three mixed-format integration datasets:

| File | Format | Scenarios |
| --- | --- | --- |
| `app_events.jsonl` | JSON lines with aliases, epoch time, and one truncated record | Database connection failures and circuit breaker, disk-full PANIC |
| `syslog_auth_kernel.log` | Syslog with year inferred by the CLI | Failed SSH logins followed by a later same-origin success, kernel OOM, routine logins |
| `platform_text.log` | Timestamped text | nginx timeouts, one explicit disk warning, a named Kubernetes restart sequence, stack trace, malformed lines |

`samples/scenarios/` contains isolated, labelled fixtures for normal activity, authentication failures mixed across formats, resource-pressure warnings, separate restart workloads, and a stream with multiple distinct incidents. The synthetic records use documentation IPv4 ranges. See [`samples/scenarios/README.md`](samples/scenarios/README.md) for expected outcomes.

Run the mixed samples or isolated scenarios with:

```bash
cloudlog-sentinel samples --year 2026 -o reports/mixed
cloudlog-sentinel samples/scenarios --year 2026 -o reports/scenarios
```

## Testing

```bash
python -m pytest -q
```

Covers parsing across JSON, timestamped text and syslog; malformed and incomplete fields; each rule and its boundary conditions; window grouping, duplicate prevention, evidence and wording; report schema; API endpoints; CLI behavior; and each sample scenario. No detection-accuracy or performance claim is inferred from these small fixtures.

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

- Rules are deterministic keyword/signature checks and thresholds; they cannot identify novel or obfuscated behavior.
- Unusual traffic volume is not detected because the supported log model has no baseline or request-rate aggregation rule. Authentication bursts are limited to recognized failures from a parsed IPv4 origin.
- The resource rule reports only explicit WARNING-level messages matching its resource vocabulary; it does not calculate utilization or assume a universal percentage threshold.
- Authentication-success correlation is based on the same IPv4 origin and a short time window, not a verified account identity or proof of compromise.
- Level inference for unlabelled lines remains a keyword heuristic and can be wrong; such events carry `level_inferred`. The resource rule excludes inferred warnings.
- IPv4 only; `key=value` (logfmt) and multi-line JSON are not parsed yet. Syslog timestamps have no year, so the CLI's `--year` setting (or the current year by default) is an assumption.
- Whole files are loaded in memory, which is fine for MVP-sized logs; very large files may use substantial memory.

## License

MIT, see [LICENSE](LICENSE).
